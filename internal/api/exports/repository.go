package exports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

// notifyChannel wakes the workers when an export is queued.
const notifyChannel = "api_exports"

// Store keeps export jobs in PostgreSQL (schema api), reads incidents with the
// API's read-only access, evidence from the evidence database and writes result
// chunks to the exports database (deleted by a TTL index at expires_at).
type Store struct {
	pool     *pgxpool.Pool
	evidence *mongo.Collection
	chunks   *mongo.Collection
}

// NewStore returns the repository.
func NewStore(pool *pgxpool.Pool, evidence, chunks *mongo.Collection) *Store {
	return &Store{pool: pool, evidence: evidence, chunks: chunks}
}

const exportColumns = `id, owner, request, status, created_at, started_at, finished_at, expires_at, incidents, error`

func scanExport(row pgx.CollectableRow) (Export, error) {
	var e Export
	var req []byte
	if err := row.Scan(&e.ID, &e.Owner, &req, &e.Status, &e.CreatedAt, &e.StartedAt, &e.FinishedAt, &e.ExpiresAt, &e.Incidents, &e.Error); err != nil {
		return Export{}, err
	}
	return e, json.Unmarshal(req, &e.Request)
}

// Insert queues an export and wakes the workers, in one transaction. With an
// idempotency key already used by the owner, nothing is inserted and the
// existing export is returned with its request hash (created = false).
func (s *Store) Insert(ctx context.Context, e Export, key, requestHash string) (existing Export, existingHash string, created bool, err error) {
	req, err := json.Marshal(e.Request)
	if err != nil {
		return Export{}, "", false, err
	}
	var keyArg any
	if key != "" {
		keyArg = key
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Export{}, "", false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	tag, err := tx.Exec(ctx, `INSERT INTO api.exports (id, owner, idempotency_key, request, request_hash, status, created_at)
		VALUES ($1, $2, $3, $4, $5, 'queued', $6) ON CONFLICT (owner, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
		e.ID, e.Owner, keyArg, req, requestHash, e.CreatedAt)
	if err != nil {
		return Export{}, "", false, err
	}
	if tag.RowsAffected() == 0 {
		existing, hash, err := byKey(ctx, tx, e.Owner, key)
		return existing, hash, false, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, notifyChannel, e.ID); err != nil {
		return Export{}, "", false, err
	}
	return e, requestHash, true, tx.Commit(ctx)
}

// ByKey returns the export the owner created with an idempotency key, and its
// request hash, or shared.ErrNotFound.
func (s *Store) ByKey(ctx context.Context, owner, key string) (Export, string, error) {
	return byKey(ctx, s.pool, owner, key)
}

func byKey(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, owner, key string,
) (Export, string, error) {
	rows, err := q.Query(ctx, `SELECT `+exportColumns+`, request_hash FROM api.exports WHERE owner = $1 AND idempotency_key = $2`, owner, key)
	if err != nil {
		return Export{}, "", err
	}
	var hash string
	e, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (Export, error) {
		var x Export
		var req []byte
		if err := row.Scan(&x.ID, &x.Owner, &req, &x.Status, &x.CreatedAt, &x.StartedAt, &x.FinishedAt, &x.ExpiresAt, &x.Incidents, &x.Error, &hash); err != nil {
			return Export{}, err
		}
		return x, json.Unmarshal(req, &x.Request)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Export{}, "", shared.ErrNotFound
	}
	return e, hash, err
}

// Pending counts the owner's queued and running exports.
func (s *Store) Pending(ctx context.Context, owner string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM api.exports WHERE owner = $1 AND status IN ('queued', 'running')`, owner).Scan(&n)
	return n, err
}

// Get returns one of the owner's exports, or shared.ErrNotFound — also for
// someone else's export, so its existence is not revealed.
func (s *Store) Get(ctx context.Context, owner, id string) (Export, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+exportColumns+` FROM api.exports WHERE id = $1 AND owner = $2`, id, owner)
	if err != nil {
		return Export{}, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanExport)
	if errors.Is(err, pgx.ErrNoRows) {
		return Export{}, shared.ErrNotFound
	}
	return e, err
}

// List returns up to limit of the owner's exports, newest first, after the
// given position.
func (s *Store) List(ctx context.Context, owner string, after *shared.Cursor, limit int) ([]Export, error) {
	q := `SELECT ` + exportColumns + ` FROM api.exports WHERE owner = $1`
	args := []any{owner}
	if after != nil {
		q += ` AND (created_at, id) < ($2, $3)`
		args = append(args, after.At, after.ID)
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanExport)
}

// MaxAttempts bounds how often an export is started: one whose workers keep
// dying (its lease expiring) fails instead of being retried forever.
const MaxAttempts = 3

// Claim takes the oldest queued export — or a running one whose lease expired
// because its worker died — and leases it to the caller. Concurrent workers skip
// rows another has locked, so no export is built twice at the same time.
func (s *Store) Claim(ctx context.Context, lease time.Duration) (Export, bool, error) {
	if _, err := s.pool.Exec(ctx, `UPDATE api.exports SET status = 'failed', finished_at = now(), lease_until = NULL,
		error = 'the export did not complete after several attempts'
		WHERE status = 'running' AND lease_until < now() AND attempts >= $1`, MaxAttempts); err != nil {
		return Export{}, false, err
	}
	rows, err := s.pool.Query(ctx, `
		UPDATE api.exports SET status = 'running', started_at = coalesce(started_at, now()),
			lease_until = now() + $1::interval, attempts = attempts + 1
		WHERE id = (SELECT id FROM api.exports
			WHERE status = 'queued' OR (status = 'running' AND lease_until < now())
			ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING `+exportColumns, lease.String())
	if err != nil {
		return Export{}, false, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanExport)
	if errors.Is(err, pgx.ErrNoRows) {
		return Export{}, false, nil
	}
	return e, err == nil, err
}

// Extend renews a running export's lease.
func (s *Store) Extend(ctx context.Context, id string, lease time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE api.exports SET lease_until = now() + $2::interval WHERE id = $1 AND status = 'running'`, id, lease.String())
	return err
}

// Finish records a built export.
func (s *Store) Finish(ctx context.Context, id string, incidents, chunks int, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE api.exports SET status = 'succeeded', finished_at = now(), lease_until = NULL,
		incidents = $2, chunks = $3, expires_at = $4 WHERE id = $1`, id, incidents, chunks, expiresAt)
	return err
}

// Fail records a failed export.
func (s *Store) Fail(ctx context.Context, id, reason string) error {
	_, err := s.pool.Exec(ctx, `UPDATE api.exports SET status = 'failed', finished_at = now(), lease_until = NULL, error = $2 WHERE id = $1`, id, reason)
	return err
}

// Listen holds a connection that receives a signal whenever an export is queued.
// It calls onReady after LISTEN succeeds (the caller then claims everything
// already queued, so nothing queued while it was not listening is missed) and
// wake for every notification, until ctx ends or the connection fails.
func (s *Store) Listen(ctx context.Context, onReady, wake func()) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+notifyChannel); err != nil {
		return err
	}
	onReady()
	for {
		if _, err := conn.Conn().WaitForNotification(ctx); err != nil {
			return err
		}
		wake()
	}
}

// IncidentRow is an incident as exported.
type IncidentRow struct {
	ID, Kind, Status, NetworkName, Summary          string
	ASN, NewOrigin                                  *int64
	Country, NewOriginName, EvidenceHash            *string
	StartedAt                                       time.Time
	EndedAt                                         *time.Time
	NetworkPrefixes, Networks                       *int32
	AffectedPrefixes, CurrentPrefixes, PeakPrefixes int32
	WarmingUp                                       bool
}

// Incidents calls fn for every incident matching the request, oldest first.
func (s *Store) Incidents(ctx context.Context, r Request, fn func(IncidentRow) error) error {
	q := `SELECT id, kind, status, asn, network_name, country, new_origin, new_origin_name, started_at, ended_at,
		network_prefixes, affected_prefixes, current_prefixes, peak_prefixes, networks, warming_up, summary, evidence_hash
		FROM incidents.incidents WHERE started_at >= $1 AND started_at < $2`
	args := []any{r.Since, r.Until}
	if len(r.Kinds) > 0 {
		args = append(args, r.Kinds)
		q += fmt.Sprintf(" AND kind = ANY($%d)", len(args))
	}
	if len(r.Countries) > 0 {
		args = append(args, r.Countries)
		q += fmt.Sprintf(" AND country = ANY($%d)", len(args))
	}
	if len(r.ASNs) > 0 {
		args = append(args, r.ASNs)
		q += fmt.Sprintf(" AND asn = ANY($%d)", len(args))
	}
	rows, err := s.pool.Query(ctx, q+" ORDER BY started_at, id", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var i IncidentRow
		if err := rows.Scan(&i.ID, &i.Kind, &i.Status, &i.ASN, &i.NetworkName, &i.Country, &i.NewOrigin, &i.NewOriginName, &i.StartedAt,
			&i.EndedAt, &i.NetworkPrefixes, &i.AffectedPrefixes, &i.CurrentPrefixes, &i.PeakPrefixes, &i.Networks, &i.WarmingUp,
			&i.Summary, &i.EvidenceHash); err != nil {
			return err
		}
		if err := fn(i); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Evidence returns the evidence documents of the given incidents, by ID.
func (s *Store) Evidence(ctx context.Context, ids []string) (map[string]evidencedoc.Stored, error) {
	cur, err := s.evidence.Find(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := make(map[string]evidencedoc.Stored, len(ids))
	for cur.Next(ctx) {
		var d evidencedoc.Stored
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		out[d.ID] = d
	}
	return out, cur.Err()
}

type chunk struct {
	ExportID  string    `bson:"export_id"`
	Seq       int       `bson:"seq"`
	Lines     []string  `bson:"lines"`
	ExpiresAt time.Time `bson:"expires_at"`
}

// DeleteChunks removes an export's chunks (before a retry rebuilds them).
func (s *Store) DeleteChunks(ctx context.Context, exportID string) error {
	_, err := s.chunks.DeleteMany(ctx, bson.D{{Key: "export_id", Value: exportID}})
	return err
}

// WriteChunk stores one chunk of result lines.
func (s *Store) WriteChunk(ctx context.Context, exportID string, seq int, lines []string, expiresAt time.Time) error {
	_, err := s.chunks.InsertOne(ctx, chunk{ExportID: exportID, Seq: seq, Lines: lines, ExpiresAt: expiresAt})
	return err
}

// Lines calls fn for every result line of an export, in order.
func (s *Store) Lines(ctx context.Context, exportID string, fn func(line string) error) error {
	cur, err := s.chunks.Find(ctx, bson.D{{Key: "export_id", Value: exportID}}, options.Find().SetSort(bson.D{{Key: "seq", Value: 1}}))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var c chunk
		if err := cur.Decode(&c); err != nil {
			return err
		}
		for _, l := range c.Lines {
			if err := fn(l); err != nil {
				return err
			}
		}
	}
	return cur.Err()
}
