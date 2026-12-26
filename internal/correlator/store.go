package correlator

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store persists incidents and the anomalies they are built from in the
// incidents schema. Open state lives in the database, so a restarted or
// rebalanced instance rebuilds it from there instead of from Kafka.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore returns a store using pool.
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Save writes changed incidents and anomalies in one transaction. Writes are
// idempotent upserts, so re-processing a batch after a crash changes nothing.
func (s *Store) Save(ctx context.Context, anomalies []*anomaly, incidents []*incident, l Lookups) error {
	if len(anomalies) == 0 && len(incidents) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	batch := &pgx.Batch{}
	for _, inc := range incidents {
		n := l.Get(inc.asn)
		var newOrigin, newOriginName, networkPrefixes, endedAt, country any
		if inc.kind == kindHijack {
			newOrigin, newOriginName = int64(inc.newOrigin), l.Get(inc.newOrigin).Name
		}
		if inc.networkPrefixes > 0 {
			networkPrefixes = inc.networkPrefixes
		}
		if !inc.open {
			endedAt = inc.endedAt
		}
		if n.Country != "" {
			country = n.Country
		}
		status := "open"
		if !inc.open {
			status = "closed"
		}
		batch.Queue(`
			INSERT INTO incidents.incidents (id, kind, status, asn, network_name, country, new_origin, new_origin_name,
				started_at, ended_at, network_prefixes, affected_prefixes, current_prefixes, peak_prefixes, warming_up, summary,
				evidence_hash)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
			ON CONFLICT (id) DO UPDATE SET status = excluded.status, ended_at = excluded.ended_at,
				network_name = excluded.network_name, country = excluded.country, new_origin_name = excluded.new_origin_name,
				affected_prefixes = excluded.affected_prefixes, current_prefixes = excluded.current_prefixes,
				peak_prefixes = excluded.peak_prefixes, warming_up = excluded.warming_up, summary = excluded.summary,
				evidence_hash = excluded.evidence_hash, updated_at = now()`,
			inc.id, inc.kind, status, int64(inc.asn), n.Name, country, newOrigin, newOriginName,
			inc.startedAt, endedAt, networkPrefixes, len(inc.anomalies), inc.current, inc.peak, inc.warming, inc.summary,
			nullable(inc.evidenceHash))
	}
	for _, a := range anomalies {
		var newOrigin, endedAt, incidentID, rpki, resolution any
		if a.newOrigin != 0 {
			newOrigin = int64(a.newOrigin)
		}
		if a.resolution != "" {
			resolution = a.resolution
		}
		if !a.open() {
			endedAt = a.endedAt
		}
		if a.incidentID != "" {
			incidentID = a.incidentID
		}
		if a.rpki != "" {
			rpki = a.rpki
		}
		batch.Queue(`
			INSERT INTO incidents.anomalies (anomaly_id, asn, kind, prefix, new_origin, started_at, ended_at,
				incident_id, baseline_peers, visible_peers, rpki, warming_up, resolution)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (anomaly_id) DO UPDATE SET ended_at = excluded.ended_at, incident_id = excluded.incident_id,
				resolution = excluded.resolution`,
			a.id, int64(a.asn), a.kind, a.prefix, newOrigin, a.startedAt, endedAt, incidentID, a.baseline, a.visible, rpki, a.warming, resolution)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("save incidents: %w", err)
	}
	return tx.Commit(ctx)
}

// State is the open state read from the database.
type State struct {
	incidents []*incident
	open      []*anomaly           // open anomalies not in any incident
	ended     map[string]time.Time // recently ended anomaly IDs
	latest    time.Time            // the latest anomaly time loaded: where the partition's watermark resumes
}

// Load reads open incidents with their anomalies, open anomalies below the
// incident threshold and recently ended anomaly IDs, for networks keep accepts.
func (s *Store) Load(ctx context.Context, keep func(asn uint32) bool) (State, error) {
	out := State{ended: map[string]time.Time{}}
	byID := map[string]*incident{}
	rows, err := s.pool.Query(ctx, `
		SELECT id, kind, asn, coalesce(new_origin, 0), started_at, coalesce(network_prefixes, 0), peak_prefixes, warming_up,
			coalesce(evidence_hash, '')
		FROM incidents.incidents WHERE status = 'open' AND kind <> 'country_visibility_loss'`)
	if err != nil {
		return out, fmt.Errorf("load incidents: %w", err)
	}
	var (
		inc            incident
		asn, newOrigin int64
	)
	if _, err := pgx.ForEachRow(rows, []any{&inc.id, &inc.kind, &asn, &newOrigin, &inc.startedAt, &inc.networkPrefixes, &inc.peak, &inc.warming, &inc.evidenceHash}, func() error {
		if keep(uint32(asn)) { //nolint:gosec // stored from a uint32
			c := inc
			c.asn, c.newOrigin, c.open = uint32(asn), uint32(newOrigin), true //nolint:gosec // stored from uint32s
			byID[c.id] = &c
			out.incidents = append(out.incidents, &c)
		}
		return nil
	}); err != nil {
		return out, fmt.Errorf("load incidents: %w", err)
	}

	rows, err = s.pool.Query(ctx, `
		SELECT a.anomaly_id, a.asn, a.kind, a.prefix, coalesce(a.new_origin, 0), a.started_at, a.ended_at,
			coalesce(a.incident_id, ''), coalesce(a.baseline_peers, 0), coalesce(a.visible_peers, 0), coalesce(a.rpki, ''), a.warming_up,
			coalesce(a.resolution, '')
		FROM incidents.anomalies a LEFT JOIN incidents.incidents i ON i.id = a.incident_id
		WHERE a.ended_at IS NULL OR i.status = 'open' OR a.ended_at > now() - make_interval(secs => $1)`,
		dedupWindow.Seconds())
	if err != nil {
		return out, fmt.Errorf("load anomalies: %w", err)
	}
	var (
		a       anomaly
		prefix  netip.Prefix
		endedAt *time.Time
	)
	if _, err := pgx.ForEachRow(rows, []any{&a.id, &asn, &a.kind, &prefix, &newOrigin, &a.startedAt, &endedAt,
		&a.incidentID, &a.baseline, &a.visible, &a.rpki, &a.warming, &a.resolution}, func() error {
		if !keep(uint32(asn)) { //nolint:gosec // stored from a uint32
			return nil
		}
		c := a
		c.asn, c.newOrigin, c.prefix = uint32(asn), uint32(newOrigin), prefix //nolint:gosec // stored from uint32s
		if endedAt != nil {
			c.endedAt = *endedAt
		}
		out.latest = maxTime(out.latest, c.startedAt, c.endedAt)
		if inc := byID[c.incidentID]; inc != nil {
			inc.anomalies = append(inc.anomalies, &c)
			if c.open() {
				inc.current++
			} else if c.endedAt.After(inc.quietSince) {
				inc.quietSince = c.endedAt
			}
		}
		switch {
		case !c.open():
			out.ended[c.id] = c.endedAt
		case byID[c.incidentID] == nil:
			c.incidentID = ""
			out.open = append(out.open, &c)
		}
		return nil
	}); err != nil {
		return out, fmt.Errorf("load anomalies: %w", err)
	}
	for _, inc := range out.incidents {
		if inc.current > 0 {
			inc.quietSince = time.Time{}
		}
	}
	return out, nil
}

// Cleanup deletes anomalies that ended without joining an incident more than
// the deduplication window ago.
func (s *Store) Cleanup(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM incidents.anomalies
		WHERE incident_id IS NULL AND ended_at < now() - make_interval(secs => $1)`, dedupWindow.Seconds())
	return tag.RowsAffected(), err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func maxTime(ts ...time.Time) time.Time {
	var m time.Time
	for _, t := range ts {
		if t.After(m) {
			m = t
		}
	}
	return m
}
