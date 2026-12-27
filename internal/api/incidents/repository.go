package incidents

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Postgres reads incidents with the API's read-only login.
type Postgres struct{ pool *pgxpool.Pool }

// NewPostgres returns the PostgreSQL repository.
func NewPostgres(pool *pgxpool.Pool) *Postgres { return &Postgres{pool: pool} }

const columns = `id, kind, status, asn, network_name, country, new_origin, new_origin_name, started_at, ended_at,
	updated_at, network_prefixes, affected_prefixes, current_prefixes, peak_prefixes, networks, warming_up, summary, evidence_hash`

func scanIncident(row pgx.CollectableRow) (Incident, error) {
	var i Incident
	err := row.Scan(&i.ID, &i.Kind, &i.Status, &i.ASN, &i.NetworkName, &i.Country, &i.NewOrigin, &i.NewOriginName, &i.StartedAt,
		&i.EndedAt, &i.UpdatedAt, &i.NetworkPrefixes, &i.AffectedPrefixes, &i.CurrentPrefixes, &i.PeakPrefixes, &i.Networks,
		&i.WarmingUp, &i.Summary, &i.EvidenceHash)
	return i, err
}

// List returns up to limit incidents matching f, newest first, strictly after
// the given position (keyset pagination on (started_at, id), backed by indexes
// in that order).
func (p *Postgres) List(ctx context.Context, f Filter, after *shared.Cursor, limit int) ([]Incident, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if f.Kind != "" {
		add("kind = $%d", f.Kind)
	}
	if f.Country != "" {
		add("country = $%d", f.Country)
	}
	if f.ASN != 0 {
		add("asn = $%d", f.ASN)
	}
	if f.Since != nil {
		add("started_at >= $%d", *f.Since)
	}
	if f.Until != nil {
		add("started_at < $%d", *f.Until)
	}
	if after != nil {
		args = append(args, after.At, after.ID)
		where = append(where, fmt.Sprintf("(started_at, id) < ($%d, $%d)", len(args)-1, len(args)))
	}
	q := "SELECT " + columns + " FROM incidents.incidents"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY started_at DESC, id DESC LIMIT $%d", len(args))
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanIncident)
}

// Get returns one incident, or shared.ErrNotFound.
func (p *Postgres) Get(ctx context.Context, id string) (Incident, error) {
	rows, err := p.pool.Query(ctx, "SELECT "+columns+" FROM incidents.incidents WHERE id = $1", id)
	if err != nil {
		return Incident{}, err
	}
	i, err := pgx.CollectExactlyOneRow(rows, scanIncident)
	if errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, shared.ErrNotFound
	}
	return i, err
}

// Prefixes returns an incident's prefix-level anomalies in the order they started.
func (p *Postgres) Prefixes(ctx context.Context, id string) ([]Prefix, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT anomaly_id, prefix::text, kind, new_origin, started_at, ended_at, resolution, rpki, baseline_peers, visible_peers
		FROM incidents.anomalies WHERE incident_id = $1 ORDER BY started_at, prefix, anomaly_id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Prefix, error) {
		var x Prefix
		err := row.Scan(&x.AnomalyID, &x.Prefix, &x.Kind, &x.NewOrigin, &x.StartedAt, &x.EndedAt, &x.Resolution, &x.RPKI,
			&x.BaselinePeers, &x.VisiblePeers)
		return x, err
	})
}

// Members returns the network incidents of a country incident.
func (p *Postgres) Members(ctx context.Context, id string) ([]Incident, error) {
	rows, err := p.pool.Query(ctx, "SELECT "+prefixed("i.", columns)+` FROM incidents.country_members m
		JOIN incidents.incidents i ON i.id = m.incident_id WHERE m.country_incident_id = $1 ORDER BY i.started_at, i.id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanIncident)
}

func prefixed(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = p + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}
