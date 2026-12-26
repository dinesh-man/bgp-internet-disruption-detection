// Package validate checks the incidents of a historical replay against what is
// publicly known about the event, and that replaying the same data reproduces
// the same evidence.
package validate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Event describes a historical event and the incidents a correct pipeline must
// produce for it.
type Event struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Sources     []string      `json:"sources"`
	Expect      []Expectation `json:"expect"`
}

// Expectation is one incident that must be found.
type Expectation struct {
	Title          string    `json:"title"`
	Kind           string    `json:"kind"` // visibility_loss, possible_hijack or country_visibility_loss
	ASN            uint32    `json:"asn,omitempty"`
	NewOrigin      uint32    `json:"new_origin,omitempty"`
	Country        string    `json:"country,omitempty"`
	Reference      time.Time `json:"reference_time"` // when the event is known to have begun
	MaxDelay       Duration  `json:"max_delay"`      // the incident must start within this time of Reference
	MinPrefixes    int       `json:"min_prefixes,omitempty"`
	MinNetworks    int       `json:"min_networks,omitempty"`
	MustIncludePfx string    `json:"must_include_prefix,omitempty"`
}

// Duration is a time.Duration written as "30m" in JSON.
type Duration time.Duration

// UnmarshalJSON parses "30m".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}

// LoadEvent reads an event file.
func LoadEvent(path string) (Event, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path given by the operator
	if err != nil {
		return Event{}, err
	}
	var e Event
	if err := json.Unmarshal(b, &e); err != nil {
		return Event{}, fmt.Errorf("%s: %w", path, err)
	}
	return e, nil
}

// Incident is a replayed incident as stored in PostgreSQL.
type Incident struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	ASN          uint32    `json:"asn,omitempty"`
	NewOrigin    uint32    `json:"new_origin,omitempty"`
	Country      string    `json:"country,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	Peak         int       `json:"peak_prefixes"`
	Networks     int       `json:"networks,omitempty"`
	EvidenceHash string    `json:"evidence_hash"`
	Summary      string    `json:"summary"`
	Prefixes     []string  `json:"-"` // the incident's prefixes, for must_include_prefix
}

// LoadIncidents reads every incident of the replay database.
func LoadIncidents(ctx context.Context, pool *pgxpool.Pool) ([]Incident, error) {
	rows, err := pool.Query(ctx, `
		SELECT i.id, i.kind, coalesce(i.asn, 0), coalesce(i.new_origin, 0), coalesce(i.country, ''), i.started_at,
			i.peak_prefixes, coalesce(i.networks, 0), coalesce(i.evidence_hash, ''), i.summary,
			coalesce((SELECT array_agg(host(a.prefix) || '/' || masklen(a.prefix)) FROM incidents.anomalies a WHERE a.incident_id = i.id), '{}')
		FROM incidents.incidents i ORDER BY i.started_at, i.id`)
	if err != nil {
		return nil, err
	}
	var (
		out            []Incident
		inc            Incident
		asn, newOrigin int64
	)
	_, err = pgx.ForEachRow(rows, []any{&inc.ID, &inc.Kind, &asn, &newOrigin, &inc.Country, &inc.StartedAt, &inc.Peak,
		&inc.Networks, &inc.EvidenceHash, &inc.Summary, &inc.Prefixes}, func() error {
		c := inc
		c.ASN, c.NewOrigin = uint32(asn), uint32(newOrigin) //nolint:gosec // stored from uint32s
		c.StartedAt = c.StartedAt.UTC()
		out = append(out, c)
		return nil
	})
	return out, err
}

// Result is the outcome of one expectation.
type Result struct {
	Title    string    `json:"title"`
	Passed   bool      `json:"passed"`
	Detail   string    `json:"detail"`
	Incident *Incident `json:"incident,omitempty"`
	DelaySec float64   `json:"delay_seconds,omitempty"` // incident start minus reference time
}

// Check evaluates every expectation against the incidents.
func Check(e Event, incidents []Incident) []Result {
	out := make([]Result, 0, len(e.Expect))
	for _, x := range e.Expect {
		out = append(out, check(x, incidents))
	}
	return out
}

func check(x Expectation, incidents []Incident) Result {
	r := Result{Title: x.Title}
	var near []string
	for i := range incidents {
		inc := &incidents[i]
		if inc.Kind != x.Kind || (x.ASN != 0 && inc.ASN != x.ASN) || (x.NewOrigin != 0 && inc.NewOrigin != x.NewOrigin) ||
			(x.Country != "" && inc.Country != x.Country) {
			continue
		}
		delay := inc.StartedAt.Sub(x.Reference)
		switch {
		case delay < -time.Duration(x.MaxDelay) || delay > time.Duration(x.MaxDelay):
			near = append(near, fmt.Sprintf("starts %s, %s from the reference", inc.StartedAt.Format(time.RFC3339), delay.Round(time.Second)))
		case inc.Peak < x.MinPrefixes:
			near = append(near, fmt.Sprintf("only %d prefixes (need %d)", inc.Peak, x.MinPrefixes))
		case inc.Networks < x.MinNetworks:
			near = append(near, fmt.Sprintf("only %d networks (need %d)", inc.Networks, x.MinNetworks))
		case x.MustIncludePfx != "" && !slices.Contains(inc.Prefixes, x.MustIncludePfx):
			near = append(near, "does not include "+x.MustIncludePfx)
		default:
			r.Passed, r.Incident, r.DelaySec = true, inc, delay.Seconds()
			r.Detail = fmt.Sprintf("found: started %s (%+.0fs from the reference), %d prefixes", inc.StartedAt.Format("2006-01-02 15:04:05 UTC"),
				delay.Seconds(), inc.Peak)
			if inc.Networks > 0 {
				r.Detail += fmt.Sprintf(", %d networks", inc.Networks)
			}
			return r
		}
	}
	r.Detail = "no matching incident"
	if len(near) > 0 {
		r.Detail += "; closest candidates: " + strings.Join(near, "; ")
	}
	return r
}

// Reproducible compares two runs' evidence hashes, incident by incident, and
// describes any difference.
func Reproducible(prev, cur []Incident) (bool, string) {
	hashes := func(in []Incident) map[string]string {
		m := make(map[string]string, len(in))
		for _, i := range in {
			m[i.ID] = i.EvidenceHash
		}
		return m
	}
	a, b := hashes(prev), hashes(cur)
	var diffs []string
	for id, h := range a {
		switch hb, ok := b[id]; {
		case !ok:
			diffs = append(diffs, "missing in this run: "+id)
		case hb != h:
			diffs = append(diffs, "different evidence: "+id)
		}
	}
	for id := range b {
		if _, ok := a[id]; !ok {
			diffs = append(diffs, "new in this run: "+id)
		}
	}
	slices.Sort(diffs)
	if len(diffs) == 0 {
		return true, fmt.Sprintf("all %d incidents have identical evidence hashes", len(a))
	}
	if len(diffs) > 10 {
		diffs = append(diffs[:10], fmt.Sprintf("… and %d more", len(diffs)-10))
	}
	return false, strings.Join(diffs, "\n")
}
