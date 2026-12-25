package correlator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const kindCountry = "country_visibility_loss"

// netIncident is a network visibility incident as seen by the country rollup.
type netIncident struct {
	id        string
	asn       uint32
	country   string
	open      bool
	startedAt time.Time
	endedAt   time.Time
	peak      int
	current   int
	size      int
	warming   bool
}

// countryIncident is several networks of one country losing visibility at about
// the same time.
type countryIncident struct {
	id              string
	country         string
	open            bool
	startedAt       time.Time
	endedAt         time.Time
	members         []string // network incident IDs
	countryPrefixes int
	peak            int // most prefixes affected at once (sum of members' current)
	current         int
	affected        int // sum of members' peaks
	warming         bool
	summary         string
	evidenceHash    string
}

// decideCountries applies the country rule to the open network incidents. An
// open country incident gains further networks of its country whose incidents
// start no earlier than one window before it, and closes when all its members
// have closed. Otherwise a new one opens when at least CountryMinNetworks
// networks of a country start incidents within CountryWindow of each other and
// together hold at least CountryShare of the country's normal prefixes. It returns
// the country incidents that changed, and those that opened and closed.
func decideCountries(nets []netIncident, open map[string]*countryIncident, totals map[string]int, r Rules) (changed, opened, closed []*countryIncident) {
	byID := map[string]netIncident{}
	byCountry := map[string][]netIncident{}
	for _, n := range nets {
		byID[n.id] = n
		if n.open && n.country != "" {
			byCountry[n.country] = append(byCountry[n.country], n)
		}
	}
	countries := make([]string, 0, len(byCountry)+len(open))
	for c := range byCountry {
		countries = append(countries, c)
	}
	for c := range open {
		if _, ok := byCountry[c]; !ok {
			countries = append(countries, c)
		}
	}
	slices.Sort(countries)

	for _, country := range countries {
		cands := byCountry[country]
		slices.SortFunc(cands, func(a, b netIncident) int { return a.startedAt.Compare(b.startedAt) })
		ci := open[country]
		if ci == nil {
			ci = newCountryIncident(country, cands, totals[country], r)
			if ci == nil {
				continue
			}
			opened = append(opened, ci)
		} else {
			for _, n := range cands {
				if !slices.Contains(ci.members, n.id) && !n.startedAt.Before(ci.startedAt.Add(-r.CountryWindow)) {
					ci.members = append(ci.members, n.id)
				}
			}
		}
		ci.current, ci.affected = 0, 0
		anyOpen := false
		var lastEnd time.Time
		for _, id := range ci.members {
			n := byID[id]
			ci.affected += n.peak
			ci.warming = ci.warming || n.warming
			if n.open {
				anyOpen = true
				ci.current += n.current
			} else if n.endedAt.After(lastEnd) {
				lastEnd = n.endedAt
			}
		}
		ci.peak = max(ci.peak, ci.current)
		if !anyOpen {
			ci.open, ci.endedAt = false, lastEnd
			closed = append(closed, ci)
		}
		changed = append(changed, ci)
	}
	return changed, opened, closed
}

// newCountryIncident looks for a window of CountryWindow in which enough networks
// of the country started incidents and together hold enough of its prefixes.
func newCountryIncident(country string, cands []netIncident, total int, r Rules) *countryIncident {
	if total <= 0 {
		return nil
	}
	for i := range cands {
		networks := map[uint32]bool{}
		prefixes := 0
		var members []string
		for j := i; j < len(cands) && cands[j].startedAt.Sub(cands[i].startedAt) <= r.CountryWindow; j++ {
			if !networks[cands[j].asn] {
				networks[cands[j].asn] = true
				prefixes += max(cands[j].peak, 0)
			}
			members = append(members, cands[j].id)
		}
		if len(networks) >= r.CountryMinNetworks && float64(prefixes) >= r.CountryShare*float64(total) {
			start := cands[i].startedAt
			h := sha256.Sum256([]byte(kindCountry + "\x00" + country + "\x00" + fmt.Sprint(start.UnixNano())))
			return &countryIncident{
				id: hex.EncodeToString(h[:16]), country: country, open: true, startedAt: start,
				members: members, countryPrefixes: total,
			}
		}
	}
	return nil
}

// summariseCountry writes a country incident's plain-language report.
func summariseCountry(ci *countryIncident, nets map[string]netIncident, l Lookups) string {
	var names []string
	var first, last time.Time
	for _, id := range ci.members {
		n := nets[id]
		names = append(names, describe(n.asn, l))
		if first.IsZero() || n.startedAt.Before(first) {
			first = n.startedAt
		}
		if n.startedAt.After(last) {
			last = n.startedAt
		}
	}
	slices.Sort(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d networks registered in %s lost visibility at about the same time — their incidents began within %s of each other, from %s",
		len(ci.members), ci.country, last.Sub(first).Round(time.Second), clock(ci.startedAt))
	if !ci.open {
		fmt.Fprintf(&b, " until %s (%s)", clock(ci.endedAt), ci.endedAt.Sub(ci.startedAt).Round(time.Minute))
	}
	share := 0.0
	if ci.countryPrefixes > 0 {
		share = 100 * min(1, float64(ci.affected)/float64(ci.countryPrefixes))
	}
	fmt.Fprintf(&b, ". Together they lost visibility of %d prefixes, %.0f%% of the %d the country's networks normally announce. Networks: %s.",
		ci.affected, share, ci.countryPrefixes, strings.Join(names, "; "))
	b.WriteString(" Cause not established; BGP visibility alone does not prove that users lost connectivity.")
	if ci.warming {
		b.WriteString(" The detector's state was still warming up, so treat this with lower confidence.")
	}
	return b.String()
}

// EvidenceSaver writes evidence documents.
type EvidenceSaver interface {
	Save(ctx context.Context, writes []EvidenceWrite) error
}

// CountryLookups adds country totals to Lookups.
type CountryLookups interface {
	Lookups
	CountryPrefixes() map[string]int
}

// CountryRollup builds country incidents from the network incidents written by
// every correlator instance. A country's networks are owned by different
// instances, so this runs over the database once a minute; a PostgreSQL advisory
// lock lets only one instance do it at a time, and all writes are idempotent.
type CountryRollup struct {
	Pool      *pgxpool.Pool
	Evidence  EvidenceSaver
	Lookups   CountryLookups
	Rules     Rules
	Retention time.Duration
	Metrics   *Metrics
	Log       *slog.Logger
}

// Run performs the rollup every interval until ctx is cancelled.
func (c *CountryRollup) Run(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := c.once(ctx); err != nil && ctx.Err() == nil {
				c.Log.Warn("country rollup failed", "error", err)
			}
		}
	}
}

func (c *CountryRollup) once(ctx context.Context) error {
	tx, err := c.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('correlator.country-rollup'))`).Scan(&locked); err != nil || !locked {
		return err // another instance is running it
	}

	open, err := loadOpenCountries(ctx, tx)
	if err != nil {
		return err
	}
	nets, err := loadNetIncidents(ctx, tx)
	if err != nil {
		return err
	}
	changed, opened, closed := decideCountries(nets, open, c.Lookups.CountryPrefixes(), c.Rules)
	if len(changed) == 0 {
		return tx.Commit(ctx)
	}
	byID := map[string]netIncident{}
	for _, n := range nets {
		byID[n.id] = n
	}
	writes := make([]EvidenceWrite, 0, len(changed))
	for _, ci := range changed {
		ci.summary = summariseCountry(ci, byID, c.Lookups)
		w := countryEvidence(ci, byID, c.Lookups, c.Rules, c.Retention)
		ci.evidenceHash = w.Doc.ContentHash
		writes = append(writes, w)
	}
	if err := c.Evidence.Save(ctx, writes); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, ci := range changed {
		var endedAt any
		if !ci.open {
			endedAt = ci.endedAt
		}
		batch.Queue(`
			INSERT INTO incidents.incidents (id, kind, status, asn, country, started_at, ended_at, network_prefixes,
				affected_prefixes, current_prefixes, peak_prefixes, networks, warming_up, summary, evidence_hash)
			VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (id) DO UPDATE SET status = excluded.status, ended_at = excluded.ended_at,
				affected_prefixes = excluded.affected_prefixes, current_prefixes = excluded.current_prefixes,
				peak_prefixes = excluded.peak_prefixes, networks = excluded.networks, warming_up = excluded.warming_up,
				summary = excluded.summary, evidence_hash = excluded.evidence_hash, updated_at = now()`,
			ci.id, kindCountry, status(ci.open), ci.country, ci.startedAt, endedAt, ci.countryPrefixes,
			ci.affected, ci.current, ci.peak, len(ci.members), ci.warming, ci.summary, ci.evidenceHash)
		for _, m := range ci.members {
			batch.Queue(`INSERT INTO incidents.country_members (country_incident_id, incident_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, ci.id, m)
		}
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("save country incidents: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	c.Metrics.Incidents.WithLabelValues("country_opened").Add(float64(len(opened)))
	c.Metrics.Incidents.WithLabelValues("country_closed").Add(float64(len(closed)))
	for _, ci := range opened {
		c.Log.Info("country incident opened", "id", ci.id, "country", ci.country, "summary", ci.summary)
	}
	for _, ci := range closed {
		c.Log.Info("country incident closed", "id", ci.id, "country", ci.country, "summary", ci.summary)
	}
	return nil
}

func loadOpenCountries(ctx context.Context, tx pgx.Tx) (map[string]*countryIncident, error) {
	open := map[string]*countryIncident{}
	rows, err := tx.Query(ctx, `
		SELECT id, country, started_at, coalesce(network_prefixes, 0), peak_prefixes, warming_up
		FROM incidents.incidents WHERE kind = $1 AND status = 'open'`, kindCountry)
	if err != nil {
		return nil, fmt.Errorf("load country incidents: %w", err)
	}
	var ci countryIncident
	if _, err := pgx.ForEachRow(rows, []any{&ci.id, &ci.country, &ci.startedAt, &ci.countryPrefixes, &ci.peak, &ci.warming}, func() error {
		c := ci
		c.open = true
		open[c.country] = &c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("load country incidents: %w", err)
	}
	rows, err = tx.Query(ctx, `
		SELECT c.country, m.incident_id FROM incidents.country_members m
		JOIN incidents.incidents c ON c.id = m.country_incident_id WHERE c.kind = $1 AND c.status = 'open'`, kindCountry)
	if err != nil {
		return nil, fmt.Errorf("load country members: %w", err)
	}
	var country, member string
	_, err = pgx.ForEachRow(rows, []any{&country, &member}, func() error {
		if ci := open[country]; ci != nil {
			ci.members = append(ci.members, member)
		}
		return nil
	})
	return open, err
}

// loadNetIncidents reads open network visibility incidents and the members of
// open country incidents.
func loadNetIncidents(ctx context.Context, tx pgx.Tx) ([]netIncident, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, asn, country, status = 'open', started_at, coalesce(ended_at, started_at),
			peak_prefixes, current_prefixes, coalesce(network_prefixes, 0), warming_up
		FROM incidents.incidents
		WHERE kind = 'visibility_loss' AND country IS NOT NULL AND (status = 'open' OR id IN (
			SELECT m.incident_id FROM incidents.country_members m
			JOIN incidents.incidents c ON c.id = m.country_incident_id WHERE c.status = 'open'))`)
	if err != nil {
		return nil, fmt.Errorf("load network incidents: %w", err)
	}
	var (
		out []netIncident
		n   netIncident
		asn int64
	)
	_, err = pgx.ForEachRow(rows, []any{&n.id, &asn, &n.country, &n.open, &n.startedAt, &n.endedAt, &n.peak, &n.current, &n.size, &n.warming}, func() error {
		c := n
		c.asn = uint32(asn) //nolint:gosec // stored from a uint32
		out = append(out, c)
		return nil
	})
	return out, err
}

// countryEvidence builds a country incident's evidence document.
func countryEvidence(ci *countryIncident, nets map[string]netIncident, l Lookups, r Rules, retention time.Duration) EvidenceWrite {
	rules := ruleEvidence(r)
	rules.Country = fmt.Sprintf("min_networks=%d window=%s share=%.2f", r.CountryMinNetworks, r.CountryWindow, r.CountryShare)
	doc := Evidence{
		ID: ci.id, Kind: kindCountry, Status: status(ci.open), Country: ci.country, StartedAt: ci.startedAt.UTC(),
		Rules: rules, NetworkPrefixes: ci.countryPrefixes, AffectedPrefixes: ci.affected, CurrentPrefixes: ci.current,
		PeakPrefixes: ci.peak, Summary: ci.summary, UpdatedAt: time.Now().UTC(),
	}
	timeline := []TimelineEntry{{At: doc.StartedAt, Event: "opened"}}
	for _, id := range ci.members {
		n := nets[id]
		doc.Members = append(doc.Members, MemberEvidence{
			IncidentID: id, ASN: n.asn, Name: l.Get(n.asn).Name, StartedAt: n.startedAt.UTC(), PeakPrefixes: n.peak, NetworkPrefixes: n.size,
		})
		timeline = append(timeline, TimelineEntry{At: n.startedAt.UTC(), Event: "network_affected", MemberID: id})
	}
	slices.SortFunc(doc.Members, func(a, b MemberEvidence) int { return strings.Compare(a.IncidentID, b.IncidentID) })
	closeEvidence(&doc, ci.open, ci.endedAt, retention, &timeline)
	doc.ContentHash = contentHash(doc)
	return EvidenceWrite{Doc: doc, Timeline: timeline}
}
