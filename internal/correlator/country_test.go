package correlator

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var countryRules = Rules{Share: 0.5, MinPrefixes: 3, LargePrefixes: 30, LargeShare: 0.1, QuietPeriod: 15 * time.Minute,
	CountryMinNetworks: 3, CountryWindow: 30 * time.Minute, CountryShare: 0.1}

// chad mirrors 22 Dec 2026: eight networks registered in Chad lost visibility in
// the same few seconds.
func chad() []netIncident {
	var out []netIncident
	for i, peak := range []int{7, 4, 7, 3, 3, 7, 7, 16} {
		out = append(out, netIncident{
			id: fmt.Sprintf("td-%d", i), asn: uint32(327000 + i), country: "TD", open: true, //nolint:gosec // test data
			startedAt: t0.Add(time.Duration(i%3) * time.Second), peak: peak, current: peak, size: peak + 1,
		})
	}
	return out
}

func TestCountryIncidentOpensForChadLikeEvent(t *testing.T) {
	changed, opened, _ := decideCountries(chad(), map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules)
	if len(opened) != 1 || len(changed) != 1 {
		t.Fatalf("want one country incident, got opened=%d changed=%d", len(opened), len(changed))
	}
	ci := opened[0]
	if ci.country != "TD" || len(ci.members) != 8 || ci.affected != 54 || ci.current != 54 || !ci.startedAt.Equal(t0) || !ci.open {
		t.Fatalf("unexpected country incident %+v", ci)
	}
	byID := map[string]netIncident{}
	for _, n := range chad() {
		byID[n.id] = n
	}
	s := summariseCountry(ci, byID, lookups)
	for _, want := range []string{"8 networks registered in TD lost visibility at about the same time", "within 2s of each other",
		"54 prefixes, 77% of the 70", "Cause not established"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
}

func TestCountryRuleIgnoresChurnInLargeCountries(t *testing.T) {
	var br []netIncident
	for i := range 16 { // 16 Brazilian networks within 30 minutes, ~200 prefixes of ~30,000
		br = append(br, netIncident{id: fmt.Sprintf("br-%d", i), asn: uint32(260000 + i), country: "BR", open: true, //nolint:gosec // test data
			startedAt: t0.Add(time.Duration(i) * time.Minute), peak: 12, current: 12})
	}
	spread := chad()
	for i := range spread {
		spread[i].startedAt = t0.Add(time.Duration(i) * time.Hour) // same networks, hours apart
	}
	for name, tc := range map[string]struct {
		nets   []netIncident
		totals map[string]int
	}{
		"large country, small share":  {br, map[string]int{"BR": 30000}},
		"small country, not together": {spread, map[string]int{"TD": 70}},
		"two networks only":           {chad()[:2], map[string]int{"TD": 20}},
		"country size unknown":        {chad(), map[string]int{}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, opened, _ := decideCountries(tc.nets, map[string]*countryIncident{}, tc.totals, countryRules); len(opened) != 0 {
				t.Fatalf("country incident opened: %+v", opened[0])
			}
		})
	}
}

func TestCountryIncidentGrowsAndCloses(t *testing.T) {
	nets := chad()
	_, opened, _ := decideCountries(nets, map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules)
	ci := opened[0]
	open := map[string]*countryIncident{"TD": ci}

	// Another Chadian network fails ten minutes later and joins.
	late := netIncident{id: "td-late", asn: 327999, country: "TD", open: true, startedAt: t0.Add(10 * time.Minute), peak: 5, current: 5}
	nets = append(nets, late)
	if _, o, _ := decideCountries(nets, open, map[string]int{"TD": 70}, countryRules); len(o) != 0 || len(ci.members) != 9 || ci.affected != 59 {
		t.Fatalf("late network did not join: members %d affected %d", len(ci.members), ci.affected)
	}

	// All member incidents close; the last at 03:45.
	for i := range nets {
		nets[i].open, nets[i].current, nets[i].endedAt = false, 0, t0.Add(time.Duration(20+i)*time.Minute)
	}
	_, _, closed := decideCountries(nets, open, map[string]int{"TD": 70}, countryRules)
	if len(closed) != 1 || ci.open || !ci.endedAt.Equal(t0.Add(28*time.Minute)) {
		t.Fatalf("want closed at the last member's end, got open=%v ended=%v", ci.open, ci.endedAt)
	}
}

func TestContentHashIsStableAndCoversFacts(t *testing.T) {
	inc := &incident{id: "x", kind: kindVisibility, asn: 64500, startedAt: t0, open: true, networkPrefixes: 6, current: 2, peak: 2}
	for i, p := range []string{"203.0.113.0/24", "203.0.112.0/24"} {
		inc.anomalies = append(inc.anomalies, &anomaly{id: fmt.Sprintf("a%d", i), prefix: netip.MustParsePrefix(p), kind: kindVisibility,
			startedAt: t0, baseline: 300, visible: 10})
	}
	a := networkEvidence(inc, lookups, testRules, 365*24*time.Hour)

	// Same facts in another order, different names and report text: same hash.
	inc.anomalies[0], inc.anomalies[1] = inc.anomalies[1], inc.anomalies[0]
	inc.summary = "reworded"
	renamed := fakeLookups{sizes: lookups.sizes, nets: map[uint32]Network{64500: {Name: "RENAMED"}}}
	if b := networkEvidence(inc, renamed, testRules, time.Hour); a.Doc.ContentHash != b.Doc.ContentHash || len(a.Doc.ContentHash) != 64 {
		t.Fatalf("hash changed with order, names or text: %s vs %s", a.Doc.ContentHash, b.Doc.ContentHash)
	}
	// A measurement changes: different hash.
	inc.anomalies[0].visible = 11
	if c := networkEvidence(inc, lookups, testRules, time.Hour); c.Doc.ContentHash == a.Doc.ContentHash {
		t.Fatal("hash did not change with the evidence")
	}
	// Closing sets the expiry from the retention period and adds a closed event.
	inc.open, inc.endedAt = false, t0.Add(time.Hour)
	d := networkEvidence(inc, lookups, testRules, 365*24*time.Hour)
	if d.Doc.ExpiresAt == nil || !d.Doc.ExpiresAt.Equal(t0.Add(time.Hour+365*24*time.Hour)) || d.Timeline[len(d.Timeline)-1].Event != "closed" {
		t.Fatalf("closed evidence: expires %v, timeline %+v", d.Doc.ExpiresAt, d.Timeline)
	}
}

func TestSummaryReportsNewNormal(t *testing.T) {
	e := NewEngine(testRules, lookups)
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
	}
	end := visibility(64500, 1, false, t0.Add(25*time.Hour))
	end.Resolution = 2 // RESOLUTION_NEW_NORMAL
	e.Apply(end)
	_, incs := e.changes()
	if !strings.Contains(incs[0].summary, "1 prefix was still not announced after 24 hours") {
		t.Fatalf("summary: %q", incs[0].summary)
	}
}

func TestCountryRuleDoesNotDependOnWhenTheRollupRuns(t *testing.T) {
	// In a fast replay the member incidents may all have closed before the rollup
	// first sees them; the result must be the same country incident, closed.
	nets := chad()
	for i := range nets {
		nets[i].open, nets[i].current, nets[i].endedAt = false, 0, t0.Add(time.Duration(30+i)*time.Minute)
	}
	_, opened, closed := decideCountries(nets, map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules)
	if len(opened) != 1 || len(closed) != 1 || opened[0] != closed[0] {
		t.Fatalf("want one country incident opened and closed in the same run, got opened=%d closed=%d", len(opened), len(closed))
	}
	ci := opened[0]
	live, _, _ := decideCountries(chad(), map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules)
	if ci.id != live[0].id || len(ci.members) != 8 || !ci.endedAt.Equal(t0.Add(37*time.Minute)) {
		t.Fatalf("replay result differs from live: id %s vs %s, members %d, ended %v", ci.id, live[0].id, len(ci.members), ci.endedAt)
	}

	// Incidents already in a country incident never form a second one.
	for i := range nets {
		nets[i].member = true
	}
	if _, o, _ := decideCountries(nets, map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules); len(o) != 0 {
		t.Fatal("members of an existing country incident formed another one")
	}

	// A network failing after every member ended does not join.
	_, opened, _ = decideCountries(append(chad(), netIncident{}), map[string]*countryIncident{}, map[string]int{"TD": 70}, countryRules)
	open := map[string]*countryIncident{"TD": opened[0]}
	late := netIncident{id: "td-after", asn: 327998, country: "TD", open: true, startedAt: t0.Add(2 * time.Hour), peak: 5, current: 5}
	ended := chad()
	for i := range ended {
		ended[i].open, ended[i].endedAt, ended[i].member = false, t0.Add(time.Hour), true
	}
	decideCountries(append(ended, late), open, map[string]int{"TD": 70}, countryRules)
	if slices.Contains(opened[0].members, "td-after") {
		t.Fatal("a network failing after the country incident ended joined it")
	}
}
