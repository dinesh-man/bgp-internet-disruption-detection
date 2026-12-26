package correlator

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/validate"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

var update = flag.Bool("update", false, "rewrite the golden files of validation/fixtures")

const fixtures = "../../validation/fixtures"

// TestValidationFixtures feeds the anomalies the detector produced for each
// historical excerpt (its golden file) through the correlator with the default
// rules, checks the incidents against the event's documented expectations and
// compares them, with their evidence hashes, with the reviewed golden file.
func TestValidationFixtures(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join(fixtures, "*", "anomalies.binpb"))
	if len(dirs) == 0 {
		t.Fatal("no validation fixtures found; run the detector's fixture test with -update first")
	}
	for _, f := range dirs {
		dir := filepath.Dir(f)
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			lookups := loadLookups(t, dir)
			e := NewEngine(DefaultRules, lookups)
			for _, a := range loadAnomalies(t, f) {
				e.Apply(a)
			}
			e.Advance()
			_, network := e.changes()
			slices.SortFunc(network, func(a, b *incident) int { return strings.Compare(a.id, b.id) })

			var incidents []validate.Incident
			var text strings.Builder
			nets := map[string]netIncident{}
			var netList []netIncident
			for _, inc := range network {
				w := networkEvidence(inc, lookups, DefaultRules, time.Hour)
				v := validate.Incident{ID: inc.id, Kind: inc.kind, ASN: inc.asn, NewOrigin: inc.newOrigin, Country: lookups.Get(inc.asn).Country,
					StartedAt: inc.startedAt, Peak: inc.peak, EvidenceHash: w.Doc.ContentHash, Summary: inc.summary}
				for _, a := range inc.anomalies {
					v.Prefixes = append(v.Prefixes, a.prefix.String())
				}
				incidents = append(incidents, v)
				if inc.kind == kindVisibility {
					n := netIncident{id: inc.id, asn: inc.asn, country: v.Country, open: inc.open, startedAt: inc.startedAt,
						endedAt: inc.endedAt, peak: inc.peak, current: inc.current, size: inc.networkPrefixes, warming: inc.warming}
					nets[n.id] = n
					netList = append(netList, n)
				}
			}
			countries, _, _ := decideCountries(netList, map[string]*countryIncident{}, lookups.CountryPrefixes(), DefaultRules)
			for _, ci := range countries {
				ci.summary = summariseCountry(ci, nets, lookups)
				w := countryEvidence(ci, nets, lookups, DefaultRules, time.Hour)
				incidents = append(incidents, validate.Incident{ID: ci.id, Kind: kindCountry, Country: ci.country, StartedAt: ci.startedAt,
					Peak: ci.affected, Networks: len(ci.members), EvidenceHash: w.Doc.ContentHash, Summary: ci.summary})
			}
			slices.SortFunc(incidents, func(a, b validate.Incident) int {
				return cmp(a.StartedAt.Compare(b.StartedAt), strings.Compare(a.ID, b.ID))
			})
			for _, inc := range incidents {
				fmt.Fprintf(&text, "%s %s %s peak=%d networks=%d hash=%s\n  %s\n", inc.StartedAt.Format(time.DateTime), inc.Kind,
					subject(inc), inc.Peak, inc.Networks, inc.EvidenceHash[:16], inc.Summary)
			}

			// The incidents documented for the event must be there — with a
			// readable failure — whatever else changed.
			event, err := validate.LoadEvent(filepath.Join("../../validation/events", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range validate.Check(event, incidents) {
				if !r.Passed {
					t.Errorf("%s: %s", r.Title, r.Detail)
				}
			}
			golden(t, filepath.Join(dir, "incidents.txt"), []byte(text.String()))
		})
	}
}

func cmp(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func subject(i validate.Incident) string {
	switch {
	case i.Kind == kindCountry:
		return i.Country
	case i.NewOrigin != 0:
		return fmt.Sprintf("AS%d by AS%d", i.ASN, i.NewOrigin)
	default:
		return fmt.Sprintf("AS%d", i.ASN)
	}
}

type fixtureLookups struct{ fakeLookups }

func (f fixtureLookups) CountryPrefixes() map[string]int {
	out := map[string]int{}
	for asn, n := range f.nets {
		if n.Country != "" {
			out[n.Country] += f.sizes[asn]
		}
	}
	return out
}

func loadLookups(t *testing.T, dir string) fixtureLookups {
	t.Helper()
	l := fixtureLookups{fakeLookups{sizes: map[uint32]int{}, nets: map[uint32]Network{}}}
	b, err := os.ReadFile(filepath.Join(dir, "refdata.json")) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	var nets []struct {
		ASN     uint32 `json:"asn"`
		Name    string `json:"name"`
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(b, &nets); err != nil {
		t.Fatal(err)
	}
	for _, n := range nets {
		l.nets[n.ASN] = Network{Name: n.Name, Org: n.Org, Country: n.Country}
	}
	b, err = os.ReadFile(filepath.Join(dir, "sizes.txt")) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		asn, count, _ := strings.Cut(line, " ")
		a, _ := strconv.ParseUint(asn, 10, 32)
		c, _ := strconv.Atoi(count)
		l.sizes[uint32(a)] += c
	}
	return l
}

func loadAnomalies(t *testing.T, path string) []*routingv1.Anomaly {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	var out []*routingv1.Anomaly
	for len(b) > 0 {
		n, k := binary.Uvarint(b)
		if k <= 0 || int(n) > len(b)-k { //nolint:gosec // bounded by the slice length
			t.Fatal("corrupt anomalies file")
		}
		var a routingv1.Anomaly
		if err := proto.Unmarshal(b[k:k+int(n)], &a); err != nil { //nolint:gosec // bounded above
			t.Fatal(err)
		}
		out = append(out, &a)
		b = b[k+int(n):] //nolint:gosec // bounded above
	}
	return out
}

func golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil { //nolint:gosec // fixture files are meant to be shared
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := range max(len(g), len(w)) {
			if i >= len(g) || i >= len(w) || g[i] != w[i] {
				gl, wl := "(end of file)", "(end of file)"
				if i < len(g) {
					gl = g[i]
				}
				if i < len(w) {
					wl = w[i]
				}
				t.Fatalf("%s differs from the golden file at line %d:\n  got:  %s\n  want: %s\nIf the change is intended, run the tests with -update and review the diff.",
					filepath.Base(path), i+1, gl, wl)
			}
		}
	}
}
