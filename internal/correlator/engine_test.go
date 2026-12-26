package correlator

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

type fakeLookups struct {
	sizes map[uint32]int
	nets  map[uint32]Network
}

func (f fakeLookups) Size(asn uint32) int    { return f.sizes[asn] }
func (f fakeLookups) Get(asn uint32) Network { return f.nets[asn] }
func (f fakeLookups) Siblings(a, b uint32) bool {
	oa, ob := normaliseOrg(f.nets[a].Org), normaliseOrg(f.nets[b].Org)
	return oa != "" && oa == ob
}

var (
	t0        = time.Date(2026, 12, 23, 3, 20, 0, 0, time.UTC)
	testRules = Rules{Share: 0.5, MinPrefixes: 3, LargePrefixes: 30, LargeShare: 0.1, QuietPeriod: 15 * time.Minute, SizeMaxAge: 24 * time.Hour}
	lookups   = fakeLookups{
		sizes: map[uint32]int{64500: 6, 64600: 1000, 64700: 400, 64900: 330, 64910: 290},
		nets: map[uint32]Network{
			64500: {Name: "EXAMPLE-NET", Org: "Example Telecom Ltd", Country: "IN"},
			64511: {Name: "OTHER-NET", Org: "Other Inc", Country: "CN"},
			64512: {Name: "EXAMPLE-2", Org: "example  telecom ltd", Country: "IN"}, // same organisation as AS64500
		},
	}
)

func visibility(asn uint32, i int, started bool, at time.Time) *routingv1.Anomaly {
	a := &routingv1.Anomaly{
		AnomalyId: fmt.Sprintf("v-%d-%d", asn, i), Kind: routingv1.AnomalyKind_ANOMALY_KIND_VISIBILITY_LOSS,
		Prefix: fmt.Sprintf("203.0.%d.0/24", i), OriginAsn: asn,
		StartedAt: timestamppb.New(t0.Add(time.Duration(i) * time.Second)), ObservedAt: timestamppb.New(at),
		Evidence: &routingv1.Anomaly_Visibility{Visibility: &routingv1.VisibilityEvidence{BaselinePeers: 300, VisiblePeers: 10}},
	}
	a.Phase = routingv1.AnomalyPhase_ANOMALY_PHASE_ENDED
	if started {
		a.Phase = routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED
	}
	return a
}

func hijack(asn, newOrigin uint32, i int, rpki routingv1.RpkiState, at time.Time) *routingv1.Anomaly {
	return &routingv1.Anomaly{
		AnomalyId: fmt.Sprintf("o-%d-%d-%d", asn, newOrigin, i), Kind: routingv1.AnomalyKind_ANOMALY_KIND_SUBPREFIX_ORIGIN,
		Phase: routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED, Prefix: fmt.Sprintf("198.51.%d.0/24", i), OriginAsn: asn,
		StartedAt: timestamppb.New(at), ObservedAt: timestamppb.New(at),
		Evidence: &routingv1.Anomaly_Origin{Origin: &routingv1.OriginEvidence{
			ExpectedOrigin: asn, NewOrigin: newOrigin, PeersWithNewOrigin: 200, PeersConsidered: 300, Rpki: rpki,
		}},
	}
}

func openIncidents(e *Engine) []*incident {
	var out []*incident
	for _, n := range e.networks {
		if n.vis != nil {
			out = append(out, n.vis)
		}
		for _, inc := range n.hijacks {
			out = append(out, inc)
		}
	}
	return out
}

func TestVisibilityIncidentLifecycle(t *testing.T) {
	e := NewEngine(testRules, lookups)
	e.Apply(visibility(64500, 1, true, t0))
	e.Apply(visibility(64500, 2, true, t0))
	if len(openIncidents(e)) != 0 {
		t.Fatal("2 of 6 prefixes (33%) must not open an incident")
	}
	e.Apply(visibility(64500, 3, true, t0.Add(time.Minute))) // 3 of 6 = 50%
	inc := e.networks[64500].vis
	// It starts when the rule first held — the third prefix's loss — not at the first.
	if inc == nil || inc.current != 3 || !inc.startedAt.Equal(t0.Add(3*time.Second)) || inc.networkPrefixes != 6 {
		t.Fatalf("want an incident of 3 prefixes starting with the anomaly that crossed the threshold, got %+v", inc)
	}
	e.Apply(visibility(64500, 4, true, t0.Add(2*time.Minute)))
	if inc.current != 4 || inc.peak != 4 {
		t.Fatalf("later anomaly not attached: %+v", inc)
	}

	// Everything recovers by 03:40; a prefix fails again within the quiet period
	// and rejoins the same incident.
	for i := 1; i <= 4; i++ {
		e.Apply(visibility(64500, i, false, t0.Add(20*time.Minute)))
	}
	e.Apply(visibility(64500, 5, true, t0.Add(25*time.Minute)))
	e.Advance()
	if e.networks[64500].vis != inc || inc.current != 1 {
		t.Fatal("re-failure within the quiet period must rejoin the incident")
	}
	e.Apply(visibility(64500, 5, false, t0.Add(30*time.Minute)))
	e.Advance()
	if !inc.open {
		t.Fatal("closed before the quiet period passed")
	}

	e.Apply(visibility(64999, 1, true, t0.Add(46*time.Minute))) // traffic elsewhere moves the watermark on
	e.Advance()
	if inc.open || !inc.endedAt.Equal(t0.Add(30*time.Minute)) || e.networks[64500].vis != nil {
		t.Fatalf("want closed at the last recovery (03:50), got open=%v ended=%v", inc.open, inc.endedAt)
	}
	_, incidents := e.changes()
	// Peak: 4 prefixes at once (the fifth failed after the others had recovered).
	if len(incidents) != 1 || !strings.Contains(incidents[0].summary, "lost visibility of 4 of its 6 prefixes (67%) at peak") {
		t.Fatalf("summary: %q", incidents[0].summary)
	}
	s := incidents[0].summary
	if !strings.Contains(s, "AS64500 (EXAMPLE-NET, IN)") || !strings.Contains(s, "Cause not established") || !strings.Contains(s, "(30m0s)") {
		t.Errorf("summary missing facts or caveat: %q", s)
	}
}

func TestLargeNetworksNeedManyPrefixes(t *testing.T) {
	for name, tc := range map[string]struct {
		asn  uint32
		n    int
		want bool
	}{
		"Amazon-style churn: 60 of 1000 (6%)": {64600, 60, false},
		"Facebook 2021: 43 of 330 (13%)":      {64900, 43, true},
		"29 of 290 (10%): too few prefixes":   {64910, 29, false},
		"unknown size, 29 prefixes":           {64800, 29, false},
		"unknown size, 30 prefixes":           {64800, 30, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := NewEngine(testRules, lookups)
			for i := range tc.n {
				e.Apply(visibility(tc.asn, i, true, t0))
			}
			if got := len(openIncidents(e)) == 1; got != tc.want {
				t.Fatalf("incident opened = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHijackIncidentsAndSiblings(t *testing.T) {
	e := NewEngine(testRules, lookups)
	e.Apply(hijack(64500, 64511, 1, routingv1.RpkiState_RPKI_STATE_INVALID, t0))
	e.Apply(hijack(64500, 64511, 2, routingv1.RpkiState_RPKI_STATE_NOT_FOUND, t0.Add(time.Minute)))
	e.Apply(hijack(64500, 64512, 3, routingv1.RpkiState_RPKI_STATE_NOT_FOUND, t0)) // sibling: same organisation
	incs := openIncidents(e)
	if len(incs) != 1 || incs[0].kind != kindHijack || incs[0].newOrigin != 64511 || incs[0].current != 2 {
		t.Fatalf("want one hijack incident by AS64511 with 2 prefixes, got %+v", incs)
	}
	if st := e.takeStats(); st.Siblings != 1 {
		t.Errorf("sibling not counted: %+v", st)
	}
	_, changed := e.changes()
	s := changed[0].summary
	for _, want := range []string{"Possible hijack or misconfiguration: 2 prefixes of AS64500 (EXAMPLE-NET, IN) announced by AS64511 (OTHER-NET, CN)",
		"RPKI: invalid for 1, not found for 1", "Cause not established"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
}

func TestDuplicatesAndReplaysAreIgnored(t *testing.T) {
	e := NewEngine(testRules, lookups)
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
		e.Apply(visibility(64500, i, true, t0)) // re-delivered
	}
	inc := e.networks[64500].vis
	if inc == nil || inc.current != 3 || len(inc.anomalies) != 3 {
		t.Fatalf("duplicates counted: %+v", inc)
	}
	e.Apply(visibility(64500, 1, false, t0.Add(time.Minute)))
	e.Apply(visibility(64500, 1, true, t0.Add(2*time.Minute))) // detector replay re-detects an ended anomaly
	if inc.current != 2 {
		t.Fatalf("replayed STARTED of an ended anomaly re-opened it: current=%d", inc.current)
	}
	if st := e.takeStats(); st.Duplicates != 4 {
		t.Errorf("duplicates = %d, want 4", st.Duplicates)
	}
}

func TestRestoreContinuesOpenIncident(t *testing.T) {
	e := NewEngine(testRules, lookups)
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
	}
	e.Apply(visibility(64500, 1, false, t0.Add(time.Minute)))
	inc := e.networks[64500].vis

	// Simulate what the store returns after a restart.
	var st State
	c := *inc
	c.anomalies, c.current = nil, 0
	st.incidents = []*incident{&c}
	st.ended = map[string]time.Time{}
	for _, a := range inc.anomalies {
		x := *a
		c.anomalies = append(c.anomalies, &x)
		if x.open() {
			c.current++
		} else {
			st.ended[x.id] = x.endedAt
		}
	}
	r := NewEngine(testRules, lookups)
	r.restore(0, st)
	r.Apply(visibility(64500, 1, true, t0.Add(2*time.Minute))) // replay after restart: ignored
	r.Apply(visibility(64500, 4, true, t0.Add(3*time.Minute)))
	if got := r.networks[64500].vis; got == nil || got.id != inc.id || got.current != 3 {
		t.Fatalf("restored incident not continued: %+v", got)
	}
}

func TestSummaryWhenPeakExceedsNormalSize(t *testing.T) {
	inc := &incident{kind: kindVisibility, asn: 64500, startedAt: t0, open: true, peak: 12, current: 12, networkPrefixes: 11}
	if s := summarise(inc, lookups); !strings.Contains(s, "12 prefixes at peak, at least all 11 it normally announces") {
		t.Fatalf("summary: %q", s)
	}
}

func TestQuietPeriodUsesTheIncidentsOwnPartition(t *testing.T) {
	// Network 64500 is on partition 1; partition 2 races ahead (as in a fast replay).
	e := NewEngine(testRules, lookups)
	e.owner = func(asn uint32) int32 {
		if asn == 64500 {
			return 1
		}
		return 2
	}
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, true, t0))
	}
	for i := 1; i <= 3; i++ {
		e.Apply(visibility(64500, i, false, t0.Add(time.Minute)))
	}
	e.Apply(visibility(64999, 1, true, t0.Add(3*time.Hour))) // another partition, hours ahead
	e.Advance()
	if inc := e.networks[64500].vis; inc == nil || !inc.open {
		t.Fatal("incident closed by another partition's progress")
	}
	e.Apply(visibility(64500, 9, true, t0.Add(10*time.Minute))) // its own partition reaches 03:30, within the quiet period
	e.Advance()
	if inc := e.networks[64500].vis; inc == nil || inc.current != 1 {
		t.Fatal("a prefix failing within the quiet period (by its partition's clock) must rejoin the incident")
	}
}

func TestIncidentsCloseIndependentlyOfBatches(t *testing.T) {
	// The incident becomes quiet at 03:36 (last recovery 03:21 + 15 min); a prefix
	// fails again at 03:37. Whether Advance (end of a batch) runs in between must
	// not matter: the failure comes after the quiet period, so it opens a new incident.
	feed := func(advanceBetween bool) (closed int, newIncident bool) {
		e := NewEngine(testRules, lookups)
		for i := 1; i <= 3; i++ {
			e.Apply(visibility(64500, i, true, t0))
		}
		for i := 1; i <= 3; i++ {
			e.Apply(visibility(64500, i, false, t0.Add(time.Minute)))
		}
		first := e.networks[64500].vis
		if advanceBetween {
			e.Apply(visibility(64999, 1, true, t0.Add(16*time.Minute+30*time.Second)))
			e.Advance()
		}
		for i := 4; i <= 6; i++ {
			e.Apply(visibility(64500, i, true, t0.Add(17*time.Minute)))
		}
		e.Advance()
		return len(e.takeStats().Closed), e.networks[64500].vis != nil && e.networks[64500].vis != first
	}
	c1, n1 := feed(false)
	c2, n2 := feed(true)
	if c1 != 1 || c2 != 1 || !n1 || !n2 {
		t.Fatalf("results differ with batch boundaries: closed %d/%d, new incident %v/%v", c1, c2, n1, n2)
	}
}
