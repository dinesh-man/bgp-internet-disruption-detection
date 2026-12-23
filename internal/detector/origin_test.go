package detector

import (
	"bufio"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func vrps(t *testing.T, csv string) *vrpSet {
	t.Helper()
	s, err := parseVRPs(bufio.NewScanner(strings.NewReader("ASN,IP Prefix,Max Length,Trust Anchor\n"+csv)), time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRPKIValidation(t *testing.T) {
	s := vrps(t, "AS64500,203.0.112.0/22,23,apnic\nAS64501,203.0.112.0/22,24,apnic\nAS0,198.51.100.0/24,24,arin\n")
	tests := []struct {
		prefix string
		origin uint32
		want   rpkiState
	}{
		{"203.0.112.0/22", 64500, rpkiValid},
		{"203.0.112.0/23", 64500, rpkiValid},   // within max length 23
		{"203.0.113.0/24", 64500, rpkiInvalid}, // too specific for AS64500's record...
		{"203.0.113.0/24", 64501, rpkiValid},   // ...but authorised for AS64501's
		{"203.0.112.0/22", 64511, rpkiInvalid}, // covered, origin not authorised
		{"198.51.100.0/24", 64500, rpkiInvalid},
		{"192.0.2.0/24", 64500, rpkiNotFound},
		{"203.0.112.0/22", 0, rpkiInvalid}, // unknown origin can never be valid
	}
	for _, tt := range tests {
		if got := s.validate(netip.MustParsePrefix(tt.prefix), tt.origin); got != tt.want {
			t.Errorf("validate(%s, AS%d) = %d, want %d", tt.prefix, tt.origin, got, tt.want)
		}
	}
	var none *vrpSet
	if none.validate(netip.MustParsePrefix("192.0.2.0/24"), 1) != rpkiUnknown {
		t.Error("no RPKI data must give unknown")
	}
	if s.count != 3 {
		t.Errorf("count = %d", s.count)
	}
	for _, bad := range []string{"AS1,192.0.2.0/24,16,ta\n", "ASx,192.0.2.0/24,24,ta\n", "AS1,nonsense,24,ta\n", "AS1\n"} {
		if _, err := parseVRPs(bufio.NewScanner(strings.NewReader(bad)), time.Now()); err == nil {
			t.Errorf("parseVRPs(%q) accepted bad input", bad)
		}
	}
}

// announceFrom makes peers [from, to) announce prefix with origin and path at t.
func announceFrom(p *partitionState, keys []peerKey, from, to int, prefix netip.Prefix, origin uint32, path []uint32, t int64, r rules) []transition {
	var out []transition
	for i := from; i < to; i++ {
		out = append(out, p.announce(prefix, keys[i], origin, path, t, r)...)
	}
	return out
}

func originTransitions(trs []transition) []transition {
	var out []transition
	for _, tr := range trs {
		if tr.kind != kindVisibility {
			out = append(out, tr)
		}
	}
	return out
}

func TestOriginChangeStartsAndEnds(t *testing.T) {
	p, keys, prefix := newTestState(20)
	var got []transition
	emit := func(tr transition) { got = append(got, tr) }

	// 6 of 20 peers (30%) now reach the prefix via AS64511, with AS64500 nowhere in the path.
	if trs := originTransitions(announceFrom(p, keys, 0, 6, prefix, 64511, []uint32{3356, 64511}, at(0), testRules)); len(trs) != 0 {
		t.Fatal("origin anomaly before the hold time")
	}
	p.advance(at(60), testRules, emit)
	if len(got) != 1 {
		t.Fatalf("want one origin anomaly, got %+v", got)
	}
	tr := got[0]
	if tr.kind != kindOrigin || !tr.started || tr.origin != 64500 || tr.newOrigin != 64511 || tr.visible != 6 ||
		tr.baseline != 20 || tr.rpki != rpkiUnknown || tr.inPath || tr.startedAt != at(0) {
		t.Fatalf("unexpected transition %+v", tr)
	}

	// The peers return to the legitimate origin: ends after the hold time, same ID.
	announceFrom(p, keys, 0, 6, prefix, 64500, []uint32{3356, 64500}, at(100), testRules)
	p.advance(at(159), testRules, emit)
	if len(got) != 1 {
		t.Fatal("ended before the hold time")
	}
	p.advance(at(160), testRules, emit)
	if len(got) != 2 || got[1].started || got[1].id() != got[0].id() {
		t.Fatalf("want ENDED with the same ID, got %+v", got)
	}
	if len(p.alt) != 0 || len(p.altWatch) != 0 {
		t.Error("alternate origin not cleaned up")
	}
}

func TestOriginChangeBelowThresholdIgnored(t *testing.T) {
	p, keys, prefix := newTestState(20)
	announceFrom(p, keys, 0, 3, prefix, 64511, nil, at(0), testRules) // 3 peers: below the minimum of 5
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestLegitimateOriginsAreSuppressed(t *testing.T) {
	for name, tc := range map[string]struct {
		path       []uint32
		vrps       string
		rpkiReason bool
	}{
		"RPKI-valid new origin":           {path: []uint32{3356, 64511}, vrps: "AS64511,203.0.113.0/24,24,apnic\n", rpkiReason: true},
		"customer of the expected origin": {path: []uint32{3356, 64500, 64511}},
	} {
		t.Run(name, func(t *testing.T) {
			p, keys, prefix := newTestState(20)
			var reasons []bool
			r := testRules
			r.onSuppress = func(rpkiValid bool) { reasons = append(reasons, rpkiValid) }
			if tc.vrps != "" {
				r.vrps = vrps(t, tc.vrps)
			}
			announceFrom(p, keys, 0, 8, prefix, 64511, tc.path, at(0), r)
			var got []transition
			p.advance(at(120), r, func(tr transition) { got = append(got, tr) })
			if len(got) != 0 {
				t.Fatalf("legitimate origin reported: %+v", got)
			}
			if len(reasons) != 1 || reasons[0] != tc.rpkiReason {
				t.Fatalf("suppression reasons = %v", reasons)
			}
		})
	}
}

func TestRPKIInvalidOriginIsReportedWithEvidence(t *testing.T) {
	p, keys, prefix := newTestState(20)
	r := testRules
	r.vrps = vrps(t, "AS64500,203.0.112.0/22,24,apnic\n")
	announceFrom(p, keys, 0, 8, prefix, 64511, []uint32{174, 64511}, at(0), r)
	var got []transition
	p.advance(at(60), r, func(tr transition) { got = append(got, tr) })
	if len(got) != 1 || got[0].rpki != rpkiInvalid {
		t.Fatalf("want one anomaly labelled RPKI-invalid, got %+v", got)
	}
}

func TestBaselineMultiOriginIsNotAnAnomaly(t *testing.T) {
	p, keys, prefix := newTestState(20)
	for i := range 5 {
		p.addSnapshotRoute(prefix, i, 64502) // anycast: a second origin already in the snapshot
	}
	announceFrom(p, keys, 0, 10, prefix, 64502, nil, at(0), testRules)
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if len(got) != 0 || len(p.alt) != 0 {
		t.Fatalf("known origin treated as unexpected: %+v", got)
	}
}

func TestSubprefixHijack(t *testing.T) {
	p, keys, _ := newTestState(20)
	p.covering.Insert(netip.MustParsePrefix("203.0.112.0/22"), coverEntry{origin: 64500, peers: 20})
	piece := netip.MustParsePrefix("203.0.114.0/24")

	// The block owner announcing a more specific is normal.
	other := netip.MustParsePrefix("203.0.115.0/24")
	announceFrom(p, keys, 0, 10, other, 64500, []uint32{3356, 64500}, at(0), testRules)
	// Another network announcing a piece of the block, seen by 6 of 20 full-table peers.
	announceFrom(p, keys, 0, 6, piece, 64511, []uint32{174, 64511}, at(0), testRules)

	var got []transition
	p.advance(at(60), testRules, func(tr transition) { got = append(got, tr) })
	if len(got) != 1 {
		t.Fatalf("want one sub-prefix anomaly, got %+v", got)
	}
	tr := got[0]
	if tr.kind != kindSubprefix || tr.prefix != piece || tr.origin != 64500 || tr.newOrigin != 64511 ||
		tr.covering != netip.MustParsePrefix("203.0.112.0/22") || tr.baseline != 20 || tr.visible != 6 {
		t.Fatalf("unexpected transition %+v", tr)
	}
}

func TestCheckpointKeepsOriginState(t *testing.T) {
	p, keys, prefix := newTestState(20)
	p.covering.Insert(netip.MustParsePrefix("203.0.112.0/22"), coverEntry{origin: 64500, peers: 20})
	for i := range 3 {
		p.addSnapshotRoute(prefix, i, 64502)
	}
	announceFrom(p, keys, 0, 8, prefix, 64511, nil, at(0), testRules)
	announceFrom(p, keys, 0, 6, netip.MustParsePrefix("203.0.114.0/24"), 64512, nil, at(0), testRules)
	p.advance(at(60), testRules, func(transition) {})

	data, err := encodeCheckpoint(Checkpoint{partitions: 6, state: p})
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeCheckpoint(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	q := c.state
	id := q.index[prefix]
	if len(q.known[id]) != 1 || q.known[id][0] != 64502 || len(q.alt[id]) != 1 || q.alt[id][0].status != statusLost ||
		q.alt[id][0].peers.andCount(q.up) != 8 || q.openOriginAnomalies() != 2 {
		t.Fatalf("origin state lost in round trip: known %v alt %+v open %d", q.known[id], q.alt[id], q.openOriginAnomalies())
	}
	if c := q.cover[q.index[netip.MustParsePrefix("203.0.114.0/24")]]; c != netip.MustParsePrefix("203.0.112.0/22") {
		t.Errorf("covering prefix = %v", c)
	}

	cov, err := encodeCovering(p.covering, p.snapshotTime)
	if err != nil {
		t.Fatal(err)
	}
	table, snap, err := decodeCovering(cov)
	if err != nil || !snap.Equal(p.snapshotTime) {
		t.Fatalf("decodeCovering: %v %v", snap, err)
	}
	if o, ok := table.Get(netip.MustParsePrefix("203.0.112.0/22")); !ok || o != (coverEntry{origin: 64500, peers: 20}) {
		t.Errorf("covering entry = %d, %v", o, ok)
	}
}

func TestUnreliableCoveringPrefixesAreIgnored(t *testing.T) {
	for name, cover := range map[string]struct {
		prefix string
		peers  uint32
	}{
		"huge aggregate (not a real allocation)": {"192.0.0.0/4", 400},
		"barely seen block":                      {"203.0.112.0/22", 3},
	} {
		t.Run(name, func(t *testing.T) {
			p, keys, _ := newTestState(20)
			p.covering.Insert(netip.MustParsePrefix(cover.prefix), coverEntry{origin: 64500, peers: cover.peers})
			announceFrom(p, keys, 0, 10, netip.MustParsePrefix("203.0.114.0/24"), 64511, nil, at(0), testRules)
			var got []transition
			p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
			if len(got) != 0 {
				t.Fatalf("sub-prefix of an unreliable covering prefix reported: %+v", got)
			}
		})
	}
}

func TestOriginChangeNeedsAMeaningfulBaseline(t *testing.T) {
	p, keys, _ := newTestState(20)
	rare := netip.MustParsePrefix("198.51.100.0/24")
	p.addSnapshotRoute(rare, 0, 64500) // only one full-table peer saw it in the snapshot
	announceFrom(p, keys, 0, 15, rare, 64511, nil, at(0), testRules)
	var got []transition
	p.advance(at(600), testRules, func(tr transition) { got = append(got, tr) })
	if len(originTransitions(got)) != 0 {
		t.Fatalf("origin change reported against a 1-peer baseline: %+v", got)
	}
}
