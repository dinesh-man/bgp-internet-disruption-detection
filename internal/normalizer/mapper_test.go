package normalizer

import (
	"bufio"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// testRefdata registers documentation ranges and networks used by the samples.
func testRefdata() *Refdata {
	r := &Refdata{Version: 1, blocks: prefixtable.New[string](), networks: map[uint32]network{
		64500: {Name: "EXAMPLE-NET", Country: "IN"},
	}}
	r.blocks.Insert(netip.MustParsePrefix("203.0.112.0/22"), "IN")
	r.blocks.Insert(netip.MustParsePrefix("198.51.100.0/24"), "US")
	r.blocks.Insert(netip.MustParsePrefix("2001:db8::/32"), "AU")
	return r
}

// samples returns the lines of testdata/ris_messages.jsonl.
func samples(t testing.TB) [][]byte {
	t.Helper()
	f, err := os.Open("testdata/ris_messages.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out
}

var testSource = sourceInfo{source: "rislive", receivedAt: time.Date(2026, 12, 20, 5, 49, 32, 0, time.UTC)}

func TestMapAnnouncement(t *testing.T) {
	events, stats, err := mapMessage(samples(t)[0], testSource, testRefdata())
	if err != nil {
		t.Fatalf("mapMessage() error: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want one per prefix (2)", len(events))
	}
	e := events[0]
	r := e.msg.GetRoute()
	if e.key != "203.0.113.0/24" || e.broadcast {
		t.Errorf("key/broadcast = %q/%v", e.key, e.broadcast)
	}
	if r.GetAction() != routingv1.Action_ACTION_ANNOUNCE || r.GetPrefix() != "203.0.113.0/24" ||
		!slices.Equal(r.GetAsPath(), []uint32{28917, 202365, 64500}) || r.GetNextHop() != "195.208.208.147" {
		t.Errorf("unexpected route: %v", r)
	}
	if r.GetOriginAsn() != 64500 || r.GetOriginName() != "EXAMPLE-NET" || r.GetOriginCountry() != "IN" || r.GetPrefixCountry() != "IN" {
		t.Errorf("unexpected enrichment: %v", r)
	}
	m := e.msg
	if m.GetCollector() != "rrc13.ripe.net" || m.GetPeer() != "195.208.208.147" || m.GetPeerAsn() != 28917 ||
		m.GetSource() != "rislive" || m.GetSourceRef() != "195.208.208.147-01a29191a6f60001" {
		t.Errorf("unexpected envelope: %v", m)
	}
	if !m.GetReceivedTime().AsTime().Equal(testSource.receivedAt) || m.GetEventTime().AsTime().Unix() != 1797745771 {
		t.Errorf("unexpected times: %v / %v", m.GetEventTime().AsTime(), m.GetReceivedTime().AsTime())
	}
	if got := events[1].msg.GetRoute().GetPrefixCountry(); got != "US" {
		t.Errorf("second prefix country = %q, want US (contained in 198.51.100.0/24)", got)
	}
	if stats != (mapStats{}) {
		t.Errorf("stats = %+v, want no misses", stats)
	}
}

func TestMapWithdrawalCanonicalisesPrefix(t *testing.T) {
	events, _, err := mapMessage(samples(t)[1], testSource, testRefdata())
	if err != nil {
		t.Fatalf("mapMessage() error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	r := events[0].msg.GetRoute()
	// RIS Live wrote "2001:db8:0:0:0:0:0:0/32"; the key must be the canonical form.
	if events[0].key != "2001:db8::/32" || r.GetPrefix() != "2001:db8::/32" {
		t.Errorf("key/prefix = %q/%q, want canonical 2001:db8::/32", events[0].key, r.GetPrefix())
	}
	if r.GetAction() != routingv1.Action_ACTION_WITHDRAW || len(r.GetAsPath()) != 0 || r.GetOriginAsn() != 0 || r.GetPrefixCountry() != "AU" {
		t.Errorf("unexpected withdrawal: %v", r)
	}
}

func TestMapMixedUpdateCountsMisses(t *testing.T) {
	events, stats, err := mapMessage(samples(t)[2], testSource, testRefdata())
	if err != nil {
		t.Fatalf("mapMessage() error: %v", err)
	}
	if len(events) != 2 || events[0].msg.GetRoute().GetAction() != routingv1.Action_ACTION_ANNOUNCE ||
		events[1].msg.GetRoute().GetAction() != routingv1.Action_ACTION_WITHDRAW {
		t.Fatalf("want an announcement then a withdrawal, got %d events", len(events))
	}
	// 192.0.2.0/24 is unregistered and AS64511 is unknown.
	if stats != (mapStats{prefixCountryMisses: 1, networkMisses: 1}) {
		t.Errorf("stats = %+v", stats)
	}
}

func TestMapPeerStateIsBroadcast(t *testing.T) {
	events, _, err := mapMessage(samples(t)[3], testSource, testRefdata())
	if err != nil {
		t.Fatalf("mapMessage() error: %v", err)
	}
	if len(events) != 1 || !events[0].broadcast {
		t.Fatalf("want one broadcast event, got %+v", events)
	}
	if got := events[0].msg.GetPeerState().GetState(); got != routingv1.PeerState_PEER_STATE_DOWN {
		t.Errorf("state = %v, want DOWN", got)
	}
}

func TestMapIgnoresKeepalive(t *testing.T) {
	events, _, err := mapMessage(samples(t)[4], testSource, testRefdata())
	if err != nil || len(events) != 0 {
		t.Fatalf("mapMessage() = %d events, %v; want none, no error", len(events), err)
	}
}

func TestMapRejectsInvalid(t *testing.T) {
	for name, msg := range map[string]string{
		"not json":         `{"type":`,
		"wrong type":       `{"type":"pong","data":{}}`,
		"missing host":     `{"type":"ris_message","data":{"timestamp":1,"peer":"192.0.2.1","peer_asn":"1","type":"UPDATE"}}`,
		"bad peer asn":     `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"x","type":"UPDATE"}}`,
		"bad prefix":       `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"1","type":"UPDATE","withdrawals":["not-a-prefix"]}}`,
		"bad path":         `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"1","type":"UPDATE","path":["x"],"announcements":[{"prefixes":["192.0.2.0/24"]}]}}`,
		"unknown state":    `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"1","type":"STATE","state":"maybe"}}`,
		"unknown bgp type": `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"1","type":"ROUTE-REFRESH"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := mapMessage([]byte(msg), testSource, testRefdata()); !errors.Is(err, errInvalidMessage) {
				t.Fatalf("mapMessage() = %v, want errInvalidMessage", err)
			}
		})
	}
}

func TestMapASSetOrigin(t *testing.T) {
	msg := `{"type":"ris_message","data":{"timestamp":1,"host":"h","peer":"p","peer_asn":"1","type":"UPDATE","path":[1,2,[3,4]],"announcements":[{"next_hop":"n","prefixes":["192.0.2.0/24"]}]}}`
	events, _, err := mapMessage([]byte(msg), testSource, nil)
	if err != nil {
		t.Fatalf("mapMessage() error: %v", err)
	}
	r := events[0].msg.GetRoute()
	if !slices.Equal(r.GetAsPath(), []uint32{1, 2, 3, 4}) || r.GetOriginAsn() != 0 {
		t.Errorf("path/origin = %v/%d; want flattened path and unknown origin", r.GetAsPath(), r.GetOriginAsn())
	}
}

func TestEventIDIsDeterministic(t *testing.T) {
	msg := samples(t)[0]
	a, _, _ := mapMessage(msg, testSource, testRefdata())
	b, _, _ := mapMessage(msg, sourceInfo{source: "rislive", receivedAt: time.Now()}, nil)

	if a[0].msg.GetEventId() != b[0].msg.GetEventId() {
		t.Error("event ID changed with receive time or reference data")
	}
	if a[0].msg.GetEventId() == a[1].msg.GetEventId() {
		t.Error("different prefixes share an event ID")
	}
	if len(a[0].msg.GetEventId()) != 32 {
		t.Errorf("event ID %q is not 32 hex characters", a[0].msg.GetEventId())
	}
}

func FuzzMapMessage(f *testing.F) {
	for _, s := range samples(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		events, _, err := mapMessage(raw, testSource, testRefdata())
		if err != nil {
			return
		}
		for _, e := range events {
			if r := e.msg.GetRoute(); r != nil {
				p, perr := netip.ParsePrefix(r.GetPrefix())
				if perr != nil || p.Masked() != p || e.key != r.GetPrefix() {
					t.Fatalf("non-canonical prefix accepted: key %q prefix %q", e.key, r.GetPrefix())
				}
			}
		}
	})
}

func BenchmarkMapMessage(b *testing.B) {
	msg, ref := samples(b)[0], testRefdata()
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := mapMessage(msg, testSource, ref); err != nil {
			b.Fatal(err)
		}
	}
}
