package normalizer

import (
	"net/netip"
	"testing"
)

func TestPrefixTableLongestMatch(t *testing.T) {
	tbl := newPrefixTable[string]()
	for p, c := range map[string]string{
		"198.51.0.0/16":   "US",
		"198.51.100.0/22": "DE", // nested, more specific
		"203.0.112.0/22":  "IN",
		"2001:db8::/32":   "AU",
		"2001:db8:1::/48": "NZ",
	} {
		tbl.insert(netip.MustParsePrefix(p), c)
	}

	tests := []struct {
		prefix string
		want   string
		found  bool
	}{
		{"203.0.113.0/24", "IN", true},    // announced piece of a registered block
		{"203.0.112.0/22", "IN", true},    // exact match
		{"198.51.100.0/24", "DE", true},   // most specific of two containing blocks
		{"198.51.200.0/24", "US", true},   // only the larger block contains it
		{"198.0.0.0/8", "", false},        // larger than any stored block
		{"192.0.2.0/24", "", false},       // not registered
		{"2001:db8:1:2::/64", "NZ", true}, // IPv6, nested
		{"2001:db8:ffff::/48", "AU", true},
		{"::/0", "", false},
	}
	for _, tt := range tests {
		got, found := tbl.lookup(netip.MustParsePrefix(tt.prefix))
		if got != tt.want || found != tt.found {
			t.Errorf("lookup(%s) = %q, %v; want %q, %v", tt.prefix, got, found, tt.want, tt.found)
		}
	}
	if tbl.len() != 5 {
		t.Errorf("len() = %d, want 5", tbl.len())
	}
}

func TestPrefixTableIgnoresHostBitsAndFamilies(t *testing.T) {
	tbl := newPrefixTable[string]()
	tbl.insert(netip.MustParsePrefix("10.1.2.3/8"), "XX") // stored as 10.0.0.0/8
	if got, ok := tbl.lookup(netip.MustParsePrefix("10.200.0.0/16")); !ok || got != "XX" {
		t.Errorf("lookup = %q, %v; want XX", got, ok)
	}
	// An IPv6 prefix must never match an IPv4 entry of the same length.
	if _, ok := tbl.lookup(netip.MustParsePrefix("a00::/8")); ok {
		t.Error("IPv6 prefix matched an IPv4 entry")
	}
}

func BenchmarkPrefixTableLookup(b *testing.B) {
	tbl := newPrefixTable[string]()
	for i := range 65536 {
		tbl.insert(netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(i >> 8), byte(i), 0, 0}), 16), "XX")
	}
	tbl.insert(netip.MustParsePrefix("203.0.112.0/22"), "IN")
	p := netip.MustParsePrefix("203.0.113.0/24")
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := tbl.lookup(p); !ok {
			b.Fatal("not found")
		}
	}
}
