package normalizer

import (
	"net/netip"
	"slices"
)

// prefixTable answers "which stored prefix most specifically contains this
// prefix?" — longest-prefix match, the rule routers use. Registries delegate large
// blocks while networks announce smaller pieces of them, so an exact match would
// usually fail.
//
// It keeps one map per prefix length and searches from the most to the least
// specific length that actually has entries: at most 33 map lookups for IPv4 and
// 129 for IPv6, usually far fewer.
type prefixTable[V any] struct {
	byLen   map[int]map[netip.Prefix]V
	lengths [2][]int // per family (0 = IPv4, 1 = IPv6): lengths with entries, longest first
	size    int
}

func newPrefixTable[V any]() *prefixTable[V] {
	return &prefixTable[V]{byLen: make(map[int]map[netip.Prefix]V)}
}

// insert stores v for p. p must be valid; it is stored in canonical (masked) form.
func (t *prefixTable[V]) insert(p netip.Prefix, v V) {
	p = p.Masked()
	key := lengthKey(p)
	m, ok := t.byLen[key]
	if !ok {
		m = make(map[netip.Prefix]V)
		t.byLen[key] = m
		fam := family(p.Addr())
		t.lengths[fam] = append(t.lengths[fam], p.Bits())
		slices.SortFunc(t.lengths[fam], func(a, b int) int { return b - a })
	}
	if _, exists := m[p]; !exists {
		t.size++
	}
	m[p] = v
}

// lookup returns the value of the most specific stored prefix that contains p.
func (t *prefixTable[V]) lookup(p netip.Prefix) (V, bool) {
	fam := family(p.Addr())
	for _, bits := range t.lengths[fam] {
		if bits > p.Bits() {
			continue // a longer stored prefix cannot contain p
		}
		q := netip.PrefixFrom(p.Addr(), bits).Masked()
		if v, ok := t.byLen[lengthKey(q)][q]; ok {
			return v, true
		}
	}
	var zero V
	return zero, false
}

func (t *prefixTable[V]) len() int { return t.size }

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// lengthKey separates IPv4 and IPv6 lengths in the same map.
func lengthKey(p netip.Prefix) int {
	return family(p.Addr())*1000 + p.Bits()
}
