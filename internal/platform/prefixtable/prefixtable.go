// Package prefixtable answers "which stored prefixes contain this prefix?" —
// longest-prefix match, the rule routers use. Registries delegate large blocks
// while networks announce smaller pieces of them, so exact matches would usually
// fail.
package prefixtable

import (
	"net/netip"
	"slices"
)

// Table maps prefixes to values. It keeps one map per prefix length and searches
// from the most to the least specific length that actually has entries: at most
// 33 map lookups for IPv4 and 129 for IPv6, usually far fewer. Not safe for
// concurrent writes; safe for concurrent reads once filled.
type Table[V any] struct {
	byLen   map[int]map[netip.Prefix]V
	lengths [2][]int // per family (0 = IPv4, 1 = IPv6): lengths with entries, longest first
	size    int
}

// New returns an empty table.
func New[V any]() *Table[V] {
	return &Table[V]{byLen: make(map[int]map[netip.Prefix]V)}
}

// Insert stores v for p (in canonical, masked form), replacing any previous value.
func (t *Table[V]) Insert(p netip.Prefix, v V) {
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

// Get returns the value stored for exactly p.
func (t *Table[V]) Get(p netip.Prefix) (V, bool) {
	p = p.Masked()
	v, ok := t.byLen[lengthKey(p)][p]
	return v, ok
}

// Longest returns the value of the most specific stored prefix that contains p
// (p itself included).
func (t *Table[V]) Longest(p netip.Prefix) (V, bool) {
	for _, v := range t.Containing(p) {
		return v, true
	}
	var zero V
	return zero, false
}

// Containing yields every stored prefix that contains p (p itself included),
// from the most to the least specific.
func (t *Table[V]) Containing(p netip.Prefix) func(yield func(netip.Prefix, V) bool) {
	return func(yield func(netip.Prefix, V) bool) {
		for _, bits := range t.lengths[family(p.Addr())] {
			if bits > p.Bits() {
				continue // a longer stored prefix cannot contain p
			}
			q := netip.PrefixFrom(p.Addr(), bits).Masked()
			if v, ok := t.byLen[lengthKey(q)][q]; ok && !yield(q, v) {
				return
			}
		}
	}
}

// All yields every stored prefix and value, in no particular order.
func (t *Table[V]) All() func(yield func(netip.Prefix, V) bool) {
	return func(yield func(netip.Prefix, V) bool) {
		for _, m := range t.byLen {
			for p, v := range m {
				if !yield(p, v) {
					return
				}
			}
		}
	}
}

// Len returns the number of stored prefixes.
func (t *Table[V]) Len() int { return t.size }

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
