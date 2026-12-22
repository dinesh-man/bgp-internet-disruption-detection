package detector

import (
	"net/netip"
	"strings"
)

// peerKey identifies a BGP peer of a route collector. The same router can peer
// with several collectors; each session counts as a separate observer.
type peerKey struct {
	Collector string // short collector name, e.g. "rrc13"
	Addr      netip.Addr
}

// collectorName turns a RIS host name ("rrc13.ripe.net") into its short name.
func collectorName(host string) string {
	name, _, _ := strings.Cut(host, ".")
	return name
}

// peerTable numbers the full-table peers — those that see (nearly) the whole
// Internet for an address family. Only they count for visibility: a peer that
// sees a few hundred prefixes would distort "seen by 310 of 320 peers".
type peerTable struct {
	keys  []peerKey
	index map[peerKey]int
	full  [2]bitset // per family (0 = IPv4, 1 = IPv6): peers that are full-table for it
}

func newPeerTable(keys []peerKey, full4, full6 []bool) *peerTable {
	t := &peerTable{keys: keys, index: make(map[peerKey]int, len(keys))}
	t.full[0], t.full[1] = make(bitset, words(len(keys))), make(bitset, words(len(keys)))
	for i, k := range keys {
		t.index[k] = i
		if full4[i] {
			t.full[0].set(i)
		}
		if full6[i] {
			t.full[1].set(i)
		}
	}
	return t
}

func (t *peerTable) words() int { return words(len(t.keys)) }

// lookup returns the peer's bit index, if it is a full-table peer for the family.
func (t *peerTable) lookup(k peerKey, ipv6 bool) (int, bool) {
	i, ok := t.index[k]
	if !ok {
		return 0, false
	}
	fam := 0
	if ipv6 {
		fam = 1
	}
	return i, t.full[fam].has(i)
}
