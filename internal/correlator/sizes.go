package correlator

import (
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// Sizes holds how many prefixes each network normally originates, from the
// log-compacted routing.network-sizes topic. Each detector partition publishes a
// partial count; a network's size is their sum. The table is small (one entry per
// network and detector partition), so every instance keeps all of it.
type Sizes struct {
	maxAge time.Duration

	mu     sync.RWMutex
	counts map[uint32]map[int32]sizeEntry
	newest time.Time
}

type sizeEntry struct {
	prefixes uint32
	snapshot time.Time
}

// NewSizes returns an empty table; counts from snapshots more than maxAge older
// than the newest one are ignored (a detector partition that stopped publishing).
func NewSizes(maxAge time.Duration) *Sizes {
	return &Sizes{maxAge: maxAge, counts: map[uint32]map[int32]sizeEntry{}}
}

// Apply records one routing.network-sizes record.
func (s *Sizes) Apply(m kafka.Message) {
	var ns routingv1.NetworkSize
	if proto.Unmarshal(m.Value, &ns) != nil {
		return
	}
	snap := ns.GetSnapshotTime().AsTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	byPart := s.counts[ns.GetAsn()]
	if byPart == nil {
		byPart = map[int32]sizeEntry{}
		s.counts[ns.GetAsn()] = byPart
	}
	if cur, ok := byPart[ns.GetDetectorPartition()]; ok && cur.snapshot.After(snap) {
		return
	}
	byPart[ns.GetDetectorPartition()] = sizeEntry{prefixes: ns.GetPrefixes(), snapshot: snap}
	if snap.After(s.newest) {
		s.newest = snap
	}
}

// Size returns the network's prefix count, or 0 if unknown.
func (s *Sizes) Size(asn uint32) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := 0
	for _, e := range s.counts[asn] {
		if s.newest.Sub(e.snapshot) <= s.maxAge {
			total += int(e.prefixes)
		}
	}
	return total
}

// Networks returns how many networks have a known size.
func (s *Sizes) Networks() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.counts)
}
