package detector

import (
	"cmp"
	"container/heap"
	"net/netip"
	"slices"
)

// deadline is the moment a pending or recovering state's hold time ends.
type deadline struct {
	at     int64
	prefix netip.Prefix
	id     uint32
	alt    *altOrigin // nil for the prefix's visibility
	since  int64      // the state's start when scheduled; the entry is stale if it changed
}

// deadlineHeap orders deadlines by time, then prefix, then alternate origin.
// Ties are common (archive timestamps have one-second resolution), so they are
// broken by the prefix itself rather than its internal number, which depends on
// the order snapshot files happened to be read.
type deadlineHeap []deadline

func (h deadlineHeap) Len() int { return len(h) }
func (h deadlineHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.at != b.at {
		return a.at < b.at
	}
	if c := comparePrefix(a.prefix, b.prefix); c != 0 {
		return c < 0
	}
	return altASN(a.alt) < altASN(b.alt)
}

// comparePrefix orders prefixes by address, then length.
func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}
func (h deadlineHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *deadlineHeap) Push(x any)   { *h = append(*h, x.(deadline)) } //nolint:forcetypeassert // heap contract
func (h *deadlineHeap) Pop() any {
	old := *h
	d := old[len(old)-1]
	*h = old[:len(old)-1]
	return d
}

func altASN(a *altOrigin) uint32 {
	if a == nil {
		return 0
	}
	return a.asn
}

// schedule records when a hold that started at since ends.
func (p *partitionState) schedule(at int64, id uint32, a *altOrigin, since int64) {
	if p.deadlinesReady {
		heap.Push(&p.deadlines, deadline{at: at, prefix: p.prefixes[id], id: id, alt: a, since: since})
	}
}

// expire evaluates, in time order, every hold that ended by t, at the moment it
// ended. Rules are therefore applied at exact event times rather than whenever a
// batch of Kafka records happens to end — which differs between runs — so the
// same events always give the same anomalies.
func (p *partitionState) expire(t int64, r rules, emit func(transition)) {
	if !p.deadlinesReady {
		p.rebuildDeadlines(r)
	}
	for len(p.deadlines) > 0 && p.deadlines[0].at <= t {
		d := heap.Pop(&p.deadlines).(deadline) //nolint:forcetypeassert // heap contract
		if d.alt == nil {
			if s := p.status[d.id]; (s == statusPending || s == statusRecovering) && p.since[d.id] == d.since {
				if tr, ok := p.evaluate(d.id, d.at, r.th); ok {
					emit(tr)
				}
			}
			continue
		}
		if s := d.alt.status; (s == statusPending || s == statusRecovering) && d.alt.since == d.since {
			if _, watched := p.altWatch[d.alt]; watched {
				if tr, ok := p.evaluateOrigin(d.id, d.alt, d.at, r); ok {
					emit(tr)
				}
			}
		}
	}
}

// rebuildDeadlines recreates the schedule from the states, after a checkpoint
// was loaded or open anomalies were carried into a new state.
func (p *partitionState) rebuildDeadlines(r rules) {
	hold := r.th.Hold.Nanoseconds()
	p.deadlines = p.deadlines[:0]
	for id := range p.watch {
		if s := p.status[id]; s == statusPending || s == statusRecovering {
			p.deadlines = append(p.deadlines, deadline{at: p.since[id] + hold, prefix: p.prefixes[id], id: id, since: p.since[id]})
		}
	}
	for a, id := range p.altWatch {
		if a.status == statusPending || a.status == statusRecovering {
			p.deadlines = append(p.deadlines, deadline{at: a.since + hold, prefix: p.prefixes[id], id: id, alt: a, since: a.since})
		}
	}
	heap.Init(&p.deadlines)
	p.deadlinesReady = true
}

// reevaluate applies the rules to every watched prefix and alternate origin at
// t, in a fixed order. Used after a peer session change, which alters the peer
// counts of many prefixes at once.
func (p *partitionState) reevaluate(t int64, r rules, emit func(transition)) {
	ids := make([]uint32, 0, len(p.watch))
	for id := range p.watch {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b uint32) int { return comparePrefix(p.prefixes[a], p.prefixes[b]) })
	for _, id := range ids {
		if tr, ok := p.evaluate(id, t, r.th); ok {
			emit(tr)
		}
	}
	type alt struct {
		id uint32
		a  *altOrigin
	}
	alts := make([]alt, 0, len(p.altWatch))
	for a, id := range p.altWatch {
		alts = append(alts, alt{id, a})
	}
	slices.SortFunc(alts, func(x, y alt) int {
		return cmp.Or(comparePrefix(p.prefixes[x.id], p.prefixes[y.id]), cmp.Compare(x.a.asn, y.a.asn))
	})
	for _, x := range alts {
		if tr, ok := p.evaluateOrigin(x.id, x.a, t, r); ok {
			emit(tr)
		}
	}
}
