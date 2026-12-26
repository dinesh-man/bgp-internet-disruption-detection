package detector

import "slices"

// altOrigin tracks the peers that use a route with an unexpected origin for one
// prefix.
type altOrigin struct {
	asn       uint32
	peers     bitset
	inPath    bool // the expected origin appeared in an AS path with this origin
	status    status
	since     int64
	startedAt int64
}

// expected reports whether origin is the prefix's expected origin or one of the
// origins already present in the baseline.
func (p *partitionState) expected(id uint32, origin uint32) bool {
	return origin == p.origin[id] || slices.Contains(p.known[id], origin)
}

// Covering prefixes must be real allocations and widely seen: some peers
// announce huge aggregates such as 2000::/3, which would otherwise make every new
// prefix look like a piece of someone else's block.
const (
	minCoverBitsIPv4 = 8
	minCoverBitsIPv6 = 16
)

// setExpectedOrigin decides, for a prefix first seen after the snapshot, which
// origin is expected. If it falls inside a widely seen, less specific prefix from
// the snapshot, that prefix's origin is expected and the prefix is a sub-prefix of
// it; otherwise the first announced origin is expected.
func (p *partitionState) setExpectedOrigin(id uint32, origin uint32, minPeers int) {
	prefix := p.prefixes[id]
	minBits := minCoverBitsIPv4
	if prefix.Addr().Is6() {
		minBits = minCoverBitsIPv6
	}
	for q, e := range p.covering.Containing(prefix) {
		if q == prefix {
			// Seen in the snapshot (only by peers that do not count for
			// visibility): its own origin is expected.
			p.origin[id] = e.origin
			return
		}
		if q.Bits() >= minBits && int(e.peers) >= minPeers {
			p.origin[id], p.cover[id] = e.origin, q
			return
		}
	}
	p.origin[id] = origin
}

// trackOrigin records which origin peer i uses for the prefix and evaluates the
// origin rules for an unexpected one.
func (p *partitionState) trackOrigin(id uint32, i int, origin uint32, path []uint32, t int64, r rules) []transition {
	if origin == 0 || p.expected(id, origin) {
		p.clearAlt(id, i, nil)
		return p.evaluateAlts(id, t, r)
	}
	var a *altOrigin
	for _, x := range p.alt[id] {
		if x.asn == origin {
			a = x
			break
		}
	}
	if a == nil {
		a = &altOrigin{asn: origin, peers: make(bitset, p.words)}
		p.alt[id] = append(p.alt[id], a)
	}
	p.clearAlt(id, i, a)
	a.peers.set(i)
	if slices.Contains(path, p.origin[id]) {
		a.inPath = true
	}
	return p.evaluateAlts(id, t, r)
}

// evaluateAlts evaluates every alternate origin of the prefix at time t, so a
// change in who uses them takes effect — and starts its hold time — immediately.
func (p *partitionState) evaluateAlts(id uint32, t int64, r rules) []transition {
	var out []transition
	for _, a := range slices.Clone(p.alt[id]) {
		if tr, ok := p.evaluateOrigin(id, a, t, r); ok {
			out = append(out, tr)
		}
	}
	return out
}

// clearAlt removes peer i from every alternate origin of the prefix except keep.
func (p *partitionState) clearAlt(id uint32, i int, keep *altOrigin) {
	for _, a := range p.alt[id] {
		if a != keep {
			a.peers.clear(i)
		}
	}
}

// considered is the number of peers an unexpected origin's share is measured
// against: the prefix's baseline peers, or for a sub-prefix (which has no
// baseline of its own) every full-table peer of the address family.
func (p *partitionState) considered(id uint32) int {
	if _, sub := p.cover[id]; sub {
		fam := 0
		if p.prefixes[id].Addr().Is6() {
			fam = 1
		}
		return p.peers.full[fam].andCount(p.up)
	}
	return p.baseline(id).andCount(p.up)
}

// evaluateOrigin applies the origin rule to one alternate origin at event time t.
// An origin used by enough peers for the hold time opens an anomaly — unless it
// is legitimate: RPKI-valid for the prefix, or a customer of the expected origin
// (the expected origin appears in its AS path).
func (p *partitionState) evaluateOrigin(id uint32, a *altOrigin, t int64, r rules) (transition, bool) {
	if t > p.watermark {
		p.watermark = t
	}
	n := a.peers.andCount(p.up)
	total := p.considered(id)
	above := n >= r.th.OriginMinPeers && float64(n) >= r.th.OriginShare*float64(total)
	if _, sub := p.cover[id]; !sub && total < r.th.MinBaselinePeers {
		above = false // too few baseline peers to tell what the prefix's origin normally is
	}
	hold := r.th.Hold.Nanoseconds()
	tr := transition{
		kind: kindOrigin, prefix: p.prefixes[id], origin: p.origin[id], observed: t,
		baseline: total, visible: n, newOrigin: a.asn, inPath: a.inPath,
	}
	if c, sub := p.cover[id]; sub {
		tr.kind, tr.covering = kindSubprefix, c
	}

	switch a.status {
	case statusNormal:
		if above {
			p.setAltStatus(id, a, statusPending, t)
			p.schedule(t+hold, id, a, t)
		}
	case statusPending:
		switch {
		case !above:
			p.setAltStatus(id, a, statusNormal, t)
		case t-a.since >= hold:
			tr.rpki = r.vrps.validate(tr.prefix, a.asn)
			if tr.rpki == rpkiValid || a.inPath {
				p.setAltStatus(id, a, statusSuppressed, t)
				if r.onSuppress != nil {
					r.onSuppress(tr.rpki == rpkiValid)
				}
				return tr, false
			}
			a.startedAt = a.since
			p.setAltStatus(id, a, statusLost, t)
			tr.started, tr.startedAt = true, a.startedAt
			return tr, true
		}
	case statusLost:
		if !above {
			p.setAltStatus(id, a, statusRecovering, t)
			p.schedule(t+hold, id, a, t)
		}
	case statusRecovering:
		switch {
		case above:
			a.status = statusLost
		case t-a.since >= hold:
			tr.startedAt = a.startedAt
			tr.rpki = r.vrps.validate(tr.prefix, a.asn)
			p.setAltStatus(id, a, statusNormal, t)
			return tr, true
		}
	case statusSuppressed:
		if !above {
			p.setAltStatus(id, a, statusNormal, t)
		}
	}
	return transition{}, false
}

// setAltStatus changes an alternate origin's status; entries back to normal with
// no peers left are dropped.
func (p *partitionState) setAltStatus(id uint32, a *altOrigin, s status, t int64) {
	a.status, a.since = s, t
	if s != statusNormal {
		p.altWatch[a] = id
		return
	}
	delete(p.altWatch, a)
	if a.peers.andCount(a.peers) == 0 {
		alts := slices.DeleteFunc(p.alt[id], func(x *altOrigin) bool { return x == a })
		if len(alts) == 0 {
			delete(p.alt, id)
		} else {
			p.alt[id] = alts
		}
	}
}

// openOriginAnomalies returns how many alternate origins have an open anomaly.
func (p *partitionState) openOriginAnomalies() int {
	n := 0
	for a := range p.altWatch {
		if a.status == statusLost || a.status == statusRecovering {
			n++
		}
	}
	return n
}
