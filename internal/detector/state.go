package detector

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"time"
)

// status is where a prefix is in the visibility-loss lifecycle.
type status uint8

const (
	statusNormal     status = iota
	statusPending           // below the loss threshold, not yet for the hold time
	statusLost              // anomaly open
	statusRecovering        // anomaly open, above the recovery threshold, not yet for the hold time
)

// Thresholds are the detection rule's parameters.
type Thresholds struct {
	MinBaselinePeers int           // only judge prefixes normally seen by at least this many peers
	LossRatio        float64       // below this share of the baseline counts as lost
	RecoveryRatio    float64       // above this share counts as recovered
	Hold             time.Duration // how long a crossing must last before it counts
}

// ruleVersion identifies the detection rules recorded in each anomaly.
const ruleVersion = "visibility-loss/1"

// transition is a confirmed change of an anomaly, reported to the caller.
type transition struct {
	prefix    netip.Prefix
	origin    uint32
	started   bool // true: anomaly started; false: ended
	startedAt int64
	observed  int64
	baseline  int
	visible   int
}

// anomalyID is shared by the start and end of one anomaly and is stable across
// replays.
func anomalyID(kind string, prefix netip.Prefix, startedAt int64) string {
	h := sha256.Sum256([]byte(kind + "\x00" + prefix.String() + "\x00" + strconv.FormatInt(startedAt, 10)))
	return hex.EncodeToString(h[:16])
}

// partitionState is the routing state of the prefixes in one Kafka partition. It
// is laid out as parallel arrays ("struct of arrays") indexed by a prefix id, with
// both bitsets of every prefix in one shared slice, which keeps ~250,000 prefixes
// compact and cheap for the garbage collector. Not safe for concurrent use.
type partitionState struct {
	id           int32
	peers        *peerTable
	words        int
	up           bitset // peers whose sessions are up
	snapshotTime time.Time
	warming      bool  // state may be incomplete (built from a snapshot older than Kafka's history)
	offset       int64 // next offset of routing.normalized to apply
	watermark    int64 // latest event time applied (Unix nanoseconds)

	index     map[netip.Prefix]uint32
	prefixes  []netip.Prefix
	bits      []uint64 // per prefix: words of baseline, then words of now
	origin    []uint32
	status    []status
	since     []int64 // event time of the last threshold crossing
	startedAt []int64 // event time the open anomaly started
	watch     map[uint32]struct{}
}

func newPartitionState(id int32, peers *peerTable, snapshotTime time.Time) *partitionState {
	p := &partitionState{
		id: id, peers: peers, words: peers.words(), snapshotTime: snapshotTime,
		index: make(map[netip.Prefix]uint32), watch: make(map[uint32]struct{}),
	}
	p.up = make(bitset, p.words)
	for i := range peers.keys {
		p.up.set(i)
	}
	return p
}

func (p *partitionState) baseline(id uint32) bitset {
	o := int(id) * 2 * p.words
	return p.bits[o : o+p.words]
}

func (p *partitionState) now(id uint32) bitset {
	o := (int(id)*2 + 1) * p.words
	return p.bits[o : o+p.words]
}

// lookupOrAdd returns the prefix's id, adding the prefix if it is new.
func (p *partitionState) lookupOrAdd(prefix netip.Prefix) uint32 {
	if id, ok := p.index[prefix]; ok {
		return id
	}
	id := uint32(len(p.prefixes)) //nolint:gosec // far below 2^32 prefixes
	p.index[prefix] = id
	p.prefixes = append(p.prefixes, prefix)
	p.bits = append(p.bits, make([]uint64, 2*p.words)...)
	p.origin = append(p.origin, 0)
	p.status = append(p.status, statusNormal)
	p.since = append(p.since, 0)
	p.startedAt = append(p.startedAt, 0)
	return id
}

// addSnapshotRoute records, while building from a snapshot, that a peer had a
// route to the prefix: it is part of both the baseline and the current state.
func (p *partitionState) addSnapshotRoute(prefix netip.Prefix, peer int, origin uint32) {
	id := p.lookupOrAdd(prefix)
	p.baseline(id).set(peer)
	p.now(id).set(peer)
	if origin != 0 && p.origin[id] == 0 {
		p.origin[id] = origin
	}
}

// announce applies an announcement and evaluates the prefix.
func (p *partitionState) announce(prefix netip.Prefix, peer peerKey, origin uint32, t int64, th Thresholds) (transition, bool) {
	i, ok := p.peers.lookup(peer, prefix.Addr().Is6())
	if !ok {
		return transition{}, false
	}
	id := p.lookupOrAdd(prefix)
	p.now(id).set(i)
	if origin != 0 {
		p.origin[id] = origin
	}
	return p.evaluate(id, t, th)
}

// withdraw applies a withdrawal and evaluates the prefix.
func (p *partitionState) withdraw(prefix netip.Prefix, peer peerKey, t int64, th Thresholds) (transition, bool) {
	i, ok := p.peers.lookup(peer, prefix.Addr().Is6())
	if !ok {
		return transition{}, false
	}
	id, ok := p.index[prefix]
	if !ok {
		return transition{}, false
	}
	p.now(id).clear(i)
	return p.evaluate(id, t, th)
}

// peerDown marks a peer's session as down and forgets its routes; a session that
// comes back re-announces everything it has. Visibility is computed over peers
// that are up, so one peer (or collector) going down never looks like a loss.
func (p *partitionState) peerDown(peer peerKey) {
	i, ok := p.peers.index[peer]
	if !ok {
		return
	}
	p.up.clear(i)
	for id := range p.prefixes {
		p.now(uint32(id)).clear(i) //nolint:gosec // id < len(prefixes)
	}
}

func (p *partitionState) peerUp(peer peerKey) {
	if i, ok := p.peers.index[peer]; ok {
		p.up.set(i)
	}
}

// advance moves the watermark and re-evaluates prefixes waiting for their hold
// time, so anomalies are confirmed by event time even without new events for them.
func (p *partitionState) advance(t int64, th Thresholds, emit func(transition)) {
	if t > p.watermark {
		p.watermark = t
	}
	for id := range p.watch {
		if tr, ok := p.evaluate(id, p.watermark, th); ok {
			emit(tr)
		}
	}
}

// evaluate applies the visibility-loss rule to one prefix at event time t.
func (p *partitionState) evaluate(id uint32, t int64, th Thresholds) (transition, bool) {
	if t > p.watermark {
		p.watermark = t
	}
	base := p.baseline(id).andCount(p.up)
	vis := p.now(id).andCount(p.up)
	hold := th.Hold.Nanoseconds()
	if base < th.MinBaselinePeers {
		// Too few observers to judge. Only pending prefixes are reset; an open
		// anomaly stays open until visibility can be measured again.
		if p.status[id] == statusPending {
			p.setStatus(id, statusNormal, t)
		}
		return transition{}, false
	}
	ratio := float64(vis) / float64(base)
	tr := transition{prefix: p.prefixes[id], origin: p.origin[id], observed: t, baseline: base, visible: vis}

	switch p.status[id] {
	case statusNormal:
		if ratio < th.LossRatio {
			p.setStatus(id, statusPending, t)
		}
	case statusPending:
		switch {
		case ratio >= th.LossRatio:
			p.setStatus(id, statusNormal, t)
		case t-p.since[id] >= hold:
			p.startedAt[id] = p.since[id]
			p.setStatus(id, statusLost, t)
			tr.started, tr.startedAt = true, p.startedAt[id]
			return tr, true
		}
	case statusLost:
		if ratio >= th.RecoveryRatio {
			p.setStatus(id, statusRecovering, t)
		}
	case statusRecovering:
		switch {
		case ratio < th.RecoveryRatio:
			p.status[id] = statusLost
		case t-p.since[id] >= hold:
			tr.startedAt = p.startedAt[id]
			p.setStatus(id, statusNormal, t)
			return tr, true
		}
	}
	return transition{}, false
}

func (p *partitionState) setStatus(id uint32, s status, t int64) {
	p.status[id], p.since[id] = s, t
	if s == statusNormal {
		delete(p.watch, id)
	} else {
		p.watch[id] = struct{}{}
	}
}

// openAnomalies returns how many prefixes currently have an open anomaly.
func (p *partitionState) openAnomalies() int {
	n := 0
	for id := range p.watch {
		if s := p.status[id]; s == statusLost || s == statusRecovering {
			n++
		}
	}
	return n
}
