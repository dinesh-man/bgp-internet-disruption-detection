package detector

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
)

// status is where a prefix is in the visibility-loss lifecycle.
type status uint8

const (
	statusNormal     status = iota
	statusPending           // threshold crossed, not yet for the hold time
	statusLost              // anomaly open
	statusRecovering        // anomaly open, back across the threshold, not yet for the hold time
	statusSuppressed        // unexpected origin judged legitimate (RPKI-valid or expected origin in path)
)

// Thresholds are the detection rules' parameters.
type Thresholds struct {
	MinBaselinePeers int           // only judge visibility of prefixes normally seen by at least this many peers
	LossRatio        float64       // below this share of the baseline counts as lost
	RecoveryRatio    float64       // above this share counts as recovered
	Hold             time.Duration // how long a crossing must last before it counts
	OriginMinPeers   int           // an unexpected origin must be used by at least this many peers...
	OriginShare      float64       // ...and by at least this share of the peers considered
	NewNormalAfter   time.Duration // open anomalies the newest snapshot confirms end as the new normal after this long
}

// ruleVersion identifies the detection rules recorded in each anomaly.
const ruleVersion = "visibility-loss/1,origin/1"

// anomalyKind is the type of a detected change.
type anomalyKind uint8

const (
	kindVisibility anomalyKind = iota
	kindOrigin
	kindSubprefix
)

func (k anomalyKind) String() string {
	return [...]string{"visibility_loss", "origin_change", "subprefix_origin"}[k]
}

// transition is a confirmed change of an anomaly, reported to the caller.
type transition struct {
	kind      anomalyKind
	prefix    netip.Prefix
	origin    uint32 // expected origin
	started   bool   // true: anomaly started; false: ended
	startedAt int64
	observed  int64
	baseline  int // visibility: baseline peers; origin: peers considered
	visible   int // visibility: visible peers; origin: peers using the new origin

	newOrigin uint32
	rpki      rpkiState
	inPath    bool
	covering  netip.Prefix
	newNormal bool // ended because the situation became the new normal
}

// id returns the anomaly's deterministic identifier.
func (tr transition) id() string {
	kind := tr.kind.String()
	if tr.kind != kindVisibility {
		kind += "/" + strconv.FormatUint(uint64(tr.newOrigin), 10)
	}
	return anomalyID(kind, tr.prefix, tr.startedAt)
}

// rules bundles what evaluation needs besides the state: thresholds and the RPKI
// records current when the batch is processed (nil until available).
type rules struct {
	th         Thresholds
	vrps       *vrpSet
	onSuppress func(rpkiValid bool) // optional: counts legitimate origins that were not reported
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

	// Origins (sparse: almost every prefix has exactly one, expected origin).
	known    map[uint32][]uint32     // extra origins already present in the baseline (anycast, multi-homing)
	cover    map[uint32]netip.Prefix // new prefixes inside another network's block: the covering prefix
	alt      map[uint32][]*altOrigin // announcements by unexpected origins
	altWatch map[*altOrigin]uint32   // alternate origins not in normal status → prefix id

	deadlines      deadlineHeap                   // when pending and recovering holds end
	deadlinesReady bool                           // false after loading or carrying over: rebuilt on first use
	covering       *prefixtable.Table[coverEntry] // shared, read-only: every snapshot prefix → origin and peers
}

func newPartitionState(id int32, peers *peerTable, snapshotTime time.Time) *partitionState {
	p := &partitionState{
		id: id, peers: peers, words: peers.words(), snapshotTime: snapshotTime,
		index: make(map[netip.Prefix]uint32), watch: make(map[uint32]struct{}),
		known: make(map[uint32][]uint32), cover: make(map[uint32]netip.Prefix),
		alt: make(map[uint32][]*altOrigin), altWatch: make(map[*altOrigin]uint32),
		covering: prefixtable.New[coverEntry](),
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
	id, _ := p.lookupOrAddNew(prefix)
	return id
}

// lookupOrAddNew is lookupOrAdd that also reports whether the prefix was added.
func (p *partitionState) lookupOrAddNew(prefix netip.Prefix) (uint32, bool) {
	if id, ok := p.index[prefix]; ok {
		return id, false
	}
	id := uint32(len(p.prefixes)) //nolint:gosec // far below 2^32 prefixes
	p.index[prefix] = id
	p.prefixes = append(p.prefixes, prefix)
	p.bits = append(p.bits, make([]uint64, 2*p.words)...)
	p.origin = append(p.origin, 0)
	p.status = append(p.status, statusNormal)
	p.since = append(p.since, 0)
	p.startedAt = append(p.startedAt, 0)
	return id, true
}

// addSnapshotRoute records, while building from a snapshot, that a peer had a
// route to the prefix: it is part of both the baseline and the current state.
// The first origin seen is the expected one; further origins in the snapshot are
// known (legitimate multi-origin prefixes such as anycast).
func (p *partitionState) addSnapshotRoute(prefix netip.Prefix, peer int, origin uint32) {
	id := p.lookupOrAdd(prefix)
	p.baseline(id).set(peer)
	p.now(id).set(peer)
	// With several origins in the snapshot (anycast, multi-homing) all are expected;
	// the lowest AS number is the one named in reports, so the choice does not
	// depend on the order snapshot files are read.
	switch {
	case origin == 0 || origin == p.origin[id]:
	case p.origin[id] == 0:
		p.origin[id] = origin
	case origin < p.origin[id]:
		p.known[id] = append(slices.DeleteFunc(p.known[id], func(o uint32) bool { return o == origin }), p.origin[id])
		p.origin[id] = origin
	case !p.expected(id, origin):
		p.known[id] = append(p.known[id], origin)
	}
}

// announce applies an announcement, evaluates the prefix's visibility and, for an
// unexpected origin, the origin rules.
func (p *partitionState) announce(prefix netip.Prefix, peer peerKey, origin uint32, path []uint32, t int64, r rules) []transition {
	i, ok := p.peers.lookup(peer, prefix.Addr().Is6())
	if !ok {
		return nil
	}
	id, added := p.lookupOrAddNew(prefix)
	if added {
		p.setExpectedOrigin(id, origin, r.th.MinBaselinePeers)
	} else if p.origin[id] == 0 && p.cover[id] == (netip.Prefix{}) {
		p.origin[id] = origin
	}
	p.now(id).set(i)

	var out []transition
	if tr, ok := p.evaluate(id, t, r.th); ok {
		out = append(out, tr)
	}
	return append(out, p.trackOrigin(id, i, origin, path, t, r)...)
}

// withdraw applies a withdrawal and evaluates the prefix and its alternate origins.
func (p *partitionState) withdraw(prefix netip.Prefix, peer peerKey, t int64, r rules) []transition {
	i, ok := p.peers.lookup(peer, prefix.Addr().Is6())
	if !ok {
		return nil
	}
	id, ok := p.index[prefix]
	if !ok {
		return nil
	}
	p.now(id).clear(i)
	p.clearAlt(id, i, nil)
	var out []transition
	if tr, ok := p.evaluate(id, t, r.th); ok {
		out = append(out, tr)
	}
	return append(out, p.evaluateAlts(id, t, r)...)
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
	for _, alts := range p.alt {
		for _, a := range alts {
			a.peers.clear(i)
		}
	}
}

func (p *partitionState) peerUp(peer peerKey) {
	if i, ok := p.peers.index[peer]; ok {
		p.up.set(i)
	}
}

// advance moves the watermark and re-evaluates prefixes and alternate origins
// waiting for their hold time, so anomalies are confirmed by event time even
// without new events for them.
func (p *partitionState) advance(t int64, r rules, emit func(transition)) {
	if t > p.watermark {
		p.watermark = t
	}
	p.expire(p.watermark, r, emit)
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
			p.schedule(t+hold, id, nil, t)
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
			p.schedule(t+hold, id, nil, t)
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
