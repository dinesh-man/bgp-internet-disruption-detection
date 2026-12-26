package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"time"

	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// Incident kinds.
const (
	kindVisibility = "visibility_loss"
	kindHijack     = "possible_hijack"
)

// dedupWindow is how long ended anomaly IDs are remembered, so a re-delivered or
// replayed STARTED record (the detector re-detects after restarts) is not counted again.
const dedupWindow = 24 * time.Hour

// anomaly is one prefix-level anomaly the correlator tracks.
type anomaly struct {
	id         string
	asn        uint32 // affected network
	kind       string // visibility_loss, origin_change or subprefix_origin
	prefix     netip.Prefix
	newOrigin  uint32
	startedAt  time.Time
	endedAt    time.Time // zero while open
	incidentID string
	baseline   int
	visible    int
	rpki       string
	warming    bool
	resolution string // recovered or new_normal, once ended
}

func (a *anomaly) open() bool { return a.endedAt.IsZero() }

// incident groups the anomalies of one network: a visibility loss, or a possible
// hijack by one unexpected origin.
type incident struct {
	id              string
	kind            string
	asn             uint32
	newOrigin       uint32
	startedAt       time.Time
	endedAt         time.Time
	open            bool
	networkPrefixes int // the network's normal prefix count; 0 if unknown
	anomalies       []*anomaly
	current, peak   int
	quietSince      time.Time // when current last dropped to zero
	warming         bool
	summary         string
	evidenceHash    string
}

// networkState is everything open for one affected network.
type networkState struct {
	open    map[string]*anomaly
	vis     *incident
	hijacks map[uint32]*incident
}

// Lookups provides the reference data the engine needs.
type Lookups interface {
	Size(asn uint32) int
	Get(asn uint32) Network
	Siblings(a, b uint32) bool
}

// Engine applies anomalies to per-network state and decides when incidents open
// and close. It uses event time (a watermark of the anomaly timestamps), so the
// same anomalies always produce the same incidents. It records what changed for
// the store. Not safe for concurrent use.
type Engine struct {
	rules    Rules
	lookups  Lookups
	networks map[uint32]*networkState
	ended    map[string]time.Time // recently ended anomaly IDs → end time
	// Event-time watermarks per Kafka partition: incidents close based on how far
	// their own partition has progressed. A single watermark across partitions
	// would depend on how far ahead other partitions happen to be read — which
	// varies between runs, especially in a fast replay.
	owner func(asn uint32) int32 // partition of a network; nil: one partition
	wms   map[int32]time.Time
	wm    time.Time // the latest of all, for forgetting old IDs

	dirtyAnomalies map[string]*anomaly
	dirtyIncidents map[string]*incident
	stats          EngineStats
}

// EngineStats counts outcomes for metrics.
type EngineStats struct {
	Duplicates, Siblings int
	Opened, Closed       []*incident
}

// NewEngine returns an empty engine.
func NewEngine(rules Rules, lookups Lookups) *Engine {
	return &Engine{
		rules: rules, lookups: lookups, networks: map[uint32]*networkState{}, ended: map[string]time.Time{}, wms: map[int32]time.Time{},
		dirtyAnomalies: map[string]*anomaly{}, dirtyIncidents: map[string]*incident{},
	}
}

func (e *Engine) network(asn uint32) *networkState {
	n := e.networks[asn]
	if n == nil {
		n = &networkState{open: map[string]*anomaly{}, hijacks: map[uint32]*incident{}}
		e.networks[asn] = n
	}
	return n
}

// Apply processes one anomaly record.
func (e *Engine) Apply(r *routingv1.Anomaly) {
	started := r.GetPhase() == routingv1.AnomalyPhase_ANOMALY_PHASE_STARTED
	observed := r.GetObservedAt().AsTime()
	p := e.partition(r.GetOriginAsn())
	e.advanceTo(p, observed)
	// Incidents that became quiet by this anomaly's time close first, so whether a
	// prefix failing again rejoins an incident never depends on where a batch of
	// Kafka records happened to end.
	e.closeQuiet(p)
	n := e.network(r.GetOriginAsn())
	if !started {
		e.end(n, r.GetAnomalyId(), observed, resolutionName(r.GetResolution()))
		return
	}
	if _, ok := n.open[r.GetAnomalyId()]; ok {
		e.stats.Duplicates++
		return
	}
	if _, ok := e.ended[r.GetAnomalyId()]; ok {
		e.stats.Duplicates++
		return
	}
	a := fromProto(r)
	if a.kind != kindVisibility && e.lookups.Siblings(a.asn, a.newOrigin) {
		// Another AS number of the same organisation announcing the prefix.
		e.stats.Siblings++
		return
	}
	n.open[a.id] = a
	e.dirtyAnomalies[a.id] = a
	if a.kind == kindVisibility {
		e.visibilityStarted(n, a)
	} else {
		e.hijackStarted(n, a)
	}
}

func fromProto(r *routingv1.Anomaly) *anomaly {
	a := &anomaly{
		id: r.GetAnomalyId(), asn: r.GetOriginAsn(), startedAt: r.GetStartedAt().AsTime(),
		warming: r.GetProvenance().GetWarmingUp(),
	}
	a.prefix, _ = netip.ParsePrefix(r.GetPrefix())
	switch r.GetKind() {
	case routingv1.AnomalyKind_ANOMALY_KIND_VISIBILITY_LOSS:
		a.kind = kindVisibility
		a.baseline, a.visible = int(r.GetVisibility().GetBaselinePeers()), int(r.GetVisibility().GetVisiblePeers())
	case routingv1.AnomalyKind_ANOMALY_KIND_SUBPREFIX_ORIGIN:
		a.kind = "subprefix_origin"
	default:
		a.kind = "origin_change"
	}
	if o := r.GetOrigin(); o != nil {
		a.newOrigin = o.GetNewOrigin()
		a.baseline, a.visible = int(o.GetPeersConsidered()), int(o.GetPeersWithNewOrigin())
		a.rpki = rpkiName(o.GetRpki())
	}
	return a
}

func rpkiName(s routingv1.RpkiState) string {
	switch s {
	case routingv1.RpkiState_RPKI_STATE_VALID:
		return "valid"
	case routingv1.RpkiState_RPKI_STATE_INVALID:
		return "invalid"
	case routingv1.RpkiState_RPKI_STATE_NOT_FOUND:
		return "not_found"
	default:
		return "unknown"
	}
}

// visibilityStarted attaches a visibility anomaly to the network's open incident
// or opens one when enough of the network is affected at once.
func (e *Engine) visibilityStarted(n *networkState, a *anomaly) {
	if n.vis != nil {
		e.attach(n.vis, a)
		return
	}
	var open []*anomaly
	for _, x := range n.open {
		if x.kind == kindVisibility {
			open = append(open, x)
		}
	}
	size := e.lookups.Size(a.asn)
	if !e.qualifies(len(open), size) {
		return
	}
	inc := e.newIncident(kindVisibility, a.asn, 0, a, open)
	inc.networkPrefixes = size
	n.vis = inc
}

// qualifies applies the incident rule: a large share of the network, or many
// prefixes and a smaller share for big networks. Without a known size only the
// absolute number counts.
func (e *Engine) qualifies(affected, size int) bool {
	r := e.rules
	if size <= 0 {
		return affected >= r.LargePrefixes
	}
	share := float64(affected) / float64(size)
	return (affected >= r.MinPrefixes && share >= r.Share) || (affected >= r.LargePrefixes && share >= r.LargeShare)
}

// hijackStarted groups origin anomalies by unexpected origin: every confirmed one
// (the detector already filtered legitimate cases, siblings were filtered above)
// belongs to a possible-hijack incident.
func (e *Engine) hijackStarted(n *networkState, a *anomaly) {
	if inc := n.hijacks[a.newOrigin]; inc != nil {
		e.attach(inc, a)
		return
	}
	n.hijacks[a.newOrigin] = e.newIncident(kindHijack, a.asn, a.newOrigin, a, []*anomaly{a})
}

// newIncident opens an incident that starts when trigger began — the moment the
// network-level rule first held. Earlier anomalies of the network that were still
// open (too few on their own) belong to it with their own start times; dating the
// incident from them would be misleading: in the Egypt 2011 replay, 16 of Telecom
// Egypt's 826 prefixes had been missing since 16:58, five hours before the shutdown.
func (e *Engine) newIncident(kind string, asn, newOrigin uint32, trigger *anomaly, anomalies []*anomaly) *incident {
	start := trigger.startedAt
	inc := &incident{
		id: incidentID(kind, asn, newOrigin, start), kind: kind, asn: asn, newOrigin: newOrigin,
		startedAt: start, open: true,
	}
	for _, x := range anomalies {
		e.attach(inc, x)
	}
	e.stats.Opened = append(e.stats.Opened, inc)
	return inc
}

func (e *Engine) attach(inc *incident, a *anomaly) {
	a.incidentID = inc.id
	inc.anomalies = append(inc.anomalies, a)
	inc.current++
	inc.peak = max(inc.peak, inc.current)
	inc.quietSince = time.Time{}
	inc.warming = inc.warming || a.warming
	e.dirtyAnomalies[a.id] = a
	e.dirtyIncidents[inc.id] = inc
}

// end records that an anomaly ended.
func (e *Engine) end(n *networkState, id string, at time.Time, resolution string) {
	a, ok := n.open[id]
	if !ok {
		e.stats.Duplicates++
		return
	}
	delete(n.open, id)
	a.endedAt, a.resolution = at, resolution
	e.ended[id] = at
	e.dirtyAnomalies[id] = a
	if inc := e.incidentOf(n, a); inc != nil {
		inc.current--
		if inc.current == 0 {
			inc.quietSince = at
		}
		e.dirtyIncidents[inc.id] = inc
	}
}

func (e *Engine) incidentOf(n *networkState, a *anomaly) *incident {
	switch {
	case a.incidentID == "":
		return nil
	case n.vis != nil && n.vis.id == a.incidentID:
		return n.vis
	default:
		for _, inc := range n.hijacks {
			if inc.id == a.incidentID {
				return inc
			}
		}
	}
	return nil
}

// Advance closes incidents that have been quiet for the quiet period at the
// current watermark and forgets old ended anomaly IDs.
func (e *Engine) Advance() {
	for _, n := range e.networks {
		e.closeQuietNetwork(n)
	}
	for id, at := range e.ended {
		if e.wm.Sub(at) > dedupWindow {
			delete(e.ended, id)
		}
	}
}

// closeQuiet closes the quiet incidents of partition p's networks.
func (e *Engine) closeQuiet(p int32) {
	for asn, n := range e.networks {
		if e.partition(asn) == p {
			e.closeQuietNetwork(n)
		}
	}
}

func (e *Engine) closeQuietNetwork(n *networkState) {
	if inc := n.vis; inc != nil && e.quiet(inc) {
		e.close(inc)
		n.vis = nil
	}
	for origin, inc := range n.hijacks {
		if e.quiet(inc) {
			e.close(inc)
			delete(n.hijacks, origin)
		}
	}
}

func (e *Engine) quiet(inc *incident) bool {
	return inc.current == 0 && !inc.quietSince.IsZero() && e.wms[e.partition(inc.asn)].Sub(inc.quietSince) >= e.rules.QuietPeriod
}

func (e *Engine) close(inc *incident) {
	inc.open = false
	inc.endedAt = inc.quietSince
	e.dirtyIncidents[inc.id] = inc
	e.stats.Closed = append(e.stats.Closed, inc)
}

// changes returns, and forgets, what changed since the last call, with summaries
// of changed incidents regenerated.
func (e *Engine) changes() ([]*anomaly, []*incident) {
	as := make([]*anomaly, 0, len(e.dirtyAnomalies))
	for _, a := range e.dirtyAnomalies {
		as = append(as, a)
	}
	is := make([]*incident, 0, len(e.dirtyIncidents))
	for _, inc := range e.dirtyIncidents {
		inc.summary = summarise(inc, e.lookups)
		is = append(is, inc)
	}
	clear(e.dirtyAnomalies)
	clear(e.dirtyIncidents)
	return as, is
}

// takeStats returns and resets the outcome counters.
func (e *Engine) takeStats() EngineStats {
	s := e.stats
	e.stats = EngineStats{}
	return s
}

// forget drops the in-memory state of networks for which keep returns false
// (their partitions moved to another instance).
func (e *Engine) forget(keep func(asn uint32) bool) {
	for asn := range e.networks {
		if !keep(asn) {
			delete(e.networks, asn)
		}
	}
}

func incidentID(kind string, asn, newOrigin uint32, start time.Time) string {
	h := sha256.Sum256([]byte(kind + "\x00" + strconv.FormatUint(uint64(asn), 10) + "\x00" +
		strconv.FormatUint(uint64(newOrigin), 10) + "\x00" + strconv.FormatInt(start.UnixNano(), 10)))
	return hex.EncodeToString(h[:16])
}

func (e *Engine) partition(asn uint32) int32 {
	if e.owner == nil {
		return 0
	}
	return e.owner(asn)
}

func (e *Engine) advanceTo(p int32, t time.Time) {
	if t.After(e.wms[p]) {
		e.wms[p] = t
	}
	if t.After(e.wm) {
		e.wm = t
	}
}

// restore installs state loaded from the store for partition p.
func (e *Engine) restore(p int32, l State) {
	for _, inc := range l.incidents {
		if inc.evidenceHash == "" {
			e.dirtyIncidents[inc.id] = inc // opened before evidence existed: write it now
		}
		n := e.network(inc.asn)
		if inc.kind == kindVisibility {
			n.vis = inc
		} else {
			n.hijacks[inc.newOrigin] = inc
		}
		for _, a := range inc.anomalies {
			if a.open() {
				n.open[a.id] = a
			}
		}
	}
	for _, a := range l.open {
		e.network(a.asn).open[a.id] = a
	}
	for id, at := range l.ended {
		e.ended[id] = at
	}
	e.advanceTo(p, l.latest)
}

func resolutionName(r routingv1.Resolution) string {
	if r == routingv1.Resolution_RESOLUTION_NEW_NORMAL {
		return "new_normal"
	}
	return "recovered"
}
