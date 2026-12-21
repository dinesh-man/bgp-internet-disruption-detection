package normalizer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// event is one output record with its routing: route changes are keyed by prefix,
// peer state changes go to every partition.
type event struct {
	key       string
	broadcast bool
	msg       *routingv1.RoutingEvent
}

// mapStats counts enrichment misses for metrics.
type mapStats struct {
	prefixCountryMisses int
	networkMisses       int
}

// sourceInfo describes where a raw message came from.
type sourceInfo struct {
	source     string // "rislive" or "mrt"
	receivedAt time.Time
}

// mapMessage converts one raw RIS Live message into routing events. Messages that
// carry no routing information (keepalives, session open/notification, empty
// updates) produce no events and no error.
func mapMessage(raw []byte, src sourceInfo, ref *Refdata) ([]event, mapStats, error) {
	var stats mapStats
	m, err := parseRIS(raw)
	if err != nil {
		return nil, stats, err
	}
	d := m.Data
	peerASN, err := d.peerASN()
	if err != nil {
		return nil, stats, err
	}
	base := func() *routingv1.RoutingEvent {
		return &routingv1.RoutingEvent{
			Source:       src.source,
			Collector:    d.Host,
			Peer:         d.Peer,
			PeerAsn:      peerASN,
			EventTime:    timestamppb.New(d.eventTime()),
			ReceivedTime: timestamppb.New(src.receivedAt),
			SourceRef:    d.ID,
		}
	}

	switch d.Type {
	case "UPDATE":
		return mapUpdate(d, base, ref)
	case "STATE":
		state, err := peerState(d.State)
		if err != nil {
			return nil, stats, err
		}
		e := base()
		e.Payload = &routingv1.RoutingEvent_PeerState{PeerState: &routingv1.PeerStateChange{State: state}}
		e.EventId = eventID(e, "state", d.State)
		return []event{{key: "peer:" + d.Host + "|" + d.Peer, broadcast: true, msg: e}}, stats, nil
	case "KEEPALIVE", "OPEN", "NOTIFICATION":
		return nil, stats, nil
	default:
		return nil, stats, fmt.Errorf("%w: unknown BGP message type %q", errInvalidMessage, d.Type)
	}
}

func mapUpdate(d risData, base func() *routingv1.RoutingEvent, ref *Refdata) ([]event, mapStats, error) {
	var stats mapStats
	path, origin, err := d.asPath()
	if err != nil {
		return nil, stats, err
	}
	var originNet network
	if origin != 0 {
		var ok bool
		if originNet, ok = ref.network(origin); !ok {
			stats.networkMisses++
		}
	}

	var out []event
	add := func(action routingv1.Action, rawPrefix, nextHop string, withPath bool) error {
		p, err := netip.ParsePrefix(rawPrefix)
		if err != nil {
			return fmt.Errorf("%w: invalid prefix %q", errInvalidMessage, rawPrefix)
		}
		// RIS Live sometimes writes prefixes in non-canonical form (for example
		// uncompressed IPv6). The canonical form is the Kafka key, so the same
		// prefix always reaches the same detector instance.
		p = p.Masked()
		country, ok := ref.prefixCountry(p)
		if !ok {
			stats.prefixCountryMisses++
		}
		rc := &routingv1.RouteChange{Action: action, Prefix: p.String(), PrefixCountry: country}
		if withPath {
			rc.AsPath, rc.NextHop = path, nextHop
			rc.OriginAsn, rc.OriginName, rc.OriginCountry = origin, originNet.Name, originNet.Country
		}
		e := base()
		e.Payload = &routingv1.RoutingEvent_Route{Route: rc}
		e.EventId = eventID(e, action.String(), rc.Prefix, joinPath(path, withPath))
		out = append(out, event{key: rc.Prefix, msg: e})
		return nil
	}

	for _, a := range d.Announcements {
		for _, p := range a.Prefixes {
			if err := add(routingv1.Action_ACTION_ANNOUNCE, p, a.NextHop, true); err != nil {
				return nil, stats, err
			}
		}
	}
	for _, p := range d.Withdrawals {
		if err := add(routingv1.Action_ACTION_WITHDRAW, p, "", false); err != nil {
			return nil, stats, err
		}
	}
	return out, stats, nil
}

func peerState(s string) (routingv1.PeerState, error) {
	switch s {
	case "connected", "up":
		return routingv1.PeerState_PEER_STATE_UP, nil
	case "down":
		return routingv1.PeerState_PEER_STATE_DOWN, nil
	default:
		return 0, fmt.Errorf("%w: unknown peer state %q", errInvalidMessage, s)
	}
}

// eventID derives a deterministic identifier from the event's content, so the same
// observation always gets the same ID — whether re-delivered by Kafka or replayed
// from archives — and consumers can drop duplicates.
func eventID(e *routingv1.RoutingEvent, parts ...string) string {
	h := sha256.New()
	for _, s := range append([]string{
		e.GetSource(), e.GetCollector(), e.GetPeer(),
		strconv.FormatInt(e.GetEventTime().AsTime().UnixNano(), 10),
	}, parts...) {
		h.Write([]byte(s))
		h.Write([]byte{0}) // separator, so ("ab","c") and ("a","bc") differ
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func joinPath(path []uint32, include bool) string {
	if !include {
		return ""
	}
	var b strings.Builder
	for i, asn := range path {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.FormatUint(uint64(asn), 10))
	}
	return b.String()
}
