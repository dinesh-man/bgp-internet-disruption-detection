package normalizer

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

var errInvalidMessage = errors.New("invalid RIS Live message")

// risMessage is the subset of a RIS Live message the normalizer uses
// (https://ris-live.ripe.net/manual/).
type risMessage struct {
	Type string  `json:"type"`
	Data risData `json:"data"`
}

type risData struct {
	Timestamp     float64           `json:"timestamp"`
	Peer          string            `json:"peer"`
	PeerASN       string            `json:"peer_asn"`
	ID            string            `json:"id"`
	Host          string            `json:"host"`
	Type          string            `json:"type"`
	Path          []json.RawMessage `json:"path"` // numbers, or arrays for AS sets
	Announcements []risAnnouncement `json:"announcements"`
	Withdrawals   []string          `json:"withdrawals"`
	State         string            `json:"state"`
}

type risAnnouncement struct {
	NextHop  string   `json:"next_hop"`
	Prefixes []string `json:"prefixes"`
}

func parseRIS(b []byte) (risMessage, error) {
	var m risMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return risMessage{}, fmt.Errorf("%w: %w", errInvalidMessage, err)
	}
	if m.Type != "ris_message" {
		return risMessage{}, fmt.Errorf("%w: unexpected message type %q", errInvalidMessage, m.Type)
	}
	d := m.Data
	if d.Host == "" || d.Peer == "" || d.Timestamp <= 0 || math.IsInf(d.Timestamp, 0) || math.IsNaN(d.Timestamp) {
		return risMessage{}, fmt.Errorf("%w: missing host, peer or timestamp", errInvalidMessage)
	}
	return m, nil
}

// eventTime converts RIS Live's fractional Unix seconds (millisecond precision),
// rounded to the microsecond so float conversion leaves no artefacts such as
// .140000104.
func (d risData) eventTime() time.Time {
	return time.UnixMicro(int64(math.Round(d.Timestamp * 1e6))).UTC()
}

func (d risData) peerASN() (uint32, error) {
	asn, err := strconv.ParseUint(d.PeerASN, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid peer_asn %q", errInvalidMessage, d.PeerASN)
	}
	return uint32(asn), nil
}

// asPath flattens the AS path. Elements are AS numbers or, rarely, AS sets (an
// unordered group of ASNs from route aggregation). The origin is the last AS, unless
// the path ends in a set, in which case it is unknown (0).
func (d risData) asPath() (path []uint32, origin uint32, err error) {
	for i, raw := range d.Path {
		var asn uint32
		if json.Unmarshal(raw, &asn) == nil {
			path = append(path, asn)
			if i == len(d.Path)-1 {
				origin = asn
			}
			continue
		}
		var set []uint32
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, 0, fmt.Errorf("%w: invalid AS path element %s", errInvalidMessage, truncate(raw))
		}
		path = append(path, set...)
	}
	return path, origin, nil
}

func truncate(b []byte) string {
	const limit = 64
	if len(b) > limit {
		return string(b[:limit]) + "…"
	}
	return string(b)
}
