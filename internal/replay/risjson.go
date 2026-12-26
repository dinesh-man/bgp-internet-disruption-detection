package replay

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
)

// risMessage is the RIS Live message format (https://ris-live.ripe.net/manual/)
// that the ingestor publishes for live data. Replayed archive records are written
// in the same format, so the normalizer and everything after it run unchanged.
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
	Path          []any             `json:"path,omitempty"` // AS numbers; an array marks an AS set
	Announcements []risAnnouncement `json:"announcements,omitempty"`
	Withdrawals   []string          `json:"withdrawals,omitempty"`
	State         string            `json:"state,omitempty"`
}

type risAnnouncement struct {
	NextHop  string   `json:"next_hop"`
	Prefixes []string `json:"prefixes"`
}

// toRISLive converts one archive record. ok is false for records with no
// equivalent: session state changes other than coming up or going down.
// seq makes the message ID unique within the file.
func toRISLive(u mrt.Update, collector, file string, seq int) ([]byte, bool, error) {
	d := risData{
		Timestamp: float64(u.Time.UnixMicro()) / 1e6,
		Peer:      u.PeerAddr.String(),
		PeerASN:   strconv.FormatUint(uint64(u.PeerASN), 10),
		ID:        fmt.Sprintf("%s-%d", file, seq),
		Host:      collector + ".ripe.net",
	}
	switch {
	case u.StateChange && u.Established():
		d.Type, d.State = "STATE", "connected"
	case u.StateChange && u.OldState == 6:
		d.Type, d.State = "STATE", "down"
	case u.StateChange:
		return nil, false, nil
	default:
		d.Type = "UPDATE"
		for _, asn := range u.Path {
			d.Path = append(d.Path, asn)
		}
		if n := len(d.Path); n > 0 && u.Origin == 0 {
			d.Path[n-1] = []uint32{u.Path[n-1]} // ends in an AS set: no single origin
		}
		for _, a := range u.Announced {
			ra := risAnnouncement{Prefixes: make([]string, len(a.Prefixes))}
			if a.NextHop.IsValid() {
				ra.NextHop = a.NextHop.String()
			}
			for i, p := range a.Prefixes {
				ra.Prefixes[i] = p.String()
			}
			d.Announcements = append(d.Announcements, ra)
		}
		for _, p := range u.Withdrawn {
			d.Withdrawals = append(d.Withdrawals, p.String())
		}
		if len(d.Announcements) == 0 && len(d.Withdrawals) == 0 {
			return nil, false, nil
		}
	}
	b, err := json.Marshal(risMessage{Type: "ris_message", Data: d})
	return b, err == nil, err
}
