package ingestor

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// RIS Live server message types.
const (
	kindMessage     = "ris_message"
	kindError       = "ris_error"
	kindSubscribeOK = "ris_subscribe_ok"
)

var errInvalidMessage = errors.New("invalid RIS Live message")

// envelope holds the few fields the ingestor needs: the message kind, the key
// (collector and peer), the BGP message type for metrics and the observation time.
// Everything else is forwarded untouched and parsed downstream by the normalizer.
type envelope struct {
	Kind string `json:"type"`
	Data struct {
		Host      string  `json:"host"`
		Peer      string  `json:"peer"`
		Type      string  `json:"type"`
		Timestamp float64 `json:"timestamp"`
		Message   string  `json:"message"` // set on ris_error
	} `json:"data"`
}

// parseEnvelope decodes msg. A ris_message must carry a collector, a peer and a
// positive timestamp; other kinds are returned as-is.
func parseEnvelope(msg []byte) (envelope, error) {
	var env envelope
	if err := json.Unmarshal(msg, &env); err != nil {
		return envelope{}, fmt.Errorf("%w: %w", errInvalidMessage, err)
	}
	if env.Kind == kindMessage {
		d := env.Data
		if d.Host == "" || d.Peer == "" || d.Timestamp <= 0 || math.IsInf(d.Timestamp, 0) || math.IsNaN(d.Timestamp) {
			return envelope{}, fmt.Errorf("%w: missing host, peer or timestamp", errInvalidMessage)
		}
	}
	return env, nil
}

// key identifies the peer session a message came from. Using it as the Kafka key
// keeps all messages from one peer in order on a single partition.
func (e envelope) key() []byte {
	return []byte(e.Data.Host + "|" + e.Data.Peer)
}

// eventTime is when the route collector observed the BGP message.
func (e envelope) eventTime() time.Time {
	sec, frac := math.Modf(e.Data.Timestamp)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}
