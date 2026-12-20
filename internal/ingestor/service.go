package ingestor

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
)

const (
	sourceRISLive = "rislive"
	schemaRaw     = "rislive.message.v1"
	statsInterval = time.Minute
	// warnInterval limits repeated warnings (drops, delivery errors) to one per interval.
	warnInterval = 10 * time.Second
)

// Publisher is the subset of the Kafka producer the service needs.
type Publisher interface {
	Publish(rec kafka.Record, done func(error))
}

// Service turns RIS Live messages into Kafka records.
type Service struct {
	pub     Publisher
	metrics *Metrics
	log     *slog.Logger

	// Plain counters for the periodic stats log; Prometheus counters are not readable.
	messages, bytes, dropped atomic.Uint64
	lastWarn                 atomic.Int64 // unix nanoseconds of the last rate-limited warning
}

// NewService creates a service publishing to pub.
func NewService(pub Publisher, m *Metrics, log *slog.Logger) *Service {
	return &Service{pub: pub, metrics: m, log: log}
}

// Handle processes one message without blocking: BGP messages are published,
// errors and confirmations from RIS Live are logged, everything else is ignored.
func (s *Service) Handle(msg Message) {
	s.metrics.BytesReceived.Add(float64(len(msg.Data)))
	s.bytes.Add(uint64(len(msg.Data)))

	env, err := parseEnvelope(msg.Data)
	if err != nil {
		s.metrics.Invalid.Inc()
		s.warnRateLimited("skipping invalid message", "error", err)
		return
	}

	switch env.Kind {
	case kindMessage:
		s.metrics.Received.WithLabelValues(env.Data.Type).Inc()
		s.messages.Add(1)
		eventTime := env.eventTime()
		s.metrics.EventLag.Observe(msg.ReceivedAt.Sub(eventTime).Seconds())
		s.metrics.LastMessageTime.Set(float64(eventTime.Unix()))
		s.pub.Publish(record(env, msg), s.onDelivery)
	case kindError:
		s.metrics.Received.WithLabelValues(kindError).Inc()
		s.log.Warn("RIS Live reported an error", "message", env.Data.Message)
	case kindSubscribeOK:
		s.log.Info("RIS Live subscription confirmed")
	}
}

// record builds the Kafka record: original bytes as the value, the peer session as
// the key, and provenance headers.
func record(env envelope, msg Message) kafka.Record {
	return kafka.Record{
		Key:   env.key(),
		Value: msg.Data,
		Headers: []kafka.Header{
			{Key: "source", Value: sourceRISLive},
			{Key: "received_at", Value: msg.ReceivedAt.Format(time.RFC3339Nano)},
			{Key: "schema", Value: schemaRaw},
		},
	}
}

// onDelivery runs on a producer goroutine once Kafka accepts or rejects a record.
func (s *Service) onDelivery(err error) {
	switch {
	case err == nil:
		s.metrics.Published.Inc()
	case errors.Is(err, kafka.ErrBufferFull):
		s.metrics.Dropped.Inc()
		s.dropped.Add(1)
		s.warnRateLimited("producer buffer full, dropping records")
	default:
		s.metrics.PublishErrors.Inc()
		s.warnRateLimited("failed to publish record", "error", err)
	}
}

// warnRateLimited logs at most one warning per warnInterval, so a sustained problem
// does not flood the logs at thousands of messages per second.
func (s *Service) warnRateLimited(msg string, args ...any) {
	now := time.Now().UnixNano()
	last := s.lastWarn.Load()
	if now-last < int64(warnInterval) || !s.lastWarn.CompareAndSwap(last, now) {
		return
	}
	s.log.Warn(msg, args...)
}

// RunStats logs throughput once per minute until ctx is cancelled. These lines are
// the basis of the feed measurements in docs/measurements.
func (s *Service) RunStats(ctx context.Context) error {
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	var prevMsgs, prevBytes, prevDropped uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			msgs, bytes, dropped := s.messages.Load(), s.bytes.Load(), s.dropped.Load()
			secs := statsInterval.Seconds()
			s.log.Info("ingest stats",
				"messages_per_sec", float64(msgs-prevMsgs)/secs,
				"bytes_per_sec", float64(bytes-prevBytes)/secs,
				"dropped", dropped-prevDropped,
			)
			prevMsgs, prevBytes, prevDropped = msgs, bytes, dropped
		}
	}
}
