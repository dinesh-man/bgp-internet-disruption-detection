package normalizer

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

const (
	schemaRoutingEvent = "routing.v1.RoutingEvent"
	stageName          = "normalizer"
)

// Producer is the subset of the Kafka producer the service needs.
type Producer interface {
	Produce(ctx context.Context, rec kafka.Record, done func(error))
	Flush(ctx context.Context) error
}

// RefdataSource provides the current reference data snapshot.
type RefdataSource interface {
	Current() *Refdata
}

// Service maps raw messages to routing events. It implements kafka.Handler.
type Service struct {
	prod       Producer
	refdata    RefdataSource
	dlqTopic   string
	partitions int // partitions of the output topic, for broadcasting peer state
	metrics    *Metrics
	log        *slog.Logger

	mu          sync.Mutex
	deliveryErr error // first delivery failure since the last Flush
}

// NewService creates a service. outputPartitions is the output topic's partition
// count; peer state changes are written to every partition.
func NewService(prod Producer, ref RefdataSource, dlqTopic string, outputPartitions int, m *Metrics, log *slog.Logger) *Service {
	return &Service{prod: prod, refdata: ref, dlqTopic: dlqTopic, partitions: outputPartitions, metrics: m, log: log}
}

// HandlePartition implements kafka.Handler. Messages that cannot be parsed are sent
// to the dead-letter topic and never block the partition.
func (s *Service) HandlePartition(ctx context.Context, msgs []kafka.Message) error {
	started := time.Now()
	defer func() { s.metrics.PartitionTime.Observe(time.Since(started).Seconds()) }()

	ref := s.refdata.Current()
	for _, m := range msgs {
		if err := ctx.Err(); err != nil {
			return err
		}
		events, stats, err := mapMessage(m.Value, sourceOf(m), ref)
		if err != nil {
			s.toDLQ(ctx, m, err)
			continue
		}
		s.metrics.LookupMisses.WithLabelValues("prefix_country").Add(float64(stats.prefixCountryMisses))
		s.metrics.LookupMisses.WithLabelValues("network").Add(float64(stats.networkMisses))
		if len(events) == 0 {
			s.metrics.Messages.WithLabelValues("ignored").Inc()
			continue
		}
		for _, e := range events {
			if err := s.publish(ctx, e); err != nil {
				return err
			}
		}
		s.metrics.Messages.WithLabelValues("normalized").Inc()
	}
	return nil
}

func (s *Service) publish(ctx context.Context, e event) error {
	value, err := proto.Marshal(e.msg)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	headers := []kafka.Header{
		{Key: "source", Value: e.msg.GetSource()},
		{Key: "schema", Value: schemaRoutingEvent},
	}
	// The record time is the observation time, so time-based offset lookups (the
	// detector replays from a snapshot's time) also work for replayed history.
	rec := kafka.Record{Key: []byte(e.key), Value: value, Headers: headers, Timestamp: e.msg.GetEventTime().AsTime()}
	if !e.broadcast {
		s.prod.Produce(ctx, rec, s.onDelivery)
		s.metrics.Events.WithLabelValues(kindOf(e.msg)).Inc()
		return nil
	}
	// Every detector instance owns some partitions and must learn that a peer's
	// session changed, in order with that peer's route changes on its partitions.
	for p := range s.partitions {
		rec.Partition, rec.ExplicitPartition = int32(p), true //nolint:gosec // partition counts are small
		s.prod.Produce(ctx, rec, s.onDelivery)
	}
	s.metrics.Events.WithLabelValues(kindOf(e.msg)).Inc()
	return nil
}

// toDLQ forwards the original record with the reason it failed.
func (s *Service) toDLQ(ctx context.Context, m kafka.Message, cause error) {
	s.metrics.Messages.WithLabelValues("dlq").Inc()
	headers := append([]kafka.Header{}, m.Headers...)
	headers = append(headers,
		kafka.Header{Key: "error", Value: cause.Error()},
		kafka.Header{Key: "failed_stage", Value: stageName},
		kafka.Header{Key: "source_topic", Value: m.Topic},
		kafka.Header{Key: "source_partition", Value: strconv.Itoa(int(m.Partition))},
		kafka.Header{Key: "source_offset", Value: strconv.FormatInt(m.Offset, 10)},
	)
	s.prod.Produce(ctx, kafka.Record{Topic: s.dlqTopic, Key: m.Key, Value: m.Value, Headers: headers}, s.onDelivery)
	s.log.Debug("sent message to dead-letter topic", "error", cause, "partition", m.Partition, "offset", m.Offset)
}

// onDelivery records the first delivery failure; Flush reports it so the batch's
// offsets are not committed.
func (s *Service) onDelivery(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deliveryErr == nil {
		s.deliveryErr = err
	}
}

// Flush implements kafka.Handler: it waits until every record of the batch is
// acknowledged and fails if any was not.
func (s *Service) Flush(ctx context.Context) error {
	if err := s.prod.Flush(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.deliveryErr
	s.deliveryErr = nil
	if err != nil {
		return fmt.Errorf("delivery failed: %w", err)
	}
	return nil
}

func sourceOf(m kafka.Message) sourceInfo {
	src := sourceInfo{source: m.Header("source"), receivedAt: m.Timestamp.UTC()}
	if t, err := time.Parse(time.RFC3339Nano, m.Header("received_at")); err == nil {
		src.receivedAt = t
	}
	if src.source == "" {
		src.source = "rislive"
	}
	return src
}

func kindOf(e *routingv1.RoutingEvent) string {
	switch {
	case e.GetPeerState() != nil:
		return "peer_state"
	case e.GetRoute().GetAction() == routingv1.Action_ACTION_WITHDRAW:
		return "withdraw"
	default:
		return "announce"
	}
}
