package normalizer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

type fakeProducer struct {
	mu      sync.Mutex
	records []kafka.Record
	fail    error
}

func (p *fakeProducer) Produce(_ context.Context, rec kafka.Record, done func(error)) {
	p.mu.Lock()
	p.records = append(p.records, rec)
	p.mu.Unlock()
	done(p.fail)
}

func (p *fakeProducer) Flush(context.Context) error { return nil }

type staticRefdata struct{ r *Refdata }

func (s staticRefdata) Current() *Refdata { return s.r }

func newTestService(prod Producer) (*Service, *Metrics) {
	m := NewMetrics(prometheus.NewRegistry())
	return NewService(prod, staticRefdata{testRefdata()}, "routing.dlq", 3, m, slog.New(slog.NewTextHandler(io.Discard, nil))), m
}

func messages(t *testing.T) []kafka.Message {
	t.Helper()
	var out []kafka.Message
	for i, s := range samples(t) {
		out = append(out, kafka.Message{
			Topic: "routing.raw", Partition: 2, Offset: int64(100 + i), Key: []byte("k"), Value: s,
			Headers: []kafka.Header{{Key: "source", Value: "rislive"}, {Key: "received_at", Value: "2026-12-20T05:49:32Z"}},
		})
	}
	return out
}

func TestServiceProducesEventsAndBroadcastsPeerState(t *testing.T) {
	prod := &fakeProducer{}
	svc, m := newTestService(prod)

	if err := svc.HandlePartition(context.Background(), messages(t)); err != nil {
		t.Fatalf("HandlePartition() error: %v", err)
	}
	if err := svc.Flush(context.Background()); err != nil {
		t.Fatalf("Flush() error: %v", err)
	}

	// 2 + 1 + 2 route events, plus the peer state written to each of 3 partitions.
	var routes, broadcast []kafka.Record
	for _, r := range prod.records {
		if r.ExplicitPartition {
			broadcast = append(broadcast, r)
		} else {
			routes = append(routes, r)
		}
	}
	if len(routes) != 5 || len(broadcast) != 3 {
		t.Fatalf("got %d route records and %d broadcast records, want 5 and 3", len(routes), len(broadcast))
	}
	for i, r := range broadcast {
		if r.Partition != int32(i) {
			t.Errorf("broadcast %d went to partition %d", i, r.Partition)
		}
	}

	var e routingv1.RoutingEvent
	if err := proto.Unmarshal(routes[0].Value, &e); err != nil {
		t.Fatal(err)
	}
	if string(routes[0].Key) != "203.0.113.0/24" || e.GetRoute().GetPrefix() != "203.0.113.0/24" {
		t.Errorf("first record key %q, event %v", routes[0].Key, &e)
	}
	if got := routes[0].Headers; len(got) != 2 || got[1] != (kafka.Header{Key: "schema", Value: "routing.v1.RoutingEvent"}) {
		t.Errorf("headers = %v", got)
	}

	for result, want := range map[string]float64{"normalized": 4, "ignored": 1, "dlq": 0} {
		if got := testutil.ToFloat64(m.Messages.WithLabelValues(result)); got != want {
			t.Errorf("messages{%s} = %v, want %v", result, got, want)
		}
	}
	if got := testutil.ToFloat64(m.Events.WithLabelValues("peer_state")); got != 1 {
		t.Errorf("events{peer_state} = %v, want 1 (counted once, not per partition)", got)
	}
}

func TestServiceSendsInvalidMessagesToDLQ(t *testing.T) {
	prod := &fakeProducer{}
	svc, m := newTestService(prod)
	bad := kafka.Message{Topic: "routing.raw", Partition: 4, Offset: 42, Key: []byte("k"), Value: []byte("not json"),
		Headers: []kafka.Header{{Key: "source", Value: "rislive"}}}

	if err := svc.HandlePartition(context.Background(), []kafka.Message{bad}); err != nil {
		t.Fatalf("HandlePartition() error: %v", err)
	}
	if len(prod.records) != 1 {
		t.Fatalf("got %d records, want 1 DLQ record", len(prod.records))
	}
	rec := prod.records[0]
	if rec.Topic != "routing.dlq" || string(rec.Value) != "not json" || string(rec.Key) != "k" {
		t.Errorf("unexpected DLQ record: %+v", rec)
	}
	headers := map[string]string{}
	for _, h := range rec.Headers {
		headers[h.Key] = h.Value
	}
	if headers["failed_stage"] != "normalizer" || headers["source_topic"] != "routing.raw" ||
		headers["source_partition"] != "4" || headers["source_offset"] != "42" || headers["error"] == "" || headers["source"] != "rislive" {
		t.Errorf("unexpected DLQ headers: %v", headers)
	}
	if got := testutil.ToFloat64(m.Messages.WithLabelValues("dlq")); got != 1 {
		t.Errorf("messages{dlq} = %v, want 1", got)
	}
}

func TestServiceFlushReportsDeliveryFailure(t *testing.T) {
	svc, _ := newTestService(&fakeProducer{fail: errors.New("broker unavailable")})
	if err := svc.HandlePartition(context.Background(), messages(t)[:1]); err != nil {
		t.Fatal(err)
	}
	if err := svc.Flush(context.Background()); err == nil {
		t.Fatal("Flush() = nil, want the delivery failure (offsets must not be committed)")
	}
	if err := svc.Flush(context.Background()); err != nil {
		t.Fatalf("second Flush() = %v, want nil once the failure was reported", err)
	}
}
