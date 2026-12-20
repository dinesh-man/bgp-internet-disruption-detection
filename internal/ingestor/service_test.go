package ingestor

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
)

// fakePublisher records published records and reports result to each callback.
type fakePublisher struct {
	records []kafka.Record
	result  error
}

func (p *fakePublisher) Publish(rec kafka.Record, done func(error)) {
	p.records = append(p.records, rec)
	done(p.result)
}

func newTestService(pub Publisher) (*Service, *Metrics) {
	m := NewMetrics(prometheus.NewRegistry())
	return NewService(pub, m, slog.New(slog.NewTextHandler(io.Discard, nil))), m
}

func TestServicePublishesBGPMessages(t *testing.T) {
	sample, err := os.ReadFile("testdata/ris_message.json")
	if err != nil {
		t.Fatal(err)
	}
	pub := &fakePublisher{}
	svc, m := newTestService(pub)
	received := time.Date(2026, time.December, 20, 5, 49, 32, 0, time.UTC)

	svc.Handle(Message{Data: sample, ReceivedAt: received})

	if len(pub.records) != 1 {
		t.Fatalf("published %d records, want 1", len(pub.records))
	}
	rec := pub.records[0]
	if string(rec.Key) != "rrc13.ripe.net|195.208.208.147" {
		t.Errorf("key = %q", rec.Key)
	}
	if string(rec.Value) != string(sample) {
		t.Error("value is not the original message")
	}
	wantHeaders := []kafka.Header{
		{Key: "source", Value: "rislive"},
		{Key: "received_at", Value: "2026-12-20T05:49:32Z"},
		{Key: "schema", Value: "rislive.message.v1"},
	}
	for i, h := range wantHeaders {
		if rec.Headers[i] != h {
			t.Errorf("header %d = %+v, want %+v", i, rec.Headers[i], h)
		}
	}
	if got := testutil.ToFloat64(m.Published); got != 1 {
		t.Errorf("published = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.Received.WithLabelValues("UPDATE")); got != 1 {
		t.Errorf("received{UPDATE} = %v, want 1", got)
	}
}

func TestServiceDoesNotPublishControlMessages(t *testing.T) {
	pub := &fakePublisher{}
	svc, m := newTestService(pub)

	svc.Handle(Message{Data: []byte(`{"type":"ris_subscribe_ok","data":{}}`)})
	svc.Handle(Message{Data: []byte(`{"type":"ris_error","data":{"message":"slow"}}`)})
	svc.Handle(Message{Data: []byte(`{"type":"pong","data":null}`)})
	svc.Handle(Message{Data: []byte(`not json`)})

	if len(pub.records) != 0 {
		t.Errorf("published %d records, want 0", len(pub.records))
	}
	if got := testutil.ToFloat64(m.Invalid); got != 1 {
		t.Errorf("invalid = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.Received.WithLabelValues("ris_error")); got != 1 {
		t.Errorf("received{ris_error} = %v, want 1", got)
	}
}

func TestServiceDeliveryOutcomes(t *testing.T) {
	sample, err := os.ReadFile("testdata/ris_message.json")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		result error
		metric func(*Metrics) prometheus.Counter
	}{
		{"acknowledged", nil, func(m *Metrics) prometheus.Counter { return m.Published }},
		{"buffer full is dropped", kafka.ErrBufferFull, func(m *Metrics) prometheus.Counter { return m.Dropped }},
		{"delivery failure", errors.New("broker unavailable"), func(m *Metrics) prometheus.Counter { return m.PublishErrors }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, m := newTestService(&fakePublisher{result: tt.result})
			svc.Handle(Message{Data: sample, ReceivedAt: time.Now()})
			if got := testutil.ToFloat64(tt.metric(m)); got != 1 {
				t.Errorf("counter = %v, want 1", got)
			}
		})
	}
}
