package kafka

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestLagMonitorPublishesPerPartitionLagAndSurvivesErrors(t *testing.T) {
	reg := prometheus.NewRegistry()
	var mu sync.Mutex
	replies := []struct {
		lag map[int32]int64
		err error
	}{
		{map[int32]int64{0: 120, 1: 30}, nil},
		{nil, errors.New("broker unreachable")},
		{map[int32]int64{1: 7}, nil}, // partition 0 revoked
	}
	calls, closed := 0, false
	lag := func(context.Context) (map[int32]int64, error) {
		mu.Lock()
		defer mu.Unlock()
		r := replies[min(calls, len(replies)-1)]
		calls++
		return r.lag, r.err
	}
	m := newLagMonitor(reg, lag, func() { closed = true }, "normalizer", "routing.raw", time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned %v; a stopped monitor returns nil", err)
	}

	if got := testutil.ToFloat64(m.gauge.WithLabelValues("1")); got != 7 {
		t.Errorf("lag of partition 1 = %v, want the last successful read, 7", got)
	}
	if n := testutil.CollectAndCount(m.gauge); n != 1 {
		t.Errorf("%d partitions reported, want 1: a revoked partition must disappear", n)
	}
	if got := testutil.ToFloat64(m.errors); got != 1 {
		t.Errorf("kafka_consumer_lag_errors_total = %v, want 1", got)
	}
	if !closed {
		t.Error("the lag reader's client was not closed")
	}
}
