package kafka

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// lagInterval is how often a consumer reads its lag.
const lagInterval = 30 * time.Second

// LagMonitor publishes, per partition, how far a service's consumer group is
// behind on its input topic, as kafka_consumer_lag, so every consumer reports its
// own backlog. The total is
//
//	sum by (group, topic) (max by (group, topic, partition) (kafka_consumer_lag))
//
// which holds both for groups that commit offsets (every replica reports every
// partition) and for consumers that keep their own positions (each partition is
// reported by the replica that owns it).
type LagMonitor struct {
	lag      func(ctx context.Context) (map[int32]int64, error)
	close    func()
	group    string
	topic    string
	interval time.Duration
	gauge    *prometheus.GaugeVec
	errors   prometheus.Counter
	log      *slog.Logger
}

// NewLagMonitor reports the lag of a group that commits its offsets to Kafka.
func NewLagMonitor(reg prometheus.Registerer, brokers []string, group, topic string, log *slog.Logger) (*LagMonitor, error) {
	reader, err := NewLagReader(brokers)
	if err != nil {
		return nil, err
	}
	lag := func(ctx context.Context) (map[int32]int64, error) { return reader.PartitionLag(ctx, group, topic) }
	return newLagMonitor(reg, lag, reader.Close, group, topic, lagInterval, log), nil
}

// NewPositionLagMonitor reports the lag of a consumer that keeps its positions
// itself (an AssignmentHandler): positions returns the next offset it will read
// for each partition it owns and has loaded.
func NewPositionLagMonitor(reg prometheus.Registerer, brokers []string, group, topic string, positions func() map[int32]int64, log *slog.Logger) (*LagMonitor, error) {
	reader, err := NewLagReader(brokers)
	if err != nil {
		return nil, err
	}
	lag := func(ctx context.Context) (map[int32]int64, error) { return reader.PositionLag(ctx, topic, positions()) }
	return newLagMonitor(reg, lag, reader.Close, group, topic, lagInterval, log), nil
}

func newLagMonitor(reg prometheus.Registerer, lag func(context.Context) (map[int32]int64, error), closeFn func(), group, topic string, interval time.Duration, log *slog.Logger) *LagMonitor {
	labels := prometheus.Labels{"group": group, "topic": topic}
	m := &LagMonitor{
		lag: lag, close: closeFn, group: group, topic: topic, interval: interval, log: log,
		gauge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name:        "kafka_consumer_lag",
			Help:        "Records on the input topic not yet processed by the consumer group, per partition.",
			ConstLabels: labels,
		}, []string{"partition"}),
		errors: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "kafka_consumer_lag_errors_total",
			Help:        "Failed attempts to read the consumer group's lag.",
			ConstLabels: labels,
		}),
	}
	reg.MustRegister(m.gauge, m.errors)
	return m
}

// Run reads the lag now and then every interval until ctx ends. A failed read is
// counted and logged, never fatal: the service keeps consuming.
func (m *LagMonitor) Run(ctx context.Context) error {
	defer m.close()
	failing := false
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		lag, err := m.lag(readCtx)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil:
			m.errors.Inc()
			if !failing {
				m.log.Warn("reading consumer lag failed", "group", m.group, "topic", m.topic, "error", err)
			}
			failing = true
		case err == nil:
			// Partitions no longer reported (revoked) disappear.
			m.gauge.Reset()
			for p, n := range lag {
				m.gauge.WithLabelValues(strconv.Itoa(int(p))).Set(float64(n))
			}
			if failing {
				m.log.Info("reading consumer lag works again", "group", m.group, "topic", m.topic)
			}
			failing = false
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
