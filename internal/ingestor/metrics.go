package ingestor

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the ingestor's Prometheus collectors.
type Metrics struct {
	Received        *prometheus.CounterVec
	BytesReceived   prometheus.Counter
	Published       prometheus.Counter
	PublishErrors   prometheus.Counter
	Dropped         prometheus.Counter
	Invalid         prometheus.Counter
	Reconnects      prometheus.Counter
	Connected       prometheus.Gauge
	ReconnectGap    prometheus.Histogram
	EventLag        prometheus.Histogram
	LastMessageTime prometheus.Gauge
}

// NewMetrics creates the collectors and registers them with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Received: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ingestor_messages_received_total",
			Help: "RIS Live messages received, by message type.",
		}, []string{"type"}),
		BytesReceived: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_bytes_received_total",
			Help: "Bytes received from RIS Live.",
		}),
		Published: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_published_total",
			Help: "Records acknowledged by Kafka.",
		}),
		PublishErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_publish_errors_total",
			Help: "Records that Kafka failed to accept after retries.",
		}),
		Dropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_dropped_total",
			Help: "Records dropped because the producer buffer was full.",
		}),
		Invalid: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_invalid_total",
			Help: "Messages that could not be parsed and were skipped.",
		}),
		Reconnects: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ingestor_reconnects_total",
			Help: "Reconnections to RIS Live.",
		}),
		Connected: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ingestor_connected",
			Help: "1 while connected to RIS Live, 0 otherwise.",
		}),
		ReconnectGap: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "ingestor_reconnect_gap_seconds",
			Help:    "Time without data between the last message before a disconnect and the first message after reconnecting.",
			Buckets: prometheus.ExponentialBuckets(0.5, 2, 10),
		}),
		EventLag: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "ingestor_event_lag_seconds",
			Help:    "Delay between a route collector observing a BGP message and the ingestor receiving it.",
			Buckets: prometheus.ExponentialBuckets(0.05, 2, 12),
		}),
		LastMessageTime: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ingestor_last_message_timestamp_seconds",
			Help: "Unix time of the last BGP message received.",
		}),
	}
	reg.MustRegister(m.Received, m.BytesReceived, m.Published, m.PublishErrors, m.Dropped,
		m.Invalid, m.Reconnects, m.Connected, m.ReconnectGap, m.EventLag, m.LastMessageTime)
	return m
}
