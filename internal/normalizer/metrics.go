package normalizer

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the normalizer's Prometheus collectors.
type Metrics struct {
	Messages       *prometheus.CounterVec
	Events         *prometheus.CounterVec
	LookupMisses   *prometheus.CounterVec
	PartitionTime  prometheus.Histogram
	RefdataVersion prometheus.Gauge
	RefdataLoaded  prometheus.Gauge
	RefdataEntries *prometheus.GaugeVec
}

// NewMetrics creates the collectors and registers them with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Messages: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "normalizer_messages_total",
			Help: "Raw messages consumed, by result: normalized, ignored (no routing information) or dlq.",
		}, []string{"result"}),
		Events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "normalizer_events_total",
			Help: "Routing events produced, by kind: announce, withdraw or peer_state.",
		}, []string{"kind"}),
		LookupMisses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "normalizer_lookup_misses_total",
			Help: "Events that could not be enriched, by table: prefix_country or network.",
		}, []string{"table"}),
		PartitionTime: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "normalizer_partition_batch_seconds",
			Help:    "Time to map and enqueue one partition's messages from a poll.",
			Buckets: prometheus.ExponentialBuckets(0.001, 2, 14),
		}),
		RefdataVersion: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "normalizer_refdata_version",
			Help: "Version (latest refdata.load_runs id) of the reference data in memory.",
		}),
		RefdataLoaded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "normalizer_refdata_loaded_timestamp_seconds",
			Help: "Unix time the reference data in memory was loaded.",
		}),
		RefdataEntries: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "normalizer_refdata_entries",
			Help: "Entries of reference data in memory, by table.",
		}, []string{"table"}),
	}
	reg.MustRegister(m.Messages, m.Events, m.LookupMisses, m.PartitionTime,
		m.RefdataVersion, m.RefdataLoaded, m.RefdataEntries)
	return m
}
