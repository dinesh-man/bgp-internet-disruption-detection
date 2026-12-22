package detector

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the detector's Prometheus collectors.
type Metrics struct {
	Events          *prometheus.CounterVec
	Anomalies       *prometheus.CounterVec
	OpenAnomalies   prometheus.Gauge
	Prefixes        prometheus.Gauge
	Peers           prometheus.Gauge
	Partitions      *prometheus.GaugeVec
	SnapshotTime    prometheus.Gauge
	EventLag        prometheus.Gauge
	BuildSeconds    prometheus.Histogram
	CheckpointBytes prometheus.Gauge
	Checkpoints     *prometheus.CounterVec
}

// NewMetrics creates the collectors and registers them with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "detector_events_total",
			Help: "Routing events applied, by kind: announce, withdraw, peer_up, peer_down, skipped or invalid.",
		}, []string{"kind"}),
		Anomalies: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "detector_anomalies_total",
			Help: "Anomaly records produced, by phase: started or ended.",
		}, []string{"phase"}),
		OpenAnomalies: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_open_anomalies",
			Help: "Prefixes with an open visibility-loss anomaly.",
		}),
		Prefixes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_prefixes",
			Help: "Prefixes held in memory across owned partitions.",
		}),
		Peers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_full_table_peers",
			Help: "Full-table peers that count for visibility.",
		}),
		Partitions: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "detector_partitions",
			Help: "Owned partitions, by state: loading, warming_up (state may be incomplete) or exact.",
		}, []string{"state"}),
		SnapshotTime: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_snapshot_timestamp_seconds",
			Help: "Time of the RIS snapshot the baselines were taken from.",
		}),
		EventLag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_event_lag_seconds",
			Help: "Age of the latest applied event in the most behind partition.",
		}),
		BuildSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "detector_snapshot_build_seconds",
			Help:    "Time to download (if needed) and build state from a snapshot.",
			Buckets: prometheus.ExponentialBuckets(10, 2, 8),
		}),
		CheckpointBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "detector_checkpoint_bytes",
			Help: "Compressed size of the last checkpoint round, all owned partitions.",
		}),
		Checkpoints: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "detector_checkpoint_loads_total",
			Help: "Partition starts, by source: checkpoint or snapshot.",
		}, []string{"source"}),
	}
	reg.MustRegister(m.Events, m.Anomalies, m.OpenAnomalies, m.Prefixes, m.Peers, m.Partitions,
		m.SnapshotTime, m.EventLag, m.BuildSeconds, m.CheckpointBytes, m.Checkpoints)
	return m
}
