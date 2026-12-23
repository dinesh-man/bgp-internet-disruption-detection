package correlator

import "github.com/prometheus/client_golang/prometheus"

// Metrics are the correlator's Prometheus collectors.
type Metrics struct {
	Anomalies     *prometheus.CounterVec
	Incidents     *prometheus.CounterVec
	OpenIncidents *prometheus.GaugeVec
	SizedNetworks prometheus.Gauge
}

// NewMetrics creates the collectors and registers them with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Anomalies: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "correlator_anomalies_total",
			Help: "Anomaly records consumed, by result: applied, duplicate, sibling (same organisation, ignored) or invalid.",
		}, []string{"result"}),
		Incidents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "correlator_incidents_total",
			Help: "Incidents opened and closed.",
		}, []string{"event"}),
		OpenIncidents: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "correlator_open_incidents",
			Help: "Open incidents owned by this instance, by kind: visibility_loss or possible_hijack.",
		}, []string{"kind"}),
		SizedNetworks: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "correlator_sized_networks",
			Help: "Networks with a known normal prefix count from routing.network-sizes.",
		}),
	}
	reg.MustRegister(m.Anomalies, m.Incidents, m.OpenIncidents, m.SizedNetworks)
	return m
}
