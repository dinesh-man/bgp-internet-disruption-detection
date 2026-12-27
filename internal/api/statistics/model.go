// Package statistics serves the statistics resource (api/statistics/):
// incidents per country, for dashboards.
//
//	handler.go     HTTP: parse the request, call the service, write the response
//	service.go     rules: windows, aggregation, short-lived cache; no HTTP, no SQL
//	repository.go  PostgreSQL access
package statistics

import "time"

// Count is the number of incidents of one kind in one country that started within
// a window, and how many of them are open.
type Count struct {
	Country, Kind string
	Started, Open int32
}

// Country aggregates a country's counts.
type Country struct {
	Country       string
	Started, Open int32
	ByKind        map[string]int32
}

// CountryStatistics is the per-country view of one window.
type CountryStatistics struct {
	Window      string
	GeneratedAt time.Time
	Countries   []Country // most incidents first
}
