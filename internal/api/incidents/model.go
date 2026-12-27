// Package incidents serves the incidents resource (api/incidents/): the listing
// with cursor pagination, and one incident with its prefixes and member networks.
//
//	handler.go     HTTP: parse the request, call the service, write the response
//	service.go     rules: filters, page size, cursors; no HTTP, no SQL
//	repository.go  PostgreSQL access
package incidents

import "time"

// Incident is an incident as the correlator stored it.
type Incident struct {
	ID, Kind, Status string
	ASN              *int64 // affected network; nil for country incidents
	NetworkName      string
	Country          *string
	NewOrigin        *int64 // possible hijacks: the announcing network
	NewOriginName    *string
	StartedAt        time.Time
	EndedAt          *time.Time
	UpdatedAt        time.Time
	NetworkPrefixes  *int32
	AffectedPrefixes int32
	CurrentPrefixes  int32
	PeakPrefixes     int32
	Networks         *int32 // country incidents: member networks
	WarmingUp        bool
	Summary          string
	EvidenceHash     *string
}

// Prefix is one prefix-level anomaly that is part of an incident.
type Prefix struct {
	AnomalyID, Prefix, Kind     string
	NewOrigin                   *int64
	StartedAt                   time.Time
	EndedAt                     *time.Time
	Resolution, RPKI            *string
	BaselinePeers, VisiblePeers *int32
}

// Detail is an incident with its prefixes and, for a country incident, its
// member network incidents.
type Detail struct {
	Incident
	Prefixes []Prefix
	Members  []Incident
}

// Filter selects incidents; empty fields do not filter.
type Filter struct {
	Status, Kind, Country string
	ASN                   int64
	Since, Until          *time.Time
}

// ListQuery is a request for one page.
type ListQuery struct {
	Filter
	Limit  int    // 0: the default
	Cursor string // from the previous page; "" for the first
}

// Page is one page of incidents, newest first.
type Page struct {
	Items      []Incident
	NextCursor string // "" on the last page
}
