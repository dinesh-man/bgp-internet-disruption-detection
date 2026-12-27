// Package exports serves the exports resource (api/exports/): downloadable
// bundles of incidents and their evidence, built asynchronously.
//
//	handler.go     HTTP: parse the request, call the service, write the response
//	service.go     rules: ownership, idempotency, limits, expiry; no HTTP, no storage
//	worker.go      builds queued exports (claimed with SKIP LOCKED, woken by NOTIFY)
//	repository.go  PostgreSQL (jobs, incidents) and MongoDB (evidence, result chunks)
package exports

import "time"

// Statuses. "expired" is not stored: it is a succeeded export past expires_at.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusExpired   = "expired"
)

// Request is what to export: incidents that started within [Since, Until) and
// match every filter given.
type Request struct {
	Since     time.Time `json:"since"`
	Until     time.Time `json:"until"`
	Kinds     []string  `json:"kinds,omitempty"`
	Countries []string  `json:"countries,omitempty"`
	ASNs      []int64   `json:"asns,omitempty"`
}

// Export is one export job.
type Export struct {
	ID         string
	Owner      string // the token's subject
	Request    Request
	Status     string
	CreatedAt  time.Time
	StartedAt  *time.Time
	FinishedAt *time.Time
	ExpiresAt  *time.Time
	Incidents  *int32
	Error      *string
}

// StatusAt is the status as seen at now: a succeeded export past its expiry has
// expired.
func (e Export) StatusAt(now time.Time) string {
	if e.Status == StatusSucceeded && e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
		return StatusExpired
	}
	return e.Status
}

// Page is one page of a caller's exports, newest first.
type Page struct {
	Items      []Export
	NextCursor string
}
