// Package evidence serves the evidence resource (api/evidence/): the evidence
// document behind an incident, and its verification. The document format and
// its content hash are shared with the correlator (internal/evidence).
//
//	handler.go     HTTP: parse the request, call the service, write the response
//	service.go     rules: no-evidence vs not-found, verification; no HTTP, no storage
//	repository.go  MongoDB (documents) and PostgreSQL (the hash stored on the incident)
package evidence

import (
	"time"

	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

// Document is an incident's evidence document as stored, with its timeline.
type Document = evidencedoc.Stored

// Verification compares the evidence hash recomputed now with the two stored ones.
type Verification struct {
	IncidentID   string
	Computed     string // recomputed from the document's facts
	DocumentHash string // stored in the document (MongoDB)
	IncidentHash string // stored on the incident (PostgreSQL)
	CheckedAt    time.Time
}

// Verified reports whether all three hashes agree.
func (v Verification) Verified() bool {
	return v.Computed == v.DocumentHash && v.DocumentHash == v.IncidentHash
}
