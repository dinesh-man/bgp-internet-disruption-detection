package evidence

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

// TypeNoEvidence is the problem type for an incident without an evidence document.
const TypeNoEvidence = "no-evidence"

// Repository is the data access the service needs.
type Repository interface {
	Document(ctx context.Context, id string) (Document, error)
	IncidentHash(ctx context.Context, id string) (string, error)
}

// Service implements the evidence use cases.
type Service struct {
	repo     Repository
	failures prometheus.Counter // verifications whose hashes disagreed
	log      *slog.Logger
	now      func() time.Time
}

// NewService returns the service.
func NewService(repo Repository, failures prometheus.Counter, log *slog.Logger) *Service {
	return &Service{repo: repo, failures: failures, log: log, now: time.Now}
}

// Get returns an incident's evidence document. An incident without one (it
// closed before evidence was recorded, or its evidence expired) is a different
// error from an unknown incident.
func (s *Service) Get(ctx context.Context, id string) (Document, error) {
	d, err := s.repo.Document(ctx, id)
	if errors.Is(err, shared.ErrNotFound) {
		if _, herr := s.repo.IncidentHash(ctx, id); herr != nil {
			return Document{}, notFoundOr(herr)
		}
		return Document{}, noEvidence()
	}
	return d, err
}

// Verify recomputes the content hash from the document's facts, with the
// correlator's own code, and compares it with the hashes stored in MongoDB and
// PostgreSQL.
func (s *Service) Verify(ctx context.Context, id string) (Verification, error) {
	incidentHash, err := s.repo.IncidentHash(ctx, id)
	if err != nil {
		return Verification{}, notFoundOr(err)
	}
	d, err := s.repo.Document(ctx, id)
	if errors.Is(err, shared.ErrNotFound) {
		return Verification{}, noEvidence()
	}
	if err != nil {
		return Verification{}, err
	}
	v := Verification{IncidentID: id, Computed: evidencedoc.ContentHash(d.Document), DocumentHash: d.ContentHash,
		IncidentHash: incidentHash, CheckedAt: s.now().UTC()}
	if !v.Verified() {
		s.failures.Inc()
		s.log.Warn("evidence verification failed", "incident", id, "computed", v.Computed, "document", v.DocumentHash, "incident_hash", v.IncidentHash)
	}
	return v, nil
}

func noEvidence() error {
	return shared.NotFound(TypeNoEvidence, "No evidence",
		"this incident has no evidence document: it closed before evidence was recorded, or its evidence expired")
}

func notFoundOr(err error) error {
	if errors.Is(err, shared.ErrNotFound) {
		return shared.NotFound(shared.TypeNotFound, "Not found", "no incident with this ID")
	}
	return err
}
