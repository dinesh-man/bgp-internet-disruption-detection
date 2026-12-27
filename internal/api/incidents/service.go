package incidents

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// DefaultLimit is the page size when none is given.
const DefaultLimit = 50

// Repository is the data access the service needs.
type Repository interface {
	List(ctx context.Context, f Filter, after *shared.Cursor, limit int) ([]Incident, error)
	Get(ctx context.Context, id string) (Incident, error)
	Prefixes(ctx context.Context, id string) ([]Prefix, error)
	Members(ctx context.Context, id string) ([]Incident, error)
}

// Service implements the incidents use cases.
type Service struct{ repo Repository }

// NewService returns the service.
func NewService(repo Repository) *Service { return &Service{repo: repo} }

// List returns one page of incidents, newest first. The cursor is bound to the
// filters it was issued for.
func (s *Service) List(ctx context.Context, q ListQuery) (Page, error) {
	if q.Since != nil && q.Until != nil && !q.Since.Before(*q.Until) {
		return Page{}, shared.Invalid(shared.TypeInvalidParameter, "Invalid parameter", "since must be before until")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	fp := fingerprint(q.Filter)
	var after *shared.Cursor
	if q.Cursor != "" {
		c, err := shared.DecodeCursor(q.Cursor, fp)
		if err != nil {
			return Page{}, err
		}
		after = &c
	}
	rows, err := s.repo.List(ctx, q.Filter, after, limit+1) // one more tells whether a next page exists
	if err != nil {
		return Page{}, err
	}
	page := Page{Items: rows}
	if len(rows) > limit {
		page.Items = rows[:limit]
		last := page.Items[limit-1]
		page.NextCursor = shared.EncodeCursor(shared.Cursor{At: last.StartedAt, ID: last.ID}, fp)
	}
	return page, nil
}

// Get returns an incident with its prefixes and member networks.
func (s *Service) Get(ctx context.Context, id string) (Detail, error) {
	inc, err := s.repo.Get(ctx, id)
	if errors.Is(err, shared.ErrNotFound) {
		return Detail{}, shared.NotFound(shared.TypeNotFound, "Not found", "no incident with this ID")
	}
	if err != nil {
		return Detail{}, err
	}
	prefixes, err := s.repo.Prefixes(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	members, err := s.repo.Members(ctx, id)
	if err != nil {
		return Detail{}, err
	}
	return Detail{Incident: inc, Prefixes: prefixes, Members: members}, nil
}

func fingerprint(f Filter) string {
	t := func(v *time.Time) string {
		if v == nil {
			return ""
		}
		return v.UTC().Format(time.RFC3339Nano)
	}
	return shared.Fingerprint(f.Status, f.Kind, f.Country, strconv.FormatInt(f.ASN, 10), t(f.Since), t(f.Until))
}
