package exports

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Problem types of this module (anchors in docs/api.md).
const (
	TypeIdempotencyConflict = "idempotency-conflict"
	TypeTooManyExports      = "too-many-exports"
	TypeNotReady            = "export-not-ready"
	TypeExpired             = "export-expired"
)

// DefaultLimit is the page size when none is given.
const DefaultLimit = 50

// Repository is the data access the service needs.
type Repository interface {
	Insert(ctx context.Context, e Export, key, requestHash string) (Export, string, bool, error)
	ByKey(ctx context.Context, owner, key string) (Export, string, error)
	Pending(ctx context.Context, owner string) (int, error)
	Get(ctx context.Context, owner, id string) (Export, error)
	List(ctx context.Context, owner string, after *shared.Cursor, limit int) ([]Export, error)
	Lines(ctx context.Context, exportID string, fn func(line string) error) error
}

// Limits bound what one caller can ask for.
type Limits struct {
	MaxRange   time.Duration // longest time range of one export
	MaxPending int           // queued or running exports per caller
}

// Service implements the exports use cases. Every method takes the owner (the
// token's subject): callers only ever see their own exports.
type Service struct {
	repo   Repository
	limits Limits
	now    func() time.Time
}

// NewService returns the service.
func NewService(repo Repository, limits Limits) *Service {
	return &Service{repo: repo, limits: limits, now: time.Now}
}

// Create queues an export. With an idempotency key the caller already used, it
// returns that export (created = false) — or a conflict if the request differs.
// A repeat is answered even when the caller is at the pending limit.
func (s *Service) Create(ctx context.Context, owner, key string, r Request) (Export, bool, error) {
	r = normalise(r)
	if !r.Since.Before(r.Until) {
		return Export{}, false, shared.Invalid(shared.TypeInvalidParameter, "Invalid parameter", "since must be before until")
	}
	if r.Until.Sub(r.Since) > s.limits.MaxRange {
		return Export{}, false, shared.Invalid(shared.TypeInvalidParameter, "Invalid parameter",
			fmt.Sprintf("the time range may span at most %d days", int(s.limits.MaxRange.Hours()/24)))
	}
	hash := requestHash(r)
	if key != "" {
		existing, existingHash, err := s.repo.ByKey(ctx, owner, key)
		if err == nil {
			return s.repeat(existing, existingHash, hash)
		}
		if !errors.Is(err, shared.ErrNotFound) {
			return Export{}, false, err
		}
	}
	if err := s.checkPending(ctx, owner); err != nil {
		return Export{}, false, err
	}
	id, err := newID()
	if err != nil {
		return Export{}, false, err
	}
	e := Export{ID: id, Owner: owner, Request: r, Status: StatusQueued, CreatedAt: s.now().UTC().Truncate(time.Microsecond)}
	got, gotHash, created, err := s.repo.Insert(ctx, e, key, hash)
	if err != nil || created {
		return got, created, err
	}
	return s.repeat(got, gotHash, hash) // a concurrent request with the same key won
}

func (s *Service) repeat(existing Export, existingHash, hash string) (Export, bool, error) {
	if existingHash != hash {
		return Export{}, false, shared.New(shared.ErrConflict, TypeIdempotencyConflict, "Idempotency key reused",
			"this Idempotency-Key was used for a different request")
	}
	existing.Status = existing.StatusAt(s.now())
	return existing, false, nil
}

func (s *Service) checkPending(ctx context.Context, owner string) error {
	n, err := s.repo.Pending(ctx, owner)
	if err != nil {
		return err
	}
	if n >= s.limits.MaxPending {
		return shared.New(shared.ErrLimit, TypeTooManyExports, "Too many exports",
			fmt.Sprintf("at most %d exports may be queued or running at once; try again when one has finished", s.limits.MaxPending))
	}
	return nil
}

// Get returns one of the owner's exports.
func (s *Service) Get(ctx context.Context, owner, id string) (Export, error) {
	e, err := s.repo.Get(ctx, owner, id)
	if errors.Is(err, shared.ErrNotFound) {
		return Export{}, shared.NotFound(shared.TypeNotFound, "Not found", "no export with this ID")
	}
	if err != nil {
		return Export{}, err
	}
	e.Status = e.StatusAt(s.now())
	return e, nil
}

// List returns one page of the owner's exports, newest first.
func (s *Service) List(ctx context.Context, owner, cursor string, limit int) (Page, error) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	fp := shared.Fingerprint("exports", owner)
	var after *shared.Cursor
	if cursor != "" {
		c, err := shared.DecodeCursor(cursor, fp)
		if err != nil {
			return Page{}, err
		}
		after = &c
	}
	rows, err := s.repo.List(ctx, owner, after, limit+1)
	if err != nil {
		return Page{}, err
	}
	now := s.now()
	for i := range rows {
		rows[i].Status = rows[i].StatusAt(now)
	}
	page := Page{Items: rows}
	if len(rows) > limit {
		page.Items = rows[:limit]
		last := page.Items[limit-1]
		page.NextCursor = shared.EncodeCursor(shared.Cursor{At: last.CreatedAt, ID: last.ID}, fp)
	}
	return page, nil
}

// Downloadable returns the owner's export if its result can be downloaded now.
func (s *Service) Downloadable(ctx context.Context, owner, id string) (Export, error) {
	e, err := s.Get(ctx, owner, id)
	if err != nil {
		return Export{}, err
	}
	switch e.Status {
	case StatusSucceeded:
		return e, nil
	case StatusExpired:
		return Export{}, shared.New(shared.ErrGone, TypeExpired, "Export expired", "the result was deleted; start a new export")
	default:
		return Export{}, shared.New(shared.ErrConflict, TypeNotReady, "Export not ready", "the export is "+e.Status)
	}
}

// Lines calls fn for every line of a downloadable export's result.
func (s *Service) Lines(ctx context.Context, e Export, fn func(line string) error) error {
	return s.repo.Lines(ctx, e.ID, fn)
}

// normalise sorts and deduplicates the filters and truncates times to
// microseconds (PostgreSQL's precision), so equal requests hash equally.
func normalise(r Request) Request {
	r.Since, r.Until = r.Since.UTC().Truncate(time.Microsecond), r.Until.UTC().Truncate(time.Microsecond)
	r.Kinds = slices.Compact(slices.Sorted(slices.Values(r.Kinds)))
	r.Countries = slices.Compact(slices.Sorted(slices.Values(r.Countries)))
	r.ASNs = slices.Compact(slices.Sorted(slices.Values(r.ASNs)))
	return r
}

func requestHash(r Request) string {
	b, _ := json.Marshal(r) //nolint:errchkjson // plain struct
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
