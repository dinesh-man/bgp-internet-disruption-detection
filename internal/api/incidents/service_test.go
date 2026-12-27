package incidents

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fakeRepo holds incidents in memory with the same keyset semantics as the SQL.
type fakeRepo struct {
	rows      []Incident
	lastLimit int
}

func (f *fakeRepo) List(_ context.Context, flt Filter, after *shared.Cursor, limit int) ([]Incident, error) {
	f.lastLimit = limit
	rows := slices.Clone(f.rows)
	slices.SortFunc(rows, func(a, b Incident) int {
		if c := b.StartedAt.Compare(a.StartedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	var out []Incident
	for _, r := range rows {
		if flt.Country != "" && (r.Country == nil || *r.Country != flt.Country) || flt.Status != "" && r.Status != flt.Status {
			continue
		}
		if after != nil && (r.StartedAt.After(after.At) || r.StartedAt.Equal(after.At) && r.ID >= after.ID) {
			continue
		}
		if out = append(out, r); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (f *fakeRepo) Get(_ context.Context, id string) (Incident, error) {
	for _, r := range f.rows {
		if r.ID == id {
			return r, nil
		}
	}
	return Incident{}, shared.ErrNotFound
}

func (f *fakeRepo) Prefixes(context.Context, string) ([]Prefix, error) {
	return []Prefix{{AnomalyID: "a1", Prefix: "192.0.2.0/24", Kind: "visibility_loss", StartedAt: t0}}, nil
}

func (f *fakeRepo) Members(context.Context, string) ([]Incident, error) { return nil, nil }

func sample(n int) []Incident {
	out := make([]Incident, n)
	for i := range out {
		asn, country := int64(64500+i%3), []string{"EG", "TD"}[i%2]
		out[i] = Incident{ID: fmt.Sprintf("%032x", i+1), Kind: "visibility_loss", Status: []string{"open", "closed"}[i%2], ASN: &asn,
			Country: &country, StartedAt: t0.Add(-time.Duration(i/2) * time.Minute), UpdatedAt: t0, Summary: "s"} // pairs share a start time
	}
	return out
}

func TestListPagesThroughEveryIncidentOnce(t *testing.T) {
	svc := NewService(&fakeRepo{rows: sample(23)})
	seen, cursor, pages := map[string]bool{}, "", 0
	for {
		p, err := svc.List(context.Background(), ListQuery{Limit: 5, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range p.Items {
			if seen[i.ID] {
				t.Fatalf("%s twice", i.ID)
			}
			seen[i.ID] = true
		}
		pages++
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 23 || pages != 5 {
		t.Fatalf("%d incidents in %d pages; want 23 in 5", len(seen), pages)
	}
}

func TestListRules(t *testing.T) {
	repo := &fakeRepo{rows: sample(4)}
	svc := NewService(repo)
	if _, err := svc.List(context.Background(), ListQuery{}); err != nil || repo.lastLimit != DefaultLimit+1 {
		t.Fatalf("default limit: asked the repository for %d", repo.lastLimit)
	}
	since, until := t0, t0.Add(-time.Hour)
	if _, err := svc.List(context.Background(), ListQuery{Filter: Filter{Since: &since, Until: &until}}); !errors.Is(err, shared.ErrInvalid) {
		t.Errorf("since after until: %v", err)
	}
	p, _ := svc.List(context.Background(), ListQuery{Filter: Filter{Country: "EG"}, Limit: 1})
	if _, err := svc.List(context.Background(), ListQuery{Filter: Filter{Country: "TD"}, Cursor: p.NextCursor}); !errors.Is(err, shared.ErrInvalid) ||
		!strings.Contains(err.Error(), "different filters") {
		t.Errorf("cursor reused with other filters: %v", err)
	}
}

func TestGetMapsUnknownIncident(t *testing.T) {
	svc := NewService(&fakeRepo{rows: sample(1)})
	d, err := svc.Get(context.Background(), sample(1)[0].ID)
	if err != nil || len(d.Prefixes) != 1 {
		t.Fatalf("Get: %+v %v", d, err)
	}
	var e *shared.Error
	if _, err := svc.Get(context.Background(), "nope"); !errors.As(err, &e) || e.Type != shared.TypeNotFound {
		t.Fatalf("unknown incident: %v", err)
	}
}
