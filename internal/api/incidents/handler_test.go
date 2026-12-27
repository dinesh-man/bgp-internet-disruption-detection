package incidents

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

type fakeService struct {
	page   Page
	got    ListQuery
	err    error
	detail Detail
}

func (f *fakeService) List(_ context.Context, q ListQuery) (Page, error) {
	f.got = q
	return f.page, f.err
}
func (f *fakeService) Get(context.Context, string) (Detail, error) { return f.detail, f.err }

func handler(svc service) *Handler {
	return NewHandler(svc, "https://api.example.org/", slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestListHandler(t *testing.T) {
	rows := sample(2)
	svc := &fakeService{page: Page{Items: rows, NextCursor: "v1.next"}}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents?country=EG&asn=64500&limit=2&since=2026-12-01T00:00:00Z&cursor=old", nil)
	w := httptest.NewRecorder()
	handler(svc).ListIncidents(w, r)
	var body contract.IncidentPage
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || len(body.Items) != 2 || *body.NextCursor != "v1.next" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if svc.got.Country != "EG" || svc.got.ASN != 64500 || svc.got.Limit != 2 || svc.got.Since == nil || svc.got.Cursor != "old" {
		t.Errorf("query passed to the service: %+v", svc.got)
	}
	if body.Items[0].Network == nil || body.Items[0].Network.Asn != *rows[0].ASN {
		t.Errorf("network not mapped: %+v", body.Items[0])
	}
	link := w.Header().Get("Link")
	u, _ := url.Parse(strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`))
	if u.Host != "api.example.org" || u.Path != "/v1/incidents" || u.Query().Get("cursor") != "v1.next" || u.Query().Get("country") != "EG" {
		t.Errorf("Link: %q", link)
	}
	r = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents?country=EG&asn=64500&limit=2&since=2026-12-01T00:00:00Z&cursor=old", nil)
	r.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w = httptest.NewRecorder()
	handler(svc).ListIncidents(w, r)
	if w.Code != 304 || w.Body.Len() != 0 {
		t.Errorf("If-None-Match with the current ETag: %d", w.Code)
	}
}

func TestHandlerWritesServiceErrorsAsProblems(t *testing.T) {
	svc := &fakeService{err: shared.Invalid(shared.TypeInvalidCursor, "Invalid cursor", "bad")}
	w := httptest.NewRecorder()
	handler(svc).ListIncidents(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents?cursor=x", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "#invalid-cursor") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	svc.err = shared.NotFound(shared.TypeNotFound, "Not found", "no incident with this ID")
	w = httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents/x", nil)
	r.SetPathValue("incidentId", "x")
	handler(svc).GetIncident(w, r)
	if w.Code != 404 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestGetHandlerMapsDetail(t *testing.T) {
	res := "recovered"
	d := Detail{Incident: sample(1)[0], Prefixes: []Prefix{{AnomalyID: "a", Prefix: "192.0.2.0/24", Kind: "origin_change", StartedAt: t0, Resolution: &res}},
		Members: sample(2)}
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents/x", nil)
	r.SetPathValue("incidentId", d.ID)
	handler(&fakeService{detail: d}).GetIncident(w, r)
	var body contract.IncidentDetail
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body.Id != d.ID || len(body.Prefixes) != 1 ||
		*body.Prefixes[0].Resolution != "recovered" || body.Prefixes[0].Rpki != nil || len(body.Members) != 2 || w.Header().Get("ETag") == "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
