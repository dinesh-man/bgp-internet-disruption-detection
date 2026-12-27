package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/prometheus/client_golang/prometheus"

	specfile "github.com/dinesh-man/bgp-internet-disruption-detection/api"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/evidence"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/exports"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/incidents"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/statistics"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// In-memory repositories for the end-to-end test.

type memIncidents struct{ rows []incidents.Incident }

func (m memIncidents) List(_ context.Context, f incidents.Filter, after *shared.Cursor, limit int) ([]incidents.Incident, error) {
	var out []incidents.Incident
	for _, r := range m.rows { // already newest first
		if f.Country != "" && *r.Country != f.Country || after != nil && (r.StartedAt.After(after.At) || r.StartedAt.Equal(after.At) && r.ID >= after.ID) {
			continue
		}
		if out = append(out, r); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (m memIncidents) Get(_ context.Context, id string) (incidents.Incident, error) {
	for _, r := range m.rows {
		if r.ID == id {
			return r, nil
		}
	}
	return incidents.Incident{}, shared.ErrNotFound
}

func (m memIncidents) Prefixes(context.Context, string) ([]incidents.Prefix, error) {
	rpki := "not_found"
	return []incidents.Prefix{{AnomalyID: "a1", Prefix: "192.0.2.0/24", Kind: "origin_change", StartedAt: t0, RPKI: &rpki}}, nil
}

func (m memIncidents) Members(context.Context, string) ([]incidents.Incident, error) {
	return m.rows[:1], nil
}

type memEvidence struct{ doc evidence.Document }

func (m memEvidence) Document(_ context.Context, id string) (evidence.Document, error) {
	if id != m.doc.ID {
		return evidence.Document{}, shared.ErrNotFound
	}
	return m.doc, nil
}

func (m memEvidence) IncidentHash(_ context.Context, id string) (string, error) {
	if id == m.doc.ID {
		return m.doc.ContentHash, nil
	}
	if strings.HasPrefix(id, "0") {
		return "", nil // an incident that closed before evidence was recorded
	}
	return "", shared.ErrNotFound
}

type memStats struct{}

func (memStats) Counts(context.Context, time.Time) ([]statistics.Count, error) {
	return []statistics.Count{{Country: "EG", Kind: "country_visibility_loss", Started: 1, Open: 1}}, nil
}

// memExports keeps exports in memory; one export, finished, can be downloaded.
type memExports struct {
	mu   *sync.Mutex
	rows map[string]exports.Export
	keys map[string]string
}

func (m memExports) Insert(_ context.Context, e exports.Export, key, hash string) (exports.Export, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.keys[e.Owner+key]; ok && key != "" {
		return m.rows[id], hash, false, nil
	}
	m.keys[e.Owner+key], m.rows[e.ID] = e.ID, e
	return e, hash, true, nil
}

func (m memExports) ByKey(_ context.Context, owner, key string) (exports.Export, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.keys[owner+key]; ok {
		return m.rows[id], "other", nil // any repeat in this test differs from the original
	}
	return exports.Export{}, "", shared.ErrNotFound
}

func (m memExports) Pending(context.Context, string) (int, error) { return 0, nil }

func (m memExports) Get(_ context.Context, owner, id string) (exports.Export, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.rows[id]; ok && e.Owner == owner {
		return e, nil
	}
	return exports.Export{}, shared.ErrNotFound
}

func (m memExports) List(_ context.Context, owner string, _ *shared.Cursor, _ int) ([]exports.Export, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []exports.Export
	for _, e := range m.rows {
		if e.Owner == owner {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m memExports) Lines(_ context.Context, _ string, fn func(string) error) error {
	for _, l := range []string{`{"type":"manifest"}`, `{"type":"end","incidents":0}`} {
		if err := fn(l); err != nil {
			return err
		}
	}
	return nil
}

// testVerifier accepts a few fixed tokens.
type testVerifier struct{}

func (testVerifier) Verify(_ context.Context, token string) (auth.Principal, error) {
	scopes := map[string][]string{
		"integrator": {"exports:create", "exports:read", "webhooks:manage"},
		"researcher": {"exports:create", "exports:read"},
		"nobody":     nil,
	}
	s, ok := scopes[token]
	if !ok {
		return auth.Principal{}, errors.New("invalid token")
	}
	p := auth.Principal{Subject: "sub-" + token, Scopes: map[string]struct{}{}}
	for _, x := range s {
		p.Scopes[x] = struct{}{}
	}
	return p, nil
}

func fixtures() Repositories {
	rows := make([]incidents.Incident, 23)
	for i := range rows {
		asn, country := int64(64500+i), []string{"EG", "TD"}[i%2]
		rows[i] = incidents.Incident{ID: fmt.Sprintf("%032x", 1000+i), Kind: "visibility_loss", Status: "open", ASN: &asn, NetworkName: "NET",
			Country: &country, StartedAt: t0.Add(-time.Duration(i/2) * time.Minute), UpdatedAt: t0, AffectedPrefixes: 5, CurrentPrefixes: 1,
			PeakPrefixes: 5, Summary: "AS lost visibility."}
	}
	slices.SortFunc(rows, func(a, b incidents.Incident) int { // newest first, as the SQL orders them
		if c := b.StartedAt.Compare(a.StartedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	doc := evidence.Document{Document: evidencedoc.Document{ID: rows[0].ID, Kind: "visibility_loss", Status: "open", StartedAt: t0, UpdatedAt: t0,
		Summary: "s", Network: &evidencedoc.NetworkInfo{ASN: 64500, Name: "NET", Country: "EG"}}}
	doc.ContentHash = evidencedoc.ContentHash(doc.Document)
	rows[0].EvidenceHash = &doc.ContentHash
	finished, expires, n := t0, t0.AddDate(1, 0, 0), int32(0)
	done := exports.Export{ID: strings.Repeat("e", 32), Owner: "sub-researcher", Status: exports.StatusSucceeded, CreatedAt: t0,
		StartedAt: &finished, FinishedAt: &finished, ExpiresAt: &expires, Incidents: &n, Request: exports.Request{Since: t0.Add(-time.Hour), Until: t0}}
	ex := memExports{mu: &sync.Mutex{}, rows: map[string]exports.Export{done.ID: done}, keys: map[string]string{}}
	return Repositories{Incidents: memIncidents{rows: rows}, Evidence: memEvidence{doc: doc}, Statistics: memStats{}, Exports: ex}
}

// contractChecker validates responses against the bundled contract.
type contractChecker struct {
	spec *openapi3.T
	mux  *http.ServeMux // maps a request to its operation, as the router does
}

func newChecker(t *testing.T) *contractChecker {
	t.Helper()
	spec, err := specfile.Load()
	if err != nil {
		t.Fatal(err)
	}
	c := &contractChecker{spec: spec, mux: http.NewServeMux()}
	for path, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			c.mux.HandleFunc(method+" "+path, func(http.ResponseWriter, *http.Request) {})
		}
	}
	return c
}

func (c *contractChecker) check(t *testing.T, r *http.Request, w *httptest.ResponseRecorder) {
	t.Helper()
	_, pattern := c.mux.Handler(r)
	if pattern == "" {
		return // not a contract operation (documentation, unknown path)
	}
	method, path, _ := strings.Cut(pattern, " ")
	item := c.spec.Paths.Value(path)
	params := map[string]string{}
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") {
			name := strings.Trim(seg, "{}")
			params[name] = pathValue(path, r.URL.Path, name)
		}
	}
	in := &openapi3filter.RequestValidationInput{Request: r, PathParams: params,
		Route: &routers.Route{Spec: c.spec, Path: path, PathItem: item, Method: method, Operation: item.GetOperation(method)}}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: w.Code, Header: w.Header(),
		Options: &openapi3filter.Options{IncludeResponseStatus: true}}
	out.SetBodyBytes(w.Body.Bytes())
	if err := openapi3filter.ValidateResponse(context.Background(), out); err != nil {
		t.Fatalf("%s %s: response %d does not match the contract: %v\n%s", r.Method, r.URL, w.Code, err, w.Body)
	}
}

func pathValue(template, actual, name string) string {
	ts, as := strings.Split(template, "/"), strings.Split(actual, "/")
	for i, s := range ts {
		if s == "{"+name+"}" && i < len(as) {
			return as[i]
		}
	}
	return ""
}

func newApp(t *testing.T) (http.Handler, *contractChecker) {
	t.Helper()
	h, err := New(Deps{
		Config: Config{PublicBaseURL: "https://api.example.org", CORSOrigins: []string{"*"}, RequestTimeout: 5 * time.Second, StatsTTL: 30 * time.Second,
			OIDCIssuer: "http://localhost:8180/realms/bgp", ExportMaxRange: 366 * 24 * time.Hour, ExportMaxPending: 3},
		Repositories: fixtures(), Verifier: testVerifier{}, Registry: prometheus.NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, newChecker(t)
}

func get(t *testing.T, h http.Handler, c *contractChecker, target string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, h, c, http.MethodGet, target, "", header...)
}

func do(t *testing.T, h http.Handler, c *contractChecker, method, target, body string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	c.check(t, r, w)
	return w
}

// TestEveryResponseMatchesTheContract exercises every operation — success,
// conditional and error responses — through the full stack.
func TestEveryResponseMatchesTheContract(t *testing.T) {
	h, c := newApp(t)
	id := fixtures().Incidents.(memIncidents).rows[0].ID

	// Walk all pages by following Link headers.
	seen, target := map[string]bool{}, "/v1/incidents?limit=5"
	for target != "" {
		w := get(t, h, c, target)
		var page contract.IncidentPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || w.Code != 200 {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body)
		}
		for _, i := range page.Items {
			if seen[i.Id] {
				t.Fatalf("%s returned twice", i.Id)
			}
			seen[i.Id] = true
		}
		target = ""
		if link := w.Header().Get("Link"); link != "" {
			u, _ := url.Parse(strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`))
			target = u.RequestURI()
		}
	}
	if len(seen) != 23 {
		t.Fatalf("walked %d incidents; want 23", len(seen))
	}

	for _, tc := range []struct {
		target string
		status int
	}{
		{"/v1/incidents/" + id, 200},
		{"/v1/incidents/" + id + "/evidence", 200},
		{"/v1/incidents/" + id + "/verification", 200},
		{"/v1/statistics/countries?window=7d", 200},
		{"/v1/incidents/" + strings.Repeat("f", 32), 404},
		{"/v1/incidents/" + strings.Repeat("0", 32) + "/evidence", 404},
		{"/v1/incidents/" + strings.Repeat("f", 32) + "/verification", 404},
		{"/v1/incidents?limit=500", 400},
		{"/v1/incidents?country=egypt", 400},
		{"/v1/incidents?since=2026-12-20T00:00:00Z&until=2026-12-19T00:00:00Z", 400},
		{"/v1/incidents?cursor=garbage", 400},
		{"/v1/incidents/not-an-id", 400},
		{"/v1/statistics/countries?window=1y", 400},
	} {
		if w := get(t, h, c, tc.target); w.Code != tc.status {
			t.Errorf("%s: %d, want %d: %s", tc.target, w.Code, tc.status, w.Body)
		}
	}

	w := get(t, h, c, "/v1/incidents/"+id)
	if w304 := get(t, h, c, "/v1/incidents/"+id, "If-None-Match", w.Header().Get("ETag")); w304.Code != 304 {
		t.Errorf("conditional request: %d", w304.Code)
	}
	var e contract.Evidence
	if w := get(t, h, c, "/v1/incidents/"+strings.Repeat("0", 32)+"/evidence"); !strings.Contains(w.Body.String(), "#no-evidence") {
		t.Errorf("no-evidence problem: %s", w.Body)
	}
	_ = json.Unmarshal(get(t, h, c, "/v1/incidents/"+id+"/evidence").Body.Bytes(), &e)
	if e.ContentHash == "" {
		t.Error("evidence body empty")
	}
}

// TestProtectedOperations exercises the exports operations through the full
// stack: tokens and scopes are checked before validation and the handler, and
// every response matches the contract.
func TestProtectedOperations(t *testing.T) {
	h, c := newApp(t)
	body := `{"since":"2026-12-01T00:00:00Z","until":"2026-12-20T00:00:00Z","kinds":["visibility_loss"]}`
	bearer := func(tok string) []string { return []string{"Authorization", "Bearer " + tok} }

	w := do(t, h, c, http.MethodPost, "/v1/exports", body)
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Bearer realm="api"` {
		t.Errorf("no token: %d %v", w.Code, w.Header())
	}
	if w := do(t, h, c, http.MethodPost, "/v1/exports", body, bearer("forged")...); w.Code != 401 ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("invalid token: %d %v", w.Code, w.Header())
	}
	if w := do(t, h, c, http.MethodPost, "/v1/exports", body, bearer("nobody")...); w.Code != 403 ||
		!strings.Contains(w.Body.String(), "exports:create") {
		t.Errorf("missing scope: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, c, http.MethodPost, "/v1/exports", `{"since":"yesterday"}`, bearer("nobody")...); w.Code != 403 {
		t.Errorf("access is checked before validation: %d", w.Code)
	}
	if w := do(t, h, c, http.MethodPost, "/v1/exports", `{"since":"2026-12-01T00:00:00Z"}`, bearer("researcher")...); w.Code != 400 {
		t.Errorf("invalid body: %d", w.Code)
	}
	w = do(t, h, c, http.MethodPost, "/v1/exports", body, append(bearer("researcher"), "Idempotency-Key", "k-0000001")...)
	if w.Code != 202 || !strings.HasPrefix(w.Header().Get("Location"), "https://api.example.org/v1/exports/") ||
		w.Header().Get("Cache-Control") != "private, no-cache" || w.Header().Get("Vary") != "Authorization" {
		t.Fatalf("create: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := do(t, h, c, http.MethodPost, "/v1/exports", body, append(bearer("researcher"), "Idempotency-Key", "k-0000001")...); w.Code != 409 {
		t.Errorf("idempotency conflict: %d", w.Code)
	}

	done := "/v1/exports/" + strings.Repeat("e", 32)
	w = get(t, h, c, done, bearer("researcher")...)
	if w.Code != 200 {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	if w := get(t, h, c, done, append(bearer("researcher"), "If-None-Match", w.Header().Get("ETag"))...); w.Code != 304 {
		t.Errorf("conditional get: %d", w.Code)
	}
	if w := get(t, h, c, done, bearer("integrator")...); w.Code != 404 {
		t.Errorf("someone else's export: %d", w.Code)
	}
	if w := get(t, h, c, "/v1/exports?limit=10", bearer("researcher")...); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[`) {
		t.Errorf("list: %d %s", w.Code, w.Body)
	}
	if w := get(t, h, c, done+"/download", bearer("researcher")...); w.Code != 200 || w.Header().Get("Content-Type") != "application/gzip" {
		t.Errorf("download: %d %v", w.Code, w.Header())
	}
	if w := get(t, h, c, "/v1/exports/"+strings.Repeat("f", 32)+"/download", bearer("researcher")...); w.Code != 404 {
		t.Errorf("download of an unknown export: %d", w.Code)
	}
	if w := get(t, h, c, "/v1/incidents", bearer("forged")...); w.Code != 200 {
		t.Errorf("public operations ignore tokens: %d", w.Code)
	}
}

func TestDocumentationAndUnknownRoutes(t *testing.T) {
	h, c := newApp(t)
	w := get(t, h, c, "/openapi.yaml")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("\nopenapi: 3.0.3\n")) || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("contract: %d %v", w.Code, w.Header())
	}
	if w := get(t, h, c, "/openapi.yaml", "If-None-Match", w.Header().Get("ETag")); w.Code != 304 {
		t.Errorf("contract revalidation: %d", w.Code)
	}
	if w := get(t, h, c, "/openapi.json"); w.Code != 200 || !json.Valid(w.Body.Bytes()) {
		t.Errorf("contract as JSON: %d", w.Code)
	}
	if w := get(t, h, c, "/docs/"); w.Code != 200 || !strings.Contains(w.Body.String(), "swagger-ui-bundle.js") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self' http://localhost:8180;") {
		t.Errorf("Swagger UI: %d %v", w.Code, w.Header())
	}
	if w := get(t, h, c, "/"); w.Code != http.StatusFound {
		t.Errorf("root: %d", w.Code)
	}
	if w := get(t, h, c, "/v1/nothing"); w.Code != 404 || w.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("unknown path: %d", w.Code)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/v1/incidents", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Errorf("wrong method: %d %v", w.Code, w.Header())
	}
}

func TestEveryContractOperationIsBound(t *testing.T) {
	// New fails unless every operation has a handler; this documents the list.
	spec, _ := specfile.Load()
	var ops []string
	for _, item := range spec.Paths.Map() {
		for _, op := range item.Operations() {
			ops = append(ops, op.OperationID)
		}
	}
	slices.Sort(ops)
	want := []string{"CreateExport", "DownloadExport", "GetCountryStatistics", "GetExport", "GetIncident", "GetIncidentEvidence",
		"ListExports", "ListIncidents", "VerifyIncidentEvidence"}
	if !slices.Equal(ops, want) {
		t.Fatalf("contract operations %v; update app.go and this list together (want %v)", ops, want)
	}
	if _, err := New(Deps{Repositories: Repositories{}, Registry: prometheus.NewRegistry()}); err == nil {
		t.Error("New without repositories succeeded")
	}
	_, err := New(Deps{Config: Config{PublicBaseURL: "https://api.example.org", RequestTimeout: time.Second, StatsTTL: time.Second},
		Repositories: fixtures(), Registry: prometheus.NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err == nil || !strings.Contains(err.Error(), "no token verifier") {
		t.Errorf("protected operations without a verifier: %v", err)
	}
}
