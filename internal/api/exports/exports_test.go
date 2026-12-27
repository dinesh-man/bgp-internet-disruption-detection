package exports

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// memStore is an in-memory repository for the service, handler and worker.
type memStore struct {
	mu        sync.Mutex
	exports   map[string]Export
	keys      map[string]string // owner|key → export ID
	hashes    map[string]string // export ID → request hash
	incidents []IncidentRow
	evidence  map[string]evidencedoc.Stored
	chunks    map[string][][]string
	failed    map[string]string
	failChunk bool
}

func newMem() *memStore {
	return &memStore{exports: map[string]Export{}, keys: map[string]string{}, hashes: map[string]string{},
		evidence: map[string]evidencedoc.Stored{}, chunks: map[string][][]string{}, failed: map[string]string{}}
}

func (m *memStore) Insert(_ context.Context, e Export, key, hash string) (Export, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key != "" {
		if id, ok := m.keys[e.Owner+"|"+key]; ok {
			return m.exports[id], m.hashes[id], false, nil
		}
		m.keys[e.Owner+"|"+key] = e.ID
	}
	m.exports[e.ID], m.hashes[e.ID] = e, hash
	return e, hash, true, nil
}

func (m *memStore) ByKey(_ context.Context, owner, key string) (Export, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.keys[owner+"|"+key]
	if !ok {
		return Export{}, "", shared.ErrNotFound
	}
	return m.exports[id], m.hashes[id], nil
}

func (m *memStore) Pending(_ context.Context, owner string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.exports {
		if e.Owner == owner && (e.Status == StatusQueued || e.Status == StatusRunning) {
			n++
		}
	}
	return n, nil
}

func (m *memStore) Get(_ context.Context, owner, id string) (Export, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.exports[id]
	if !ok || e.Owner != owner {
		return Export{}, shared.ErrNotFound
	}
	return e, nil
}

func (m *memStore) List(_ context.Context, owner string, after *shared.Cursor, limit int) ([]Export, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []Export
	for _, e := range m.exports {
		if e.Owner == owner && (after == nil || e.CreatedAt.Before(after.At) || e.CreatedAt.Equal(after.At) && e.ID < after.ID) {
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b Export) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	return all[:min(limit, len(all))], nil
}

func (m *memStore) Lines(_ context.Context, id string, fn func(string) error) error {
	m.mu.Lock()
	chunks := m.chunks[id]
	m.mu.Unlock()
	for _, c := range chunks {
		for _, l := range c {
			if err := fn(l); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *memStore) Claim(context.Context, time.Duration) (Export, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, e := range m.exports {
		if e.Status == StatusQueued {
			e.Status = StatusRunning
			m.exports[id] = e
			return e, true, nil
		}
	}
	return Export{}, false, nil
}

func (m *memStore) Extend(context.Context, string, time.Duration) error { return nil }

func (m *memStore) Finish(_ context.Context, id string, n, _ int, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.exports[id]
	n32 := int32(n) //nolint:gosec // test sizes
	e.Status, e.Incidents, e.ExpiresAt = StatusSucceeded, &n32, &expires
	m.exports[id] = e
	return nil
}

func (m *memStore) Fail(_ context.Context, id, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.exports[id]
	e.Status, e.Error = StatusFailed, &reason
	m.exports[id], m.failed[id] = e, reason
	return nil
}

func (m *memStore) Listen(ctx context.Context, onReady, _ func()) error {
	onReady()
	<-ctx.Done()
	return ctx.Err()
}

func (m *memStore) Incidents(_ context.Context, r Request, fn func(IncidentRow) error) error {
	for _, i := range m.incidents {
		if !i.StartedAt.Before(r.Since) && i.StartedAt.Before(r.Until) && (len(r.Kinds) == 0 || slices.Contains(r.Kinds, i.Kind)) {
			if err := fn(i); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *memStore) Evidence(_ context.Context, ids []string) (map[string]evidencedoc.Stored, error) {
	out := map[string]evidencedoc.Stored{}
	for _, id := range ids {
		if d, ok := m.evidence[id]; ok {
			out[id] = d
		}
	}
	return out, nil
}

func (m *memStore) DeleteChunks(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.chunks, id)
	return nil
}

func (m *memStore) WriteChunk(_ context.Context, id string, seq int, lines []string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failChunk {
		return errors.New("disk full")
	}
	if seq != len(m.chunks[id]) {
		return fmt.Errorf("chunk %d out of order", seq)
	}
	m.chunks[id] = append(m.chunks[id], slices.Clone(lines))
	return nil
}

var limits = Limits{MaxRange: 366 * 24 * time.Hour, MaxPending: 2}

func newService(m *memStore) *Service {
	s := NewService(m, limits)
	s.now = func() time.Time { return t0 }
	return s
}

func req(days int) Request {
	return Request{Since: t0.AddDate(0, 0, -days), Until: t0, Kinds: []string{"visibility_loss"}}
}

func kindOf(err error) string {
	var e *shared.Error
	if errors.As(err, &e) {
		return e.Type
	}
	return ""
}

func TestCreateValidatesAndLimits(t *testing.T) {
	s, ctx := newService(newMem()), context.Background()
	if _, _, err := s.Create(ctx, "u1", "", Request{Since: t0, Until: t0}); !errors.Is(err, shared.ErrInvalid) {
		t.Errorf("empty range: %v", err)
	}
	if _, _, err := s.Create(ctx, "u1", "", req(367)); !errors.Is(err, shared.ErrInvalid) || !strings.Contains(err.Error(), "366 days") {
		t.Errorf("range too long: %v", err)
	}
	for i := range 2 {
		if _, created, err := s.Create(ctx, "u1", "", req(1+i)); err != nil || !created {
			t.Fatalf("export %d: %v %v", i, created, err)
		}
	}
	if _, _, err := s.Create(ctx, "u1", "", req(3)); !errors.Is(err, shared.ErrLimit) || kindOf(err) != TypeTooManyExports {
		t.Errorf("over the pending limit: %v", err)
	}
	if _, created, err := s.Create(ctx, "u2", "", req(3)); err != nil || !created {
		t.Errorf("limits are per caller: %v %v", created, err)
	}
}

func TestIdempotency(t *testing.T) {
	m := newMem()
	s, ctx := newService(m), context.Background()
	r := req(5)
	r.Kinds = []string{"possible_hijack", "visibility_loss", "possible_hijack"}
	first, created, err := s.Create(ctx, "u1", "key-00001", r)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	same := req(5)
	same.Kinds = []string{"visibility_loss", "possible_hijack"} // same filters, other order: the same request
	again, created, err := s.Create(ctx, "u1", "key-00001", same)
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("repeat: %v %v %v", again.ID, created, err)
	}
	if _, _, err := s.Create(ctx, "u1", "key-00001", req(6)); !errors.Is(err, shared.ErrConflict) || kindOf(err) != TypeIdempotencyConflict {
		t.Errorf("key reused for another request: %v", err)
	}
	if e, created, err := s.Create(ctx, "u2", "key-00001", req(6)); err != nil || !created || e.ID == first.ID {
		t.Errorf("keys are per caller: %v %v", created, err)
	}
	_, _, _ = s.Create(ctx, "u1", "", req(7)) // now at the pending limit
	if again, _, err := s.Create(ctx, "u1", "key-00001", same); err != nil || again.ID != first.ID {
		t.Errorf("a repeat must succeed at the pending limit: %v", err)
	}
}

func TestOwnershipStatusAndDownloadability(t *testing.T) {
	m := newMem()
	s, ctx := newService(m), context.Background()
	e, _, _ := s.Create(ctx, "u1", "", req(1))
	if _, err := s.Get(ctx, "u2", e.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("someone else's export: %v", err)
	}
	if _, err := s.Downloadable(ctx, "u1", e.ID); !errors.Is(err, shared.ErrConflict) || kindOf(err) != TypeNotReady {
		t.Errorf("queued export downloadable: %v", err)
	}
	_ = m.Finish(ctx, e.ID, 3, 1, t0.Add(time.Hour))
	if _, err := s.Downloadable(ctx, "u1", e.ID); err != nil {
		t.Errorf("succeeded export: %v", err)
	}
	s.now = func() time.Time { return t0.Add(time.Hour) }
	if got, _ := s.Get(ctx, "u1", e.ID); got.Status != StatusExpired {
		t.Errorf("status after expiry: %s", got.Status)
	}
	if _, err := s.Downloadable(ctx, "u1", e.ID); !errors.Is(err, shared.ErrGone) {
		t.Errorf("expired export: %v", err)
	}
}

func TestListPagesThroughOwnExports(t *testing.T) {
	m := newMem()
	s, ctx := newService(m), context.Background()
	s.limits.MaxPending = 100
	for i := range 7 {
		s.now = func() time.Time { return t0.Add(time.Duration(i/2) * time.Minute) } // pairs share a creation time
		_, _, _ = s.Create(ctx, "u1", "", req(1))
	}
	_, _, _ = s.Create(ctx, "u2", "", req(1))
	seen, cursor := map[string]bool{}, ""
	for {
		p, err := s.List(ctx, "u1", cursor, 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Items {
			if seen[e.ID] || e.Owner != "u1" {
				t.Fatalf("%s twice or not own", e.ID)
			}
			seen[e.ID] = true
		}
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 7 {
		t.Fatalf("listed %d; want 7", len(seen))
	}
	if _, err := s.List(ctx, "u2", shared.EncodeCursor(shared.Cursor{At: t0, ID: "x"}, shared.Fingerprint("exports", "u1")), 3); err == nil {
		t.Error("a cursor issued to another caller was accepted")
	}
}

func seed(m *memStore, n int) {
	for i := range n {
		asn := int64(64500 + i)
		row := IncidentRow{ID: fmt.Sprintf("%032x", i), Kind: "visibility_loss", Status: "closed", ASN: &asn, NetworkName: "NET",
			StartedAt: t0.Add(-time.Duration(n-i) * time.Minute), AffectedPrefixes: 3, PeakPrefixes: 3, Summary: strings.Repeat("x", 200)}
		if i%2 == 0 {
			d := evidencedoc.Stored{Document: evidencedoc.Document{ID: row.ID, Kind: row.Kind, Status: row.Status, StartedAt: row.StartedAt, UpdatedAt: t0, Summary: "s"}}
			d.ContentHash = evidencedoc.ContentHash(d.Document)
			row.EvidenceHash = &d.ContentHash
			m.evidence[row.ID] = d
		}
		m.incidents = append(m.incidents, row)
	}
}

func TestWorkerBuildsChunkedExports(t *testing.T) {
	m := newMem()
	seed(m, 1203) // more than two batches of 500
	s := newService(m)
	e, _, _ := s.Create(context.Background(), "u1", "", req(30))
	w := NewWorker(m, WorkerConfig{Concurrency: 2, Lease: time.Minute, TTL: time.Hour, ChunkBytes: 64 << 10}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.drain(context.Background())

	got, err := s.Get(context.Background(), "u1", e.ID)
	if err != nil || got.Status != StatusSucceeded || *got.Incidents != 1203 {
		t.Fatalf("export: %+v %v", got, err)
	}
	if len(m.chunks[e.ID]) < 5 {
		t.Fatalf("%d chunks; want several of at most 64 KiB", len(m.chunks[e.ID]))
	}
	for _, c := range m.chunks[e.ID] {
		size := 0
		for _, l := range c {
			size += len(l)
		}
		if size > 64<<10 && len(c) > 1 {
			t.Fatalf("chunk of %d bytes over the limit", size)
		}
	}
	var lines []map[string]any
	_ = m.Lines(context.Background(), e.ID, func(l string) error {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, v)
		return nil
	})
	if lines[0]["type"] != "manifest" || lines[0]["format"] != Format || lines[len(lines)-1]["type"] != "end" ||
		lines[len(lines)-1]["incidents"] != float64(1203) || len(lines) != 1205 {
		t.Fatalf("framing: first %v, last %v, %d lines", lines[0], lines[len(lines)-1], len(lines))
	}
	withEvidence := 0
	for _, l := range lines[1 : len(lines)-1] {
		inc := l["incident"].(map[string]any)
		if ev, ok := l["evidence"].(map[string]any); ok && ev != nil {
			withEvidence++
			if ev["content_hash"] != inc["evidence_hash"] {
				t.Fatal("evidence hash differs from the incident's")
			}
		}
	}
	if withEvidence != 602 {
		t.Errorf("%d incidents with evidence; want 602", withEvidence)
	}
}

func TestWorkerRecordsFailures(t *testing.T) {
	m := newMem()
	seed(m, 3)
	m.failChunk = true
	e, _, _ := newService(m).Create(context.Background(), "u1", "", req(1))
	NewWorker(m, WorkerConfig{Concurrency: 1, Lease: time.Minute, TTL: time.Hour, ChunkBytes: 1 << 20}, slog.New(slog.NewTextHandler(io.Discard, nil))).
		drain(context.Background())
	if m.exports[e.ID].Status != StatusFailed || m.failed[e.ID] == "" || strings.Contains(m.failed[e.ID], "disk") {
		t.Errorf("failure recorded as %q (internal causes stay in the log)", m.failed[e.ID])
	}
}

func TestWorkerRunsUntilCancelled(t *testing.T) {
	m := newMem()
	seed(m, 3)
	e, _, _ := newService(m).Create(context.Background(), "u1", "", req(1))
	w := NewWorker(m, WorkerConfig{Concurrency: 2, Lease: time.Hour, TTL: time.Hour, ChunkBytes: 1 << 20}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		st := m.exports[e.ID].Status
		m.mu.Unlock()
		if st == StatusSucceeded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("export queued before the listener started was not built")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func serve(h http.HandlerFunc, method, target, owner string, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: owner}))
	mux := http.NewServeMux()
	mux.HandleFunc(method+" "+patternOf(target), h)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func patternOf(target string) string {
	switch {
	case target == "/v1/exports" || strings.HasPrefix(target, "/v1/exports?"):
		return "/v1/exports"
	case strings.HasSuffix(target, "/download"):
		return "/v1/exports/{exportId}/download"
	default:
		return "/v1/exports/{exportId}"
	}
}

func TestHandlers(t *testing.T) {
	m := newMem()
	seed(m, 4)
	s := newService(m)
	h := NewHandler(s, "https://api.example.org/", slog.New(slog.NewTextHandler(io.Discard, nil)))

	w := serve(h.CreateExport, http.MethodPost, "/v1/exports", "u1",
		`{"since":"2026-12-19T00:00:00Z","until":"2026-12-20T12:00:00Z","kinds":["visibility_loss"]}`, "Idempotency-Key", "abc-12345")
	var e contract.Export
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusAccepted ||
		w.Header().Get("Location") != "https://api.example.org/v1/exports/"+e.Id || e.Status != "queued" || e.DownloadUrl != nil {
		t.Fatalf("create: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := serve(h.DownloadExport, http.MethodGet, "/v1/exports/"+e.Id+"/download", "u1", ""); w.Code != http.StatusConflict {
		t.Errorf("download before it is built: %d", w.Code)
	}
	NewWorker(m, WorkerConfig{Concurrency: 1, Lease: time.Minute, TTL: time.Hour, ChunkBytes: 1 << 20}, slog.New(slog.NewTextHandler(io.Discard, nil))).
		drain(context.Background())

	w = serve(h.GetExport, http.MethodGet, "/v1/exports/"+e.Id, "u1", "")
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	if w.Code != 200 || e.Status != "succeeded" || e.DownloadUrl == nil || *e.Incidents != 4 || w.Header().Get("ETag") == "" {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	if w := serve(h.GetExport, http.MethodGet, "/v1/exports/"+e.Id, "u2", ""); w.Code != 404 {
		t.Errorf("someone else's export: %d", w.Code)
	}
	w = serve(h.ListExports, http.MethodGet, "/v1/exports", "u1", "")
	var page contract.ExportPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Errorf("list: %s", w.Body)
	}

	w = serve(h.DownloadExport, http.MethodGet, "/v1/exports/"+e.Id+"/download", "u1", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/gzip" || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "export-"+e.Id+".ndjson.gz") {
		t.Fatalf("download: %d %v", w.Code, w.Header())
	}
	gz, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for sc := bufio.NewScanner(gz); sc.Scan(); n++ {
		if !json.Valid(sc.Bytes()) {
			t.Fatalf("line %d is not JSON", n)
		}
	}
	if n != 6 {
		t.Errorf("%d lines; want manifest + 4 incidents + end", n)
	}
}
