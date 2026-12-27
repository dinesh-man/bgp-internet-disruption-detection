package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	evidencedoc "github.com/dinesh-man/bgp-internet-disruption-detection/internal/evidence"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type fakeRepo struct {
	docs   map[string]Document
	hashes map[string]string // incident ID → stored hash; absent: no such incident
}

func (f fakeRepo) Document(_ context.Context, id string) (Document, error) {
	d, ok := f.docs[id]
	if !ok {
		return Document{}, shared.ErrNotFound
	}
	return d, nil
}

func (f fakeRepo) IncidentHash(_ context.Context, id string) (string, error) {
	h, ok := f.hashes[id]
	if !ok {
		return "", shared.ErrNotFound
	}
	return h, nil
}

func fixture() (fakeRepo, Document) {
	d := Document{Document: evidencedoc.Document{ID: "inc-1", Kind: "visibility_loss", Status: "open", StartedAt: t0, UpdatedAt: t0, Summary: "s",
		Network:  &evidencedoc.NetworkInfo{ASN: 64500, Name: "NET"},
		Prefixes: []evidencedoc.Prefix{{AnomalyID: "a1", Prefix: "192.0.2.0/24", Kind: "visibility_loss", StartedAt: t0, BaselinePeers: 300, VisiblePeers: 10}}},
		Timeline: []evidencedoc.TimelineEntry{{At: t0.Add(time.Minute), Event: "prefix_affected"}, {At: t0, Event: "opened"}}}
	d.ContentHash = evidencedoc.ContentHash(d.Document)
	return fakeRepo{docs: map[string]Document{"inc-1": d}, hashes: map[string]string{"inc-1": d.ContentHash, "inc-old": ""}}, d
}

func newService(repo Repository) (*Service, prometheus.Counter) {
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: "x"})
	return NewService(repo, c, slog.New(slog.NewTextHandler(io.Discard, nil))), c
}

func problemType(err error) string {
	var e *shared.Error
	if errors.As(err, &e) {
		return e.Type
	}
	return ""
}

func TestGetDistinguishesNoEvidenceFromUnknownIncident(t *testing.T) {
	repo, d := fixture()
	svc, _ := newService(repo)
	if got, err := svc.Get(context.Background(), "inc-1"); err != nil || got.ContentHash != d.ContentHash {
		t.Fatalf("Get: %v", err)
	}
	if _, err := svc.Get(context.Background(), "inc-old"); problemType(err) != TypeNoEvidence {
		t.Errorf("incident without evidence: %v", err)
	}
	if _, err := svc.Get(context.Background(), "inc-none"); problemType(err) != shared.TypeNotFound {
		t.Errorf("unknown incident: %v", err)
	}
}

func TestVerifyDetectsAlteredEvidence(t *testing.T) {
	repo, d := fixture()
	svc, failures := newService(repo)
	v, err := svc.Verify(context.Background(), "inc-1")
	if err != nil || !v.Verified() {
		t.Fatalf("intact evidence: %+v %v", v, err)
	}
	d.Prefixes[0].VisiblePeers = 250 // altered after the fact
	repo.docs["inc-1"] = d
	if v, _ := svc.Verify(context.Background(), "inc-1"); v.Verified() || v.Computed == v.DocumentHash {
		t.Fatalf("altered evidence verified: %+v", v)
	}
	if testutil.ToFloat64(failures) != 1 {
		t.Error("failure not counted")
	}
	if _, err := svc.Verify(context.Background(), "inc-old"); problemType(err) != TypeNoEvidence {
		t.Errorf("no evidence: %v", err)
	}
	if _, err := svc.Verify(context.Background(), "inc-none"); problemType(err) != shared.TypeNotFound {
		t.Errorf("unknown incident: %v", err)
	}
}

func TestHandlers(t *testing.T) {
	repo, _ := fixture()
	svc, _ := newService(repo)
	h := NewHandler(svc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	get := func(fn http.HandlerFunc, id string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/incidents/"+id+"/x", nil)
		r.SetPathValue("incidentId", id)
		w := httptest.NewRecorder()
		fn(w, r)
		return w
	}
	w := get(h.GetIncidentEvidence, "inc-1")
	var e contract.Evidence
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != 200 || e.Timeline[0].Event != "opened" || e.Network.Asn != 64500 {
		t.Fatalf("evidence (timeline in time order): %d %s", w.Code, w.Body)
	}
	w = get(h.VerifyIncidentEvidence, "inc-1")
	var v contract.Verification
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || !v.Verified || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verification: %d %s", w.Code, w.Body)
	}
	if w := get(h.GetIncidentEvidence, "inc-old"); w.Code != 404 {
		t.Errorf("no evidence: %d", w.Code)
	}
}
