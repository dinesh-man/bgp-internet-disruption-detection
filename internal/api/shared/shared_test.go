package shared

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
)

func TestCursorRoundTripAndBinding(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 123456000, time.UTC)
	fp := Fingerprint("open", "", "EG")
	c, err := DecodeCursor(EncodeCursor(Cursor{At: at, ID: "abc"}, fp), fp)
	if err != nil || !c.At.Equal(at) || c.ID != "abc" {
		t.Fatalf("round trip: %+v %v", c, err)
	}
	if _, err := DecodeCursor(EncodeCursor(Cursor{At: at, ID: "abc"}, fp), Fingerprint("open", "", "TD")); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "different filters") {
		t.Errorf("cursor reused with other filters: %v", err)
	}
	for _, bad := range []string{"", "abc", "v1.", "v1.!!!", "v2.e30", "v1.e30"} {
		if _, err := DecodeCursor(bad, fp); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if Fingerprint("a", "b") == Fingerprint("ab", "") {
		t.Error("fingerprints of different filters collide")
	}
}

func TestConditionalJSON(t *testing.T) {
	get := func(inm string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x", nil)
		if inm != "" {
			r.Header.Set("If-None-Match", inm)
		}
		w := httptest.NewRecorder()
		if err := WriteJSONCached(w, r, map[string]int{"a": 1}); err != nil {
			t.Fatal(err)
		}
		return w
	}
	first := get("")
	tag := first.Header().Get("ETag")
	if first.Code != 200 || tag == "" || first.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("first: %d %q", first.Code, tag)
	}
	for _, inm := range []string{tag, `W/` + tag, `"other", ` + tag, "*"} {
		if w := get(inm); w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") != tag {
			t.Errorf("If-None-Match %s: %d", inm, w.Code)
		}
	}
	if w := get(`"other"`); w.Code != 200 {
		t.Errorf("non-matching tag: %d", w.Code)
	}
}

func TestWriteErrorMapsKindsToProblems(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		err    error
		status int
		typ    string
	}{
		{NotFound("no-evidence", "No evidence", "none"), 404, "no-evidence"},
		{Invalid(TypeInvalidCursor, "Invalid cursor", "bad"), 400, TypeInvalidCursor},
		{fmt.Errorf("query: %w", ErrNotFound), 404, TypeNotFound},
		{fmt.Errorf("query: %w", deadlineError{}), 503, TypeTimeout},
		{errors.New("connection refused to 10.0.0.1"), 500, TypeInternal},
	} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/x", nil)
		r = r.WithContext(WithRequestID(r.Context(), "req-1"))
		w := httptest.NewRecorder()
		WriteError(w, r, c.err, log)
		var p contract.Problem
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != c.status || p.Type != ProblemDocs+c.typ ||
			*p.RequestId != "req-1" || *p.Instance != "/v1/x" || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
		if c.status == 500 && strings.Contains(w.Body.String(), "10.0.0.1") {
			t.Error("internal error details leaked")
		}
	}
}

type deadlineError struct{}

func (deadlineError) Error() string   { return "deadline" }
func (deadlineError) Is(e error) bool { return e == ErrUnavailable }

func TestQueryParsing(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x?limit=7&since=2026-12-20T00:00:00Z&bad=x", nil)
	q := NewQuery(r)
	if q.Int("limit", 50) != 7 || q.Int("missing", 50) != 50 || q.Time("since").Year() != 2026 || q.Time("none") != nil || q.Err() != nil {
		t.Fatal("valid parameters")
	}
	q.Int("bad", 0)
	if !errors.Is(q.Err(), ErrInvalid) || !strings.Contains(q.Err().Error(), "bad:") {
		t.Fatalf("invalid parameter: %v", q.Err())
	}
}
