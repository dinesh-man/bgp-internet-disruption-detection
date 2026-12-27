package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/middleware"
)

// testSpec has a public operation with a validated path parameter and a
// protected one requiring two scopes.
const testSpec = `
openapi: 3.0.3
info: {title: test, version: "1"}
paths:
  /v1/things/{id}:
    get:
      operationId: GetThing
      parameters:
        - {name: id, in: path, required: true, schema: {type: string, pattern: "^[a-z]{3}$"}}
        - {name: limit, in: query, schema: {type: integer, maximum: 10}}
      responses: {"200": {description: ok}}
  /v1/exports:
    post:
      operationId: CreateExport
      security: [{keycloak: [exports:create, exports:read]}]
      responses: {"202": {description: accepted}}
components:
  securitySchemes:
    keycloak:
      type: oauth2
      flows: {clientCredentials: {tokenUrl: https://id.example/token, scopes: {exports:create: x, exports:read: y}}}
`

func loadSpec(t testing.TB, src string) *openapi3.T {
	t.Helper()
	spec, err := openapi3.NewLoader().LoadFromData([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

type fakeVerifier map[string]auth.Principal

func (f fakeVerifier) Verify(_ context.Context, token string) (auth.Principal, error) {
	p, ok := f[token]
	if !ok {
		return auth.Principal{}, auth.ErrInvalidToken
	}
	return p, nil
}

func options(v auth.Verifier) (Options, *middleware.Metrics) {
	m := middleware.NewMetrics(prometheus.NewRegistry())
	return Options{Verifier: v, Metrics: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RequestTimeout: time.Second,
		CORSOrigins: []string{"https://ui.example"}}, m
}

var verifier = fakeVerifier{
	"good":    {Subject: "u1", Scopes: auth.ParseScopes("exports:create exports:read")},
	"partial": {Subject: "u2", Scopes: auth.ParseScopes("exports:read")},
}

func newRouter(t *testing.T) (http.Handler, *middleware.Metrics) {
	t.Helper()
	opts, m := options(verifier)
	rt, err := New(loadSpec(t, testSpec), opts)
	if err != nil {
		t.Fatal(err)
	}
	rt.Handle("GetThing", func(w http.ResponseWriter, r *http.Request) {
		_, isAuth := auth.PrincipalFrom(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]any{"id": r.PathValue("id"), "authenticated": isAuth})
	})
	rt.Handle("CreateExport", func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, p.Subject)
	})
	h, err := rt.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h, m
}

func do(h http.Handler, method, path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func problem(t *testing.T, w *httptest.ResponseRecorder) contract.Problem {
	t.Helper()
	var p contract.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("not a problem: %d %s", w.Code, w.Body)
	}
	return p
}

func TestPublicRouteIsValidatedAndSkipsAuth(t *testing.T) {
	h, m := newRouter(t)
	w := do(h, http.MethodGet, "/v1/things/abc?limit=5")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"authenticated":false`) || w.Header().Get("X-Request-ID") == "" {
		t.Fatalf("public route: %d %s", w.Code, w.Body)
	}
	for path, detail := range map[string]string{"/v1/things/ABCD": "id:", "/v1/things/abc?limit=11": "limit: number must be at most 10"} {
		if w := do(h, http.MethodGet, path); w.Code != 400 || !strings.Contains(*problem(t, w).Detail, detail) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if got := testutil.ToFloat64(m.Requests.WithLabelValues("GET /v1/things/{id}", "GET", "200")); got != 1 {
		t.Errorf("metrics by route pattern: %v", got)
	}
}

func TestProtectedRouteRequiresTokenAndScopes(t *testing.T) {
	h, _ := newRouter(t)
	w := do(h, http.MethodPost, "/v1/exports")
	if w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") || problem(t, w).Title != "Unauthorized" {
		t.Fatalf("no token: %d %v", w.Code, w.Header())
	}
	for _, hdr := range []string{"Bearer unknown", "Basic Z29vZA==", "Bearer ", "good"} {
		if w := do(h, http.MethodPost, "/v1/exports", "Authorization", hdr); w.Code != 401 {
			t.Errorf("Authorization %q: %d", hdr, w.Code)
		}
	}
	w = do(h, http.MethodPost, "/v1/exports", "Authorization", "Bearer partial")
	if w.Code != 403 || !strings.Contains(*problem(t, w).Detail, "exports:create") ||
		!strings.Contains(w.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("missing scope: %d %s %v", w.Code, w.Body, w.Header())
	}
	w = do(h, http.MethodPost, "/v1/exports", "Authorization", "bearer good") // the scheme is case-insensitive
	if w.Code != 202 || w.Body.String() != "u1" {
		t.Fatalf("authorized: %d %s", w.Code, w.Body)
	}
}

func TestUnknownRoutesAndMethodsAreProblems(t *testing.T) {
	h, _ := newRouter(t)
	if w := do(h, http.MethodGet, "/v1/nothing"); w.Code != 404 || problem(t, w).Status != 404 {
		t.Errorf("unknown path: %d", w.Code)
	}
	w := do(h, http.MethodDelete, "/v1/exports")
	if w.Code != 405 || w.Header().Get("Allow") != "POST" || problem(t, w).Status != 405 {
		t.Errorf("wrong method: %d %v", w.Code, w.Header())
	}
}

func TestStartupFailsWhenServerAndContractDisagree(t *testing.T) {
	opts, _ := options(verifier)
	rt, _ := New(loadSpec(t, testSpec), opts)
	rt.Handle("GetThing", func(http.ResponseWriter, *http.Request) {})
	rt.Handle("GetThing", func(http.ResponseWriter, *http.Request) {})
	rt.Handle("DeleteEverything", func(http.ResponseWriter, *http.Request) {})
	_, err := rt.Handler()
	for _, want := range []string{"CreateExport (POST /v1/exports) has no handler", "GetThing is bound twice", "DeleteEverything, which the contract does not define"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not mention %q", err, want)
		}
	}

	noVerifier, _ := options(nil)
	if _, err := New(loadSpec(t, testSpec), noVerifier); err == nil || !strings.Contains(err.Error(), "no token verifier") {
		t.Errorf("a protected operation without a verifier: %v", err)
	}
	bad := strings.Replace(testSpec, "security: [{keycloak: [exports:create, exports:read]}]", "security: [{keycloak: [a]}, {other: [b]}]", 1)
	if _, err := New(loadSpec(t, bad), opts); err == nil || !strings.Contains(err.Error(), "alternative") {
		t.Errorf("alternative requirements: %v", err)
	}
}

func TestPolicyFromContract(t *testing.T) {
	opts, _ := options(verifier)
	rt, err := New(loadSpec(t, testSpec), opts)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := rt.Policy("GetThing"); !p.Public() {
		t.Error("GetThing should be public")
	}
	if p, _ := rt.Policy("CreateExport"); strings.Join(p.Scopes, " ") != "exports:create exports:read" {
		t.Errorf("CreateExport scopes: %v", p.Scopes)
	}
}

func TestGlobalHeadersAndRecover(t *testing.T) {
	opts, _ := options(verifier)
	rt, _ := New(loadSpec(t, testSpec), opts)
	rt.Handle("GetThing", func(http.ResponseWriter, *http.Request) { panic(errors.New("boom")) })
	rt.Handle("CreateExport", func(http.ResponseWriter, *http.Request) {})
	h, _ := rt.Handler()
	w := do(h, http.MethodGet, "/v1/things/abc", "Origin", "https://ui.example", "X-Request-ID", "trace-1")
	if w.Code != 500 || problem(t, w).Title != "Internal error" || w.Header().Get("Access-Control-Allow-Origin") != "https://ui.example" ||
		w.Header().Get("X-Request-ID") != "trace-1" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("panic, CORS, request ID: %d %v", w.Code, w.Header())
	}
	w = do(h, http.MethodOptions, "/v1/exports", "Origin", "https://ui.example", "Access-Control-Request-Method", "POST")
	if w.Code != 204 || !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("preflight: %d %v", w.Code, w.Header())
	}
	if w := do(h, http.MethodGet, "/v1/things/abc", "Origin", "https://evil.example"); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("an origin that is not allowed got CORS access")
	}
	if w := do(h, http.MethodGet, "/v1/nothing", "X-Request-ID", "bad id"); w.Header().Get("X-Request-ID") == "bad id" {
		t.Error("a malformed request ID was echoed")
	}
}
