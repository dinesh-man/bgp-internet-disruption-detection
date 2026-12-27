// Package api is the public read API (contract: api/openapi.yaml and its
// modules). This file wires it together: repositories → services → handlers,
// bound by the router to the contract's operations.
//
//	internal/api/
//	├── incidents/, evidence/, statistics/,  one package per resource: handler, service, repository, model
//	│   exports/                             (exports also has the worker that builds them)
//	├── shared/                              errors, problem details, JSON/ETag, query parsing, pagination
//	├── router/, middleware/, auth/          routing, per-route chains, token verification
//	├── contract/                            generated DTO types
//	└── docs/                                Swagger UI
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/prometheus/client_golang/prometheus"

	specfile "github.com/dinesh-man/bgp-internet-disruption-detection/api"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/docs"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/evidence"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/exports"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/incidents"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/middleware"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/router"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/statistics"
)

// Repositories are the data access of each module.
type Repositories struct {
	Incidents  incidents.Repository
	Evidence   evidence.Repository
	Statistics statistics.Repository
	Exports    exports.Repository
}

// Deps are what the API is built from.
type Deps struct {
	Config       Config
	Repositories Repositories
	Verifier     auth.Verifier // required: the contract protects operations
	Registry     prometheus.Registerer
	Log          *slog.Logger
}

// New builds the API's HTTP handler. It fails if the handlers and the contract
// disagree, or the contract protects an operation and no verifier is configured.
func New(d Deps) (http.Handler, error) {
	r := d.Repositories
	if r.Incidents == nil || r.Evidence == nil || r.Statistics == nil || r.Exports == nil {
		return nil, errors.New("api: every repository is required")
	}
	spec, err := specfile.Load()
	if err != nil {
		return nil, fmt.Errorf("api: loading the embedded contract: %w", err)
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	m := newMetrics(d.Registry)
	rt, err := router.New(spec, router.Options{
		Verifier: d.Verifier, Metrics: m.http, Log: d.Log, RequestTimeout: d.Config.RequestTimeout, CORSOrigins: d.Config.CORSOrigins,
	})
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}

	inc := incidents.NewHandler(incidents.NewService(d.Repositories.Incidents), d.Config.PublicBaseURL, d.Log)
	rt.Handle("ListIncidents", inc.ListIncidents)
	rt.Handle("GetIncident", inc.GetIncident)

	ev := evidence.NewHandler(evidence.NewService(d.Repositories.Evidence, m.verificationFailures, d.Log), d.Log)
	rt.Handle("GetIncidentEvidence", ev.GetIncidentEvidence)
	rt.Handle("VerifyIncidentEvidence", ev.VerifyIncidentEvidence)

	st := statistics.NewHandler(statistics.NewService(d.Repositories.Statistics, d.Config.StatsTTL, d.Config.RequestTimeout, m.statsCache), d.Log)
	rt.Handle("GetCountryStatistics", st.GetCountryStatistics)

	ex := exports.NewHandler(exports.NewService(d.Repositories.Exports,
		exports.Limits{MaxRange: d.Config.ExportMaxRange, MaxPending: d.Config.ExportMaxPending}), d.Config.PublicBaseURL, d.Log)
	rt.Handle("CreateExport", ex.CreateExport)
	rt.Handle("ListExports", ex.ListExports)
	rt.Handle("GetExport", ex.GetExport)
	rt.Handle("DownloadExport", ex.DownloadExport)

	rt.HandleRaw("GET /openapi.yaml", raw("application/yaml", specfile.Spec))
	rt.HandleRaw("GET /openapi.json", raw("application/json", specJSON))
	rt.HandleRaw("GET /docs/", http.StripPrefix("/docs/", docs.Handler(origin(d.Config.OIDCIssuer)...)))
	rt.HandleRaw("GET /docs", http.RedirectHandler("/docs/", http.StatusMovedPermanently))
	rt.HandleRaw("GET /{$}", http.RedirectHandler("/docs/", http.StatusFound))

	h, err := rt.Handler()
	if err != nil {
		return nil, fmt.Errorf("api: the handlers and the contract disagree:\n%w", err)
	}
	return h, nil
}

// origin returns the scheme and host of a URL, if it has them.
func origin(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	return []string{u.Scheme + "://" + u.Host}
}

// raw serves a fixed document. Browsers revalidate it on every load (no-cache)
// and get 304 while it is unchanged, so a new contract is seen right after a
// deployment.
func raw(contentType string, body []byte) http.Handler {
	tag := shared.ETag(body)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("ETag", tag)
		h.Set("Cache-Control", "no-cache")
		if shared.Matches(r.Header.Get("If-None-Match"), tag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Type", contentType)
		_, _ = w.Write(body)
	})
}

type metrics struct {
	http                 *middleware.Metrics
	statsCache           *prometheus.CounterVec
	verificationFailures prometheus.Counter
}

func newMetrics(reg prometheus.Registerer) metrics {
	m := metrics{
		http: middleware.NewMetrics(reg),
		statsCache: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "api_stats_cache_total",
			Help: "Country statistics served from the in-memory cache (hit) or computed (miss).",
		}, []string{"result"}),
		verificationFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "api_evidence_verification_failures_total",
			Help: "Evidence verifications whose hashes did not agree.",
		}),
	}
	reg.MustRegister(m.statsCache, m.verificationFailures)
	return m
}
