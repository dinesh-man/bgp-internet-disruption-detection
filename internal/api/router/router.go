// Package router registers the API's handlers against the operations of the
// contract and assembles each route's middleware chain once, at start-up.
//
// Per request:
//
//	global:    request ID → recover → headers (security, CORS)
//	ServeMux:  one route match (404 and 405 as problem details)
//	per route: telemetry → deadline (not on x-streaming operations) → access (protected only) → validate → handler
package router

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/middleware"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Options configure the router.
type Options struct {
	Verifier       auth.Verifier // required when the contract protects any operation
	Metrics        *middleware.Metrics
	Log            *slog.Logger
	RequestTimeout time.Duration
	CORSOrigins    []string
}

type operation struct {
	method, path string
	route        *routers.Route
	policy       Policy
	streaming    bool // x-streaming: the response may take long (downloads, event streams)
	bound        bool
}

// Router binds handlers to contract operations.
type Router struct {
	mux     *http.ServeMux
	opts    Options
	ops     map[string]*operation // by operationId
	methods map[string][]string   // allowed methods by path
	errs    []error
}

// New indexes the contract's operations.
func New(spec *openapi3.T, opts Options) (*Router, error) {
	rt := &Router{mux: http.NewServeMux(), opts: opts, ops: map[string]*operation{}, methods: map[string][]string{}}
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			if op.OperationID == "" {
				return nil, fmt.Errorf("%s %s: every operation needs an operationId", method, path)
			}
			if _, dup := rt.ops[op.OperationID]; dup {
				return nil, fmt.Errorf("operationId %s is used twice", op.OperationID)
			}
			policy, err := policyOf(spec, op)
			if err != nil {
				return nil, err
			}
			if !policy.Public() && opts.Verifier == nil {
				return nil, fmt.Errorf("operation %s requires scopes %v but no token verifier is configured (OIDC_ISSUER, OIDC_AUDIENCE)",
					op.OperationID, policy.Scopes)
			}
			streaming, _ := op.Extensions["x-streaming"].(bool)
			rt.ops[op.OperationID] = &operation{
				method: method, path: path, policy: policy, streaming: streaming,
				route: &routers.Route{Spec: spec, Path: path, PathItem: item, Method: method, Operation: op},
			}
			rt.methods[path] = append(rt.methods[path], method)
		}
	}
	return rt, nil
}

// Handle binds the handler of a contract operation, wrapping it in only the
// middleware this route needs.
func (rt *Router) Handle(operationID string, h http.HandlerFunc) {
	op, ok := rt.ops[operationID]
	switch {
	case !ok:
		rt.errs = append(rt.errs, fmt.Errorf("handler for operation %s, which the contract does not define", operationID))
		return
	case op.bound:
		rt.errs = append(rt.errs, fmt.Errorf("operation %s is bound twice", operationID))
		return
	}
	op.bound = true
	pattern := op.method + " " + op.path
	mws := []middleware.Middleware{middleware.Telemetry(pattern, rt.opts.Metrics, rt.opts.Log)}
	if !op.streaming { // streaming handlers bound their own writes
		mws = append(mws, middleware.Deadline(rt.opts.RequestTimeout))
	}
	if !op.policy.Public() {
		mws = append(mws, middleware.Access(rt.opts.Verifier, op.policy.Scopes, rt.opts.Log))
	}
	mws = append(mws, middleware.Validate(op.route))
	rt.mux.Handle(pattern, middleware.Chain(h, mws...))
}

// HandleRaw registers a public route outside the contract (the contract itself,
// documentation), with telemetry only.
func (rt *Router) HandleRaw(pattern string, h http.Handler) {
	rt.mux.Handle(pattern, middleware.Telemetry(pattern, rt.opts.Metrics, rt.opts.Log)(h))
}

// Policy returns an operation's policy (for tests and documentation).
func (rt *Router) Policy(operationID string) (Policy, bool) {
	op, ok := rt.ops[operationID]
	if !ok {
		return Policy{}, false
	}
	return op.policy, true
}

// Handler returns the complete HTTP handler. It fails if any contract operation
// has no handler, or a handler was registered for an unknown operation — so the
// server and the contract cannot disagree.
func (rt *Router) Handler() (http.Handler, error) {
	for id, op := range rt.ops {
		if !op.bound {
			rt.errs = append(rt.errs, fmt.Errorf("operation %s (%s %s) has no handler", id, op.method, op.path))
		}
	}
	if len(rt.errs) > 0 {
		slices.SortFunc(rt.errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
		return nil, errors.Join(rt.errs...)
	}
	// A wrong method on a contract path is 405 with Allow; anything else is 404.
	for path, methods := range rt.methods {
		allow := strings.Join(slices.Sorted(slices.Values(methods)), ", ")
		rt.HandleRaw(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", allow)
			shared.WriteProblem(w, r, http.StatusMethodNotAllowed, shared.TypeMethodNotAllowed, "Method not allowed", "allowed: "+allow)
		}))
	}
	rt.mux.Handle("/", middleware.Telemetry("unmatched", rt.opts.Metrics, rt.opts.Log)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		shared.WriteProblem(w, r, http.StatusNotFound, shared.TypeNotFound, "Not found", "no such endpoint")
	})))
	return middleware.Chain(rt.mux,
		middleware.RequestID,
		middleware.Recover(rt.opts.Log),
		middleware.Headers(rt.opts.CORSOrigins),
	), nil
}
