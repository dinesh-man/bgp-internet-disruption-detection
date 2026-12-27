package shared

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/contract"
)

// ProblemDocs is where problem types are explained; a problem's "type" is this
// URL plus the type as an anchor (RFC 9457).
const ProblemDocs = "https://github.com/dinesh-man/bgp-internet-disruption-detection/blob/main/docs/api.md#"

// Problem types used by more than one module.
const (
	TypeInvalidParameter = "invalid-parameter"
	TypeNotFound         = "not-found"
	TypeMethodNotAllowed = "method-not-allowed"
	TypeUnauthorized     = "unauthorized"
	TypeForbidden        = "forbidden"
	TypeTimeout          = "timeout"
	TypeInternal         = "internal-error"
)

// WriteProblem writes an RFC 9457 problem with the request's ID and path.
func WriteProblem(w http.ResponseWriter, r *http.Request, status int, problemType, title, detail string) {
	p := contract.Problem{Type: ProblemDocs + problemType, Title: title, Status: int32(status)} //nolint:gosec // HTTP status
	if detail != "" {
		p.Detail = &detail
	}
	if id := RequestID(r.Context()); id != "" {
		p.RequestId = &id
	}
	path := r.URL.Path
	p.Instance = &path
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

// WriteError writes the problem for err: its own type for an Error, 503 when the
// request ran out of time, and otherwise 500 — logging the cause, never
// returning internal details.
func WriteError(w http.ResponseWriter, r *http.Request, err error, log *slog.Logger) {
	var e *Error
	switch {
	case errors.As(err, &e):
		WriteProblem(w, r, statusOf(e.Kind), e.Type, e.Title, e.Detail)
	case errors.Is(err, ErrNotFound):
		WriteProblem(w, r, http.StatusNotFound, TypeNotFound, "Not found", "")
	case errors.Is(err, ErrInvalid):
		WriteProblem(w, r, http.StatusBadRequest, TypeInvalidParameter, "Invalid parameter", err.Error())
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrUnavailable):
		log.Warn("request did not complete", "path", r.URL.Path, "request_id", RequestID(r.Context()), "error", err)
		WriteProblem(w, r, http.StatusServiceUnavailable, TypeTimeout, "Timed out", "")
	default:
		log.Error("request failed", "path", r.URL.Path, "request_id", RequestID(r.Context()), "error", err)
		WriteProblem(w, r, http.StatusInternalServerError, TypeInternal, "Internal error", "")
	}
}

func statusOf(kind error) int {
	switch {
	case errors.Is(kind, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(kind, ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(kind, ErrConflict):
		return http.StatusConflict
	case errors.Is(kind, ErrGone):
		return http.StatusGone
	case errors.Is(kind, ErrLimit):
		return http.StatusTooManyRequests
	case errors.Is(kind, ErrUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}
