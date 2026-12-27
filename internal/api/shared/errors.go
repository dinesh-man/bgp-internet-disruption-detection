// Package shared holds what every API module uses: error kinds, problem details
// (RFC 9457), JSON and conditional responses, query parsing and cursor
// pagination. It mirrors the contract's api/shared/ folder.
package shared

import "errors"

// Error kinds. Services wrap them (usually through Error) and handlers turn them
// into HTTP responses with WriteError; services never deal with HTTP themselves.
var (
	ErrNotFound    = errors.New("not found")
	ErrInvalid     = errors.New("invalid request")
	ErrConflict    = errors.New("conflict")
	ErrGone        = errors.New("gone")
	ErrLimit       = errors.New("limit reached")
	ErrUnavailable = errors.New("temporarily unavailable")
)

// Error is a domain error clients can act on: a kind, the problem type (an anchor
// in docs/api.md), a short title and a detail.
type Error struct {
	Kind   error
	Type   string
	Title  string
	Detail string
}

func (e *Error) Error() string { return e.Title + ": " + e.Detail }
func (e *Error) Unwrap() error { return e.Kind }

// NotFound returns a not-found error with the given problem type.
func NotFound(problemType, title, detail string) error {
	return &Error{Kind: ErrNotFound, Type: problemType, Title: title, Detail: detail}
}

// Invalid returns an invalid-request error with the given problem type.
func Invalid(problemType, title, detail string) error {
	return &Error{Kind: ErrInvalid, Type: problemType, Title: title, Detail: detail}
}

// New returns an error of the given kind and problem type.
func New(kind error, problemType, title, detail string) error {
	return &Error{Kind: kind, Type: problemType, Title: title, Detail: detail}
}
