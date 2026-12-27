// Package auth verifies bearer tokens and carries the caller's identity and
// permissions (scopes) through a request.
package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// ErrInvalidToken means a token is malformed, wrongly signed, expired, or issued
// by or for someone else.
var ErrInvalidToken = errors.New("invalid token")

// Principal is the authenticated caller.
type Principal struct {
	Subject string              // the token's "sub": who the caller is (user or client)
	Scopes  map[string]struct{} // permissions granted by the identity provider
}

// Has reports whether the principal was granted every given scope.
func (p Principal) Has(scopes ...string) bool {
	for _, s := range scopes {
		if _, ok := p.Scopes[s]; !ok {
			return false
		}
	}
	return true
}

// Missing returns the given scopes the principal lacks, sorted.
func (p Principal) Missing(scopes ...string) []string {
	var out []string
	for _, s := range scopes {
		if _, ok := p.Scopes[s]; !ok {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// ParseScopes reads an OAuth 2.0 "scope" claim (space-separated).
func ParseScopes(claim string) map[string]struct{} {
	out := map[string]struct{}{}
	for s := range strings.FieldsSeq(claim) {
		out[s] = struct{}{}
	}
	return out
}

// Verifier checks a bearer token and returns its principal.
type Verifier interface {
	Verify(ctx context.Context, token string) (Principal, error)
}

type ctxKey struct{}

// WithPrincipal returns ctx carrying the authenticated principal.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// PrincipalFrom returns the request's principal; ok is false on public routes.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}
