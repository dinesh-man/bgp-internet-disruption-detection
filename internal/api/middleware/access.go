package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Access authenticates the bearer token and checks the route's required scopes
// in one step, before the request reaches validation and the handler. The
// router adds it only to routes the contract protects.
func Access(v auth.Verifier, scopes []string, log *slog.Logger) Middleware {
	need := strings.Join(scopes, " ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := bearer(r.Header.Get("Authorization"))
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
				shared.WriteProblem(w, r, http.StatusUnauthorized, shared.TypeUnauthorized, "Unauthorized", "a bearer token is required")
				return
			}
			p, err := v.Verify(r.Context(), token)
			if err != nil {
				log.Debug("token rejected", "path", r.URL.Path, "request_id", shared.RequestID(r.Context()), "error", err)
				w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
				shared.WriteProblem(w, r, http.StatusUnauthorized, shared.TypeUnauthorized, "Unauthorized", "the token is invalid or expired")
				return
			}
			if missing := p.Missing(scopes...); len(missing) > 0 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="insufficient_scope", scope="`+need+`"`)
				shared.WriteProblem(w, r, http.StatusForbidden, shared.TypeForbidden, "Forbidden",
					"the token lacks the required scope: "+strings.Join(missing, ", "))
				return
			}
			// The response is the caller's own: never stored by shared caches.
			w.Header().Set("Cache-Control", "private, no-cache")
			w.Header().Add("Vary", "Authorization")
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
}

// bearer extracts the token of an "Authorization: Bearer <token>" header (the
// scheme is case-insensitive, RFC 9110).
func bearer(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	token = strings.TrimSpace(token)
	return token, ok && strings.EqualFold(scheme, "Bearer") && token != ""
}
