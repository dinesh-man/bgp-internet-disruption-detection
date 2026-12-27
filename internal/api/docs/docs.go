// Package docs serves Swagger UI (swagger-ui-dist, Apache-2.0, see LICENSE)
// for the API contract, from files embedded in the binary — no CDN.
package docs

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed index.html init.js oauth2-redirect.html oauth2-redirect.js swagger-ui-bundle.js swagger-ui.css favicon-32x32.png LICENSE
var files embed.FS

// Handler serves Swagger UI; mount it under a path prefix with http.StripPrefix.
// connectOrigins are the other origins the page may call: the identity
// provider's, for exchanging the authorization code for a token.
func Handler(connectOrigins ...string) http.Handler {
	fs := http.FileServerFS(files)
	csp := "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src " +
		strings.TrimSpace("'self' "+strings.Join(connectOrigins, " ")) + "; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Cache-Control", "public, max-age=3600")
		fs.ServeHTTP(w, r)
	})
}
