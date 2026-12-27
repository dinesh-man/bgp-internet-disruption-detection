package shared

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// WriteJSONCached writes v as a 200 JSON response with a strong ETag — a hash of
// the body, so it changes whenever anything in the response does — or, when the
// request's If-None-Match matches it, 304 Not Modified with no body.
func WriteJSONCached(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tag := ETag(b)
	w.Header().Set("ETag", tag)
	if Matches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	writeBody(w, http.StatusOK, b)
	return nil
}

// ETag returns a strong entity tag for a response body.
func ETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// Matches reports whether an If-None-Match header matches the tag (RFC 9110: a
// list of tags or "*", compared weakly).
func Matches(header, tag string) bool {
	if header == "" || tag == "" {
		return false
	}
	for c := range strings.SplitSeq(header, ",") {
		c = strings.TrimPrefix(strings.TrimSpace(c), "W/")
		if c == "*" || c == tag {
			return true
		}
	}
	return false
}
