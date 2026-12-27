package shared

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Cursor is the position after the last item of a page in a listing sorted by
// (time, ID) descending; the next page continues strictly after it (keyset
// pagination). Clients receive it as an opaque string bound to the filters it
// was issued for, so it cannot be reused with others.
type Cursor struct {
	At time.Time
	ID string
}

// TypeInvalidCursor is the problem type for a malformed or mismatched cursor.
const TypeInvalidCursor = "invalid-cursor"

type cursorWire struct {
	At      int64  `json:"t"` // microseconds, PostgreSQL's precision
	ID      string `json:"i"`
	Filters string `json:"f"`
}

const cursorVersion = "v1."

// EncodeCursor returns the opaque form of c for a listing with the given filter
// fingerprint.
func EncodeCursor(c Cursor, fingerprint string) string {
	b, _ := json.Marshal(cursorWire{At: c.At.UnixMicro(), ID: c.ID, Filters: fingerprint}) //nolint:errchkjson // plain struct
	return cursorVersion + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeCursor parses an opaque cursor issued for the given filter fingerprint.
func DecodeCursor(s, fingerprint string) (Cursor, error) {
	bad := Invalid(TypeInvalidCursor, "Invalid cursor", "the cursor is not valid")
	raw, ok := strings.CutPrefix(s, cursorVersion)
	if !ok {
		return Cursor{}, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return Cursor{}, bad
	}
	var c cursorWire
	if err := json.Unmarshal(b, &c); err != nil || c.ID == "" {
		return Cursor{}, bad
	}
	if c.Filters != fingerprint {
		return Cursor{}, Invalid(TypeInvalidCursor, "Invalid cursor", "the cursor was issued for different filters; start again without it")
	}
	return Cursor{At: time.UnixMicro(c.At).UTC(), ID: c.ID}, nil
}

// Fingerprint identifies a combination of filter values.
func Fingerprint(values ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x1f")))
	return hex.EncodeToString(sum[:6])
}
