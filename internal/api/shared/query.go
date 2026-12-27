package shared

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Query reads typed query parameters. The contract validation middleware has
// already checked them, so these errors only guard against a route registered
// without validation.
type Query struct {
	values url.Values
	err    error
}

// NewQuery reads the request's query string.
func NewQuery(r *http.Request) *Query { return &Query{values: r.URL.Query()} }

// String returns the parameter, or "" if absent.
func (q *Query) String(name string) string { return q.values.Get(name) }

// Int returns the parameter as an integer, or def if absent.
func (q *Query) Int(name string, def int64) int64 {
	s := q.values.Get(name)
	if s == "" {
		return def
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		q.fail(name, "must be an integer")
	}
	return v
}

// Time returns the parameter as an RFC 3339 time, or nil if absent.
func (q *Query) Time(name string) *time.Time {
	s := q.values.Get(name)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		q.fail(name, "must be an RFC 3339 date-time")
		return nil
	}
	return &t
}

// Err returns the first parameter error.
func (q *Query) Err() error { return q.err }

func (q *Query) fail(name, msg string) {
	if q.err == nil {
		q.err = Invalid(TypeInvalidParameter, "Invalid parameter", fmt.Sprintf("%s: %s", name, msg))
	}
}
