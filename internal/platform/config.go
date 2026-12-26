// Package platform provides the plumbing shared by every component: configuration
// loading, process lifecycle, health and metrics endpoints, and logging.
package platform

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Parser converts the raw value of an environment variable into T.
type Parser[T any] func(string) (T, error)

// EnvLoader reads environment variables and collects every parsing error, so a
// misconfigured component reports all problems at once instead of one per restart.
type EnvLoader struct {
	lookup func(string) (string, bool)
	errs   []error
}

// NewEnvLoader returns a loader that reads the process environment.
func NewEnvLoader() *EnvLoader {
	return &EnvLoader{lookup: os.LookupEnv}
}

// newEnvLoaderFrom returns a loader that reads from a map; used in tests.
func newEnvLoaderFrom(env map[string]string) *EnvLoader {
	return &EnvLoader{lookup: func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}}
}

// Err returns all collected errors joined, or nil.
func (l *EnvLoader) Err() error {
	return errors.Join(l.errs...)
}

// Lookup returns the parsed value of key, or def when the variable is unset or blank.
// Parsing errors are recorded on l and the zero value is returned.
func Lookup[T any](l *EnvLoader, key string, def T, parse Parser[T]) T {
	raw, ok := l.lookup(key)
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return def
	}
	v, err := parse(raw)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s: %w", key, err))
		var zero T
		return zero
	}
	return v
}

// String returns the value unchanged.
func String(s string) (string, error) { return s, nil }

// Duration parses values such as "30s" or "5m".
func Duration(s string) (time.Duration, error) { return time.ParseDuration(s) }

// Int parses a base-10 integer.
func Int(s string) (int, error) { return strconv.Atoi(s) }

// Int64 parses a base-10 64-bit integer.
func Int64(s string) (int64, error) { return strconv.ParseInt(s, 10, 64) }

// Float parses a floating-point number.
func Float(s string) (float64, error) { return strconv.ParseFloat(s, 64) }

// Bool parses "true", "false", "1", "0" and similar.
func Bool(s string) (bool, error) { return strconv.ParseBool(s) }

// Time parses an RFC 3339 time such as "2011-01-27T16:00:00Z".
func Time(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

// List splits a comma-separated value, trimming spaces and dropping empty items.
func List(s string) ([]string, error) {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out, nil
}
