package refdata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPFetcher(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Last-Modified", "Sun, 20 Dec 2026 10:49:01 GMT")
			_, _ = io.WriteString(w, "hello")
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("x", 100))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := NewHTTPFetcher(5*time.Second, 10, "test")
	ctx := context.Background()

	var body string
	lastModified, err := f.Fetch(ctx, srv.URL+"/ok", func(r io.Reader) error {
		b, err := io.ReadAll(r)
		body = string(b)
		return err
	})
	if err != nil || body != "hello" || lastModified != "Sun, 20 Dec 2026 10:49:01 GMT" {
		t.Errorf("Fetch(/ok) = %q, %q, %v", body, lastModified, err)
	}

	if _, err := f.Fetch(ctx, srv.URL+"/missing", func(io.Reader) error { return nil }); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("Fetch(/missing) error = %v, want 404", err)
	}

	_, err = f.Fetch(ctx, srv.URL+"/big", func(r io.Reader) error {
		_, err := io.Copy(io.Discard, r)
		return err
	})
	if !errors.Is(err, errTooLarge) {
		t.Errorf("Fetch(/big) error = %v, want errTooLarge", err)
	}
}
