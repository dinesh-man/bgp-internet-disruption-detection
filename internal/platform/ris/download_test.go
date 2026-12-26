package ris

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newDownloader(c *http.Client) *Downloader {
	return &Downloader{HTTP: c, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestURLs(t *testing.T) {
	at := time.Date(2008, 2, 24, 15, 59, 0, 0, time.UTC)
	if got := SnapshotURL(BaseURL, "rrc00", at); got != "https://data.ris.ripe.net/rrc00/2008.02/bview.20080224.1559.gz" {
		t.Errorf("SnapshotURL = %s", got)
	}
	if got := SnapshotURL(BaseURL, "rrc00", time.Time{}); got != "https://data.ris.ripe.net/rrc00/latest-bview.gz" {
		t.Errorf("latest SnapshotURL = %s", got)
	}
	if got := UpdatesURL(BaseURL, "rrc12", at.Add(time.Minute)); got != "https://data.ris.ripe.net/rrc12/2008.02/updates.20080224.1600.gz" {
		t.Errorf("UpdatesURL = %s", got)
	}
}

func TestFetchOnlyWhenNewer(t *testing.T) {
	modified := time.Date(2026, 12, 22, 8, 6, 0, 0, time.UTC)
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if ims, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !modified.After(ims) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
		_, _ = io.WriteString(w, "snapshot of "+r.URL.Path)
	}))
	defer srv.Close()
	d := newDownloader(srv.Client())
	path := filepath.Join(t.TempDir(), "rrc01-bview.gz")
	if changed, err := d.Fetch(context.Background(), srv.URL+"/rrc01/latest-bview.gz", path); err != nil || !changed {
		t.Fatalf("first Fetch() changed=%v err=%v", changed, err)
	}
	if body, _ := os.ReadFile(path); string(body) != "snapshot of /rrc01/latest-bview.gz" {
		t.Errorf("file content %q", body)
	}
	if _, err := os.Stat(path + ".part"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
	if changed, err := d.Fetch(context.Background(), srv.URL+"/rrc01/latest-bview.gz", path); err != nil || changed {
		t.Fatalf("second Fetch() changed=%v err=%v; want nothing downloaded", changed, err)
	}
	modified = modified.Add(8 * time.Hour) // RIPE publishes the next snapshot
	if changed, err := d.Fetch(context.Background(), srv.URL+"/rrc01/latest-bview.gz", path); err != nil || !changed {
		t.Fatalf("third Fetch() changed=%v err=%v; want the newer file", changed, err)
	}
}

func TestRejectTruncatedDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, strings.Repeat("x", 10)) // connection ends early
	}))
	defer srv.Close()
	dir := t.TempDir()
	if _, err := newDownloader(srv.Client()).download(context.Background(), srv.URL, filepath.Join(dir, "f.gz"), &partial{}); err == nil {
		t.Fatal("truncated download accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files left after a failed, non-resumable download: %v", entries)
	}
}

func TestResumeInterruptedDownload(t *testing.T) {
	content := strings.Repeat("0123456789", 10_000)
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Header.Get("Range")+"|"+r.Header.Get("If-Range"))
		if len(requests) == 1 {
			// First attempt: the connection drops after 30,000 bytes.
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Content-Length", "100000")
			_, _ = io.WriteString(w, content[:30_000])
			return
		}
		http.ServeContent(w, r, "", time.Date(2026, 12, 22, 8, 6, 0, 0, time.UTC), strings.NewReader(content))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "f.gz")
	if changed, err := newDownloader(srv.Client()).Fetch(context.Background(), srv.URL, path); err != nil || !changed {
		t.Fatalf("Fetch() = changed %v, %v", changed, err)
	}
	if got, _ := os.ReadFile(path); string(got) != content {
		t.Fatalf("resumed file has %d bytes, want the original %d", len(got), len(content))
	}
	if len(requests) != 2 || requests[1] != `bytes=30000-|"v1"` {
		t.Fatalf("requests = %q; want a range request resuming at 30000 for version v1", requests)
	}
}

func TestStallReaderAbortsSilentDownload(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	r := &stallReader{r: pr, timeout: 50 * time.Millisecond, cancel: func() error { return pr.Close() }}
	start := time.Now()
	if _, err := io.ReadAll(r); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("ReadAll() = %v after %v; want a stall error quickly", err, time.Since(start))
	}
}

func TestMissingFileIsNotRetried(t *testing.T) {
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gets.Add(1)
		http.NotFound(w, nil)
	}))
	defer srv.Close()
	_, err := newDownloader(srv.Client()).Fetch(context.Background(), srv.URL, filepath.Join(t.TempDir(), "f.gz"))
	if !errors.Is(err, ErrNotFound) || gets.Load() != 1 {
		t.Fatalf("Fetch() = %v after %d requests; want ErrNotFound after one", err, gets.Load())
	}
}
