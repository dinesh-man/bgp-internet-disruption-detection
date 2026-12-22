package detector

import (
	"context"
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

func TestSnapshotsDownloadOnlyWhenNewer(t *testing.T) {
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

	s := &Snapshots{BaseURL: srv.URL, Collectors: []string{"rrc00", "rrc01"}, Dir: t.TempDir(), HTTP: srv.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	files, changed, err := s.Sync(context.Background())
	if err != nil || !changed || len(files) != 2 {
		t.Fatalf("first Sync() = %d files, changed %v, %v", len(files), changed, err)
	}
	body, _ := os.ReadFile(files[1].path)
	if string(body) != "snapshot of /rrc01/latest-bview.gz" {
		t.Errorf("file content %q", body)
	}
	if _, err := os.Stat(files[0].path + ".part"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}

	if _, changed, err := s.Sync(context.Background()); err != nil || changed {
		t.Fatalf("second Sync() changed=%v err=%v; want nothing downloaded", changed, err)
	}
	modified = modified.Add(8 * time.Hour) // RIPE publishes the next snapshot
	if _, changed, err := s.Sync(context.Background()); err != nil || !changed {
		t.Fatalf("third Sync() changed=%v err=%v; want the newer files", changed, err)
	}
}

func TestSnapshotsRejectTruncatedDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, strings.Repeat("x", 10)) // connection ends early
	}))
	defer srv.Close()
	dir := t.TempDir()
	s := &Snapshots{BaseURL: srv.URL, Collectors: []string{"rrc00"}, Dir: dir, HTTP: srv.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := s.download(context.Background(), "rrc00", filepath.Join(dir, "rrc00-bview.gz"), &partial{}); err == nil {
		t.Fatal("truncated download accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files left after a failed, non-resumable download: %v", entries)
	}
}

func TestSnapshotsResumeInterruptedDownload(t *testing.T) {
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
	s := &Snapshots{BaseURL: srv.URL, Collectors: []string{"rrc00"}, Dir: t.TempDir(), HTTP: srv.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	files, changed, err := s.Sync(context.Background())
	if err != nil || !changed {
		t.Fatalf("Sync() = changed %v, %v", changed, err)
	}
	got, _ := os.ReadFile(files[0].path)
	if string(got) != content {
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
