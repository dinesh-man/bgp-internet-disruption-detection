// Package ris fetches files from the RIPE RIS archive (https://data.ris.ripe.net):
// routing table snapshots ("bview", every 8 hours) and update files (every
// 5 minutes) for each route collector.
package ris

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// BaseURL is the RIS archive.
const BaseURL = "https://data.ris.ripe.net"

// ErrNotFound reports that the archive has no such file, for example for a
// collector that did not exist yet. It is not retried.
var ErrNotFound = errors.New("ris: file not in the archive")

// SnapshotURL returns the URL of a collector's snapshot taken at t; the zero time
// means the latest one.
func SnapshotURL(base, collector string, t time.Time) string {
	if t.IsZero() {
		return base + "/" + collector + "/latest-bview.gz"
	}
	t = t.UTC()
	return fmt.Sprintf("%s/%s/%s/bview.%s.gz", base, collector, t.Format("2006.01"), t.Format("20060102.1504"))
}

// UpdatesURL returns the URL of a collector's update file starting at t (a
// multiple of 5 minutes).
func UpdatesURL(base, collector string, t time.Time) string {
	t = t.UTC()
	return fmt.Sprintf("%s/%s/%s/updates.%s.gz", base, collector, t.Format("2006.01"), t.Format("20060102.1504"))
}

// Downloader fetches archive files completely into local files before they are
// read: a 400 MB download streamed straight into a parser was seen to break
// halfway. Interrupted downloads resume with HTTP range requests.
type Downloader struct {
	HTTP *http.Client
	Log  *slog.Logger
}

// Fetch downloads url into path unless the cached copy is current, retrying
// interrupted downloads, and reports whether the file changed.
func (d *Downloader) Fetch(ctx context.Context, url, path string) (bool, error) {
	var (
		changed bool
		err     error
		part    partial
	)
	for attempt := 1; attempt <= 6; attempt++ {
		if changed, err = d.download(ctx, url, path, &part); err == nil || ctx.Err() != nil || errors.Is(err, ErrNotFound) {
			return changed, err
		}
		d.Log.Warn("download interrupted", "url", url, "attempt", attempt, "error", err, "resumable", part.etag != "")
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
	return false, err
}

// partial remembers which file version an interrupted download was fetching, so
// the next attempt can resume it.
type partial struct {
	etag         string
	lastModified string
	total        int64
}

// download fetches url into path unless the cached copy is current. It writes to
// a temporary file and renames it only once complete. After an interruption it
// resumes with an HTTP range request; If-Range makes the server send the whole
// file instead if a newer version was published meanwhile, so two versions are
// never mixed.
func (d *Downloader) download(ctx context.Context, url, path string, part *partial) (bool, error) {
	tmp := path + ".part"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	var have int64
	if fi, err := os.Stat(tmp); err == nil && part.etag != "" {
		have = fi.Size()
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
		req.Header.Set("If-Range", part.etag)
	} else {
		_ = os.Remove(tmp) // left by an earlier process: version unknown, start over
		*part = partial{}
		if fi, err := os.Stat(path); err == nil {
			req.Header.Set("If-Modified-Since", fi.ModTime().UTC().Format(http.TimeFormat))
		}
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	flags := os.O_CREATE | os.O_WRONLY
	switch resp.StatusCode {
	case http.StatusNotModified:
		return false, nil
	case http.StatusPartialContent:
		var start, end int64
		if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/%d", &start, &end, &part.total); err != nil || start != have {
			*part = partial{}
			return false, fmt.Errorf("GET %s: unexpected Content-Range %q", url, resp.Header.Get("Content-Range"))
		}
		flags |= os.O_APPEND
	case http.StatusOK:
		*part = partial{etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified"), total: resp.ContentLength}
		flags |= os.O_TRUNC
	case http.StatusNotFound:
		return false, fmt.Errorf("GET %s: %w", url, ErrNotFound)
	default:
		return false, fmt.Errorf("GET %s: %s", url, resp.Status)
	}

	f, err := os.OpenFile(tmp, flags, 0o640) //nolint:gosec // path built from configuration
	if err != nil {
		return false, err
	}
	_, err = io.Copy(f, &stallReader{r: resp.Body, timeout: stallTimeout, cancel: resp.Body.Close})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	fi, serr := os.Stat(tmp)
	switch {
	case err == nil && serr != nil:
		err = serr
	case err == nil && part.total >= 0 && fi.Size() != part.total:
		err = fmt.Errorf("GET %s: got %d of %d bytes", url, fi.Size(), part.total)
	}
	if err != nil {
		if part.etag == "" {
			_ = os.Remove(tmp) // cannot be resumed safely
		}
		return false, err
	}
	if lm, perr := http.ParseTime(part.lastModified); perr == nil {
		_ = os.Chtimes(tmp, lm, lm)
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	d.Log.Debug("downloaded", "url", url, "bytes", fi.Size())
	*part = partial{}
	return true, nil
}

// stallTimeout aborts a download that receives nothing for this long. A total
// time limit would not work: a 435 MB file can legitimately take over 20 minutes.
const stallTimeout = 2 * time.Minute

// stallReader closes the underlying body (failing the pending Read) when no data
// arrives within timeout.
type stallReader struct {
	r       io.Reader
	timeout time.Duration
	cancel  func() error
}

func (s *stallReader) Read(p []byte) (int, error) {
	t := time.AfterFunc(s.timeout, func() { _ = s.cancel() })
	n, err := s.r.Read(p)
	if !t.Stop() && err != nil {
		err = fmt.Errorf("no data for %s: %w", s.timeout, err)
	}
	return n, err
}
