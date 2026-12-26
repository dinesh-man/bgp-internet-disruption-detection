package ris

import (
	"compress/gzip"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
)

// Slot is the time one update file covers.
const Slot = 5 * time.Minute

// Fetcher downloads one archive file.
type Fetcher interface {
	Fetch(ctx context.Context, url, path string) (bool, error)
}

// UpdateFiles downloads the collectors' update files, one 5-minute slot at a time.
type UpdateFiles struct {
	BaseURL    string
	Collectors []string
	Dir        string
	Workers    int
	DL         Fetcher
	Log        *slog.Logger
}

// Slot downloads every collector's file for the slot starting at t and returns
// the paths by collector. Collectors without a file — not active at that time —
// are left out; found reports whether any collector had one.
func (u *UpdateFiles) Slot(ctx context.Context, t time.Time) (files map[string]string, err error) {
	t = t.Truncate(Slot)
	paths := make([]string, len(u.Collectors))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(u.Workers, 1))
	for i, c := range u.Collectors {
		g.Go(func() error {
			path := filepath.Join(u.Dir, c, "updates."+t.UTC().Format("20060102.1504")+".gz")
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				return err
			}
			_, err := u.DL.Fetch(gctx, UpdatesURL(u.BaseURL, c, t), path)
			switch {
			case errors.Is(err, ErrNotFound):
				u.Log.Debug("no update file", "collector", c, "slot", t)
			case err != nil:
				return err
			default:
				paths[i] = path
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	files = map[string]string{}
	for i, c := range u.Collectors {
		if paths[i] != "" {
			files[c] = paths[i]
		}
	}
	return files, nil
}

// Remove deletes downloaded files.
func Remove(files map[string]string) {
	for _, p := range files {
		_ = os.Remove(p)
	}
}

// MergeFiles reads gzip-compressed update files of several collectors and calls
// fn for every record in time order across collectors; records with the same
// time keep collector order, so the order is the same on every run. seq counts
// records per file, starting at 1.
func MergeFiles(ctx context.Context, files map[string]string, fn func(collector, file string, seq int, u mrt.Update) error) error {
	h := &streams{}
	collectors := make([]string, 0, len(files))
	for c := range files {
		collectors = append(collectors, c)
	}
	slices.Sort(collectors)
	for _, c := range collectors {
		s, err := openStream(c, files[c])
		if err != nil {
			return err
		}
		defer s.close()
		if err := s.advance(); err != nil {
			return err
		}
		if s.ok {
			heap.Push(h, s)
		}
	}
	for h.Len() > 0 {
		s := (*h)[0]
		if err := fn(s.collector, filepath.Base(s.path), s.seq, s.cur); err != nil {
			return err
		}
		if err := s.advance(); err != nil {
			return err
		}
		if s.ok {
			heap.Fix(h, 0)
		} else {
			heap.Pop(h)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// stream is one collector's update file being read.
type stream struct {
	collector, path string
	f               *os.File
	gz              *gzip.Reader
	r               *mrt.UpdateReader
	cur             mrt.Update
	ok              bool
	seq             int
}

func openStream(collector, path string) (*stream, error) {
	f, err := os.Open(path) //nolint:gosec // path built from configuration
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &stream{collector: collector, path: path, f: f, gz: gz, r: mrt.NewUpdateReader(gz)}, nil
}

func (s *stream) advance() error {
	u, err := s.r.Next()
	switch {
	case errors.Is(err, io.EOF):
		s.ok = false
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.cur, s.ok = u, true
	s.seq++
	return nil
}

func (s *stream) close() {
	_ = s.gz.Close()
	_ = s.f.Close()
}

// streams is a min-heap of streams by their current record's time; ties keep
// collector order.
type streams []*stream

func (h streams) Len() int { return len(h) }
func (h streams) Less(i, k int) bool {
	if !h[i].cur.Time.Equal(h[k].cur.Time) {
		return h[i].cur.Time.Before(h[k].cur.Time)
	}
	return h[i].collector < h[k].collector
}
func (h streams) Swap(i, k int) { h[i], h[k] = h[k], h[i] }
func (h *streams) Push(x any)   { *h = append(*h, x.(*stream)) } //nolint:forcetypeassert // heap contract
func (h *streams) Pop() any {
	old := *h
	s := old[len(old)-1]
	*h = old[:len(old)-1]
	return s
}
