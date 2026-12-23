package detector

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
)

// Snapshots keeps the latest RIS routing table snapshot ("bview") of every
// collector in a local cache directory. Files are downloaded completely before
// being read — a 400 MB download streamed straight into the parser can break
// halfway — and only re-downloaded when RIPE has published a newer one.
type Snapshots struct {
	BaseURL    string // https://data.ris.ripe.net
	Collectors []string
	Dir        string
	HTTP       *http.Client
	Log        *slog.Logger
}

// SnapshotFile is one collector's cached snapshot.
type SnapshotFile struct {
	collector string
	path      string
}

// Sync downloads every collector's latest snapshot that is missing or outdated
// in the cache and reports whether any file changed.
func (s *Snapshots) Sync(ctx context.Context) ([]SnapshotFile, bool, error) {
	files := make([]SnapshotFile, len(s.Collectors))
	changed := make([]bool, len(s.Collectors))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, c := range s.Collectors {
		g.Go(func() error {
			path := filepath.Join(s.Dir, c+"-bview.gz")
			var (
				err  error
				part partial
			)
			for attempt := 1; attempt <= 6; attempt++ {
				if changed[i], err = s.download(gctx, c, path, &part); err == nil || gctx.Err() != nil {
					break
				}
				s.Log.Warn("snapshot download interrupted", "collector", c, "attempt", attempt, "error", err, "resumable", part.etag != "")
				time.Sleep(time.Duration(attempt) * 2 * time.Second)
			}
			files[i] = SnapshotFile{collector: c, path: path}
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, false, fmt.Errorf("snapshots: %w", err)
	}
	return files, slices.Contains(changed, true), nil
}

// partial remembers which file version an interrupted download was fetching, so
// the next attempt can resume it.
type partial struct {
	etag         string
	lastModified string
	total        int64
}

// download fetches the collector's snapshot into path unless the cached copy is
// current. It writes to a temporary file and renames it only once complete. After
// an interruption it resumes with an HTTP range request; If-Range makes the server
// send the whole file instead if a newer version was published meanwhile, so two
// versions are never mixed.
func (s *Snapshots) download(ctx context.Context, collector, path string, part *partial) (bool, error) {
	url := s.BaseURL + "/" + collector + "/latest-bview.gz"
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
	resp, err := s.HTTP.Do(req)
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
	s.Log.Info("snapshot downloaded", "collector", collector, "bytes", fi.Size())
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

// built is the result of building partition states from snapshot files.
type built struct {
	states       map[int32]*partitionState
	snapshotTime time.Time // the oldest file's snapshot time: replay starts here
	peers        int
	covering     *prefixtable.Table[coverEntry]
}

// coverEntry is a snapshot prefix's origin and how many full-table peers saw it.
type coverEntry struct {
	origin uint32
	peers  uint32
}

// buildPartitions reads the snapshot files twice: first counting each peer's routes
// to find the full-table peers, then recording the routes of the prefixes that
// belong to the owned partitions. Files are read in parallel.
func buildPartitions(ctx context.Context, files []SnapshotFile, owned []int32, partitions int, fullRatio float64, workers int) (built, error) {
	type fileCount struct {
		keys   []peerKey
		counts [][2]int
		time   time.Time
	}
	counted := make([]fileCount, len(files))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for i, f := range files {
		g.Go(func() error {
			return readSnapshot(gctx, f.path, func(snap *mrt.Snapshot) {
				fc := fileCount{time: snap.Time, keys: make([]peerKey, len(snap.Peers)), counts: make([][2]int, len(snap.Peers))}
				for j, p := range snap.Peers {
					fc.keys[j] = peerKey{Collector: f.collector, Addr: p.Addr}
				}
				counted[i] = fc
			}, func(rib mrt.RIB) {
				fam := family(rib)
				for _, r := range rib.Routes {
					counted[i].counts[r.PeerIndex][fam]++
				}
			})
		})
	}
	if err := g.Wait(); err != nil {
		return built{}, err
	}

	// Full-table peers see at least fullRatio of the most complete peer's routes.
	var most [2]int
	for _, fc := range counted {
		for _, c := range fc.counts {
			most[0], most[1] = max(most[0], c[0]), max(most[1], c[1])
		}
	}
	var (
		keys         []peerKey
		full4, full6 []bool
		bitOf        = make([][]int, len(files)) // per file: local peer index → bit, or -1
		oldest       time.Time
	)
	for i, fc := range counted {
		if oldest.IsZero() || fc.time.Before(oldest) {
			oldest = fc.time
		}
		bitOf[i] = make([]int, len(fc.keys))
		for j, c := range fc.counts {
			f4 := most[0] > 0 && float64(c[0]) >= fullRatio*float64(most[0])
			f6 := most[1] > 0 && float64(c[1]) >= fullRatio*float64(most[1])
			bitOf[i][j] = -1
			if f4 || f6 {
				bitOf[i][j] = len(keys)
				keys, full4, full6 = append(keys, fc.keys[j]), append(full4, f4), append(full6, f6)
			}
		}
	}
	peers := newPeerTable(keys, full4, full6)

	type ownedState struct {
		mu    sync.Mutex
		state *partitionState
	}
	// The covering table holds every prefix of every partition with its origin and
	// how many full-table peers saw it, so sub-prefixes can be compared with the
	// block they fall inside — which usually belongs to another partition.
	covering := prefixtable.New[coverEntry]()
	var coverMu sync.Mutex
	states := make(map[int32]*ownedState, len(owned))
	for _, p := range owned {
		st := newPartitionState(p, peers, oldest)
		st.covering = covering
		states[p] = &ownedState{state: st}
	}
	g, gctx = errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for i, f := range files {
		g.Go(func() error {
			var key []byte
			return readSnapshot(gctx, f.path, nil, func(rib mrt.RIB) {
				fam := family(rib)
				if origin := firstOrigin(rib); origin != 0 {
					full := 0
					for _, r := range rib.Routes {
						if b := bitOf[i][r.PeerIndex]; b >= 0 && peers.full[fam].has(b) {
							full++
						}
					}
					coverMu.Lock()
					e, ok := covering.Get(rib.Prefix)
					if !ok {
						e.origin = origin
					}
					e.peers = min(e.peers+uint32(full), 1<<16) //nolint:gosec // bounded count
					covering.Insert(rib.Prefix, e)
					coverMu.Unlock()
				}
				key = rib.Prefix.AppendTo(key[:0])
				st, ok := states[kafka.PartitionForKey(key, partitions)]
				if !ok {
					return
				}
				st.mu.Lock()
				for _, r := range rib.Routes {
					if b := bitOf[i][r.PeerIndex]; b >= 0 && peers.full[fam].has(b) {
						st.state.addSnapshotRoute(rib.Prefix, b, r.OriginASN)
					}
				}
				st.mu.Unlock()
			})
		})
	}
	if err := g.Wait(); err != nil {
		return built{}, err
	}
	out := built{states: make(map[int32]*partitionState, len(states)), snapshotTime: oldest, peers: len(keys), covering: covering}
	for p, st := range states {
		out.states[p] = st.state
	}
	return out, nil
}

func firstOrigin(rib mrt.RIB) uint32 {
	for _, r := range rib.Routes {
		if r.OriginASN != 0 {
			return r.OriginASN
		}
	}
	return 0
}

func family(rib mrt.RIB) int {
	if rib.Prefix.Addr().Is6() {
		return 1
	}
	return 0
}

// readSnapshot streams one gzip-compressed MRT file through the callbacks.
func readSnapshot(ctx context.Context, path string, onPeers func(*mrt.Snapshot), onRIB func(mrt.RIB)) error {
	f, err := os.Open(path) //nolint:gosec // path from the snapshot cache
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	snap, err := mrt.Read(gz)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if onPeers != nil {
		onPeers(snap)
	}
	n := 0
	for rib, err := range snap.RIBs() {
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		if n++; n%100_000 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		onRIB(rib)
	}
	return nil
}
