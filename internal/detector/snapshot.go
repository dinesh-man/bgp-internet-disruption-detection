package detector

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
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
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

// Snapshots keeps the latest RIS routing table snapshot ("bview") of every
// collector in a local cache directory — or, for a replay, the snapshot taken at
// Time. Files are downloaded completely before being read and only re-downloaded
// when RIPE has published a newer one.
type Snapshots struct {
	BaseURL    string // https://data.ris.ripe.net
	Collectors []string
	Dir        string
	Time       time.Time // zero: the latest snapshot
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
	dl := &ris.Downloader{HTTP: s.HTTP, Log: s.Log}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, c := range s.Collectors {
		g.Go(func() error {
			path := filepath.Join(s.Dir, c+"-bview.gz")
			var err error
			if s.Time.IsZero() {
				changed[i], err = dl.Fetch(gctx, ris.SnapshotURL(s.BaseURL, c, s.Time), path)
			} else {
				// Older archives name snapshots by minute: most collectors' 16:00
				// snapshot of January 2011 is "1559". Try the minute before and after.
				for _, t := range []time.Time{s.Time, s.Time.Add(-time.Minute), s.Time.Add(time.Minute)} {
					path = filepath.Join(s.Dir, c+"-bview."+t.UTC().Format("20060102.1504")+".gz")
					if changed[i], err = dl.Fetch(gctx, ris.SnapshotURL(s.BaseURL, c, t), path); !errors.Is(err, ris.ErrNotFound) {
						break
					}
				}
			}
			switch {
			case errors.Is(err, ris.ErrNotFound) && !s.Time.IsZero():
				s.Log.Info("no snapshot from this collector at that time; skipped", "collector", c, "time", s.Time)
				return nil // a collector that did not exist yet
			case err == nil && changed[i]:
				s.Log.Info("snapshot downloaded", "collector", c)
			}
			files[i] = SnapshotFile{collector: c, path: path}
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, false, fmt.Errorf("snapshots: %w", err)
	}
	files = slices.DeleteFunc(files, func(f SnapshotFile) bool { return f.path == "" })
	if len(files) == 0 {
		return nil, false, errors.New("snapshots: none available")
	}
	return files, slices.Contains(changed, true), nil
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

	// Full-table peers see at least fullRatio of a reference table: the
	// referenceRank-th largest, not the largest — one peer exporting far more than
	// the Internet's table (in February 2008 one sent 488,957 IPv4 prefixes, twice
	// everyone else's ~250,000) would otherwise leave a single "full-table" peer.
	var sizes [2][]int
	for _, fc := range counted {
		for _, c := range fc.counts {
			sizes[0], sizes[1] = append(sizes[0], c[0]), append(sizes[1], c[1])
		}
	}
	most := [2]int{referenceTable(sizes[0]), referenceTable(sizes[1])}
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
					if !ok || origin < e.origin {
						e.origin = origin // the lowest, whichever file is read first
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

// firstOrigin returns the lowest origin AS of the prefix's routes, or 0.
func firstOrigin(rib mrt.RIB) uint32 {
	var lowest uint32
	for _, r := range rib.Routes {
		if r.OriginASN != 0 && (lowest == 0 || r.OriginASN < lowest) {
			lowest = r.OriginASN
		}
	}
	return lowest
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

// referenceRank is which largest peer table full-table peers are compared with.
const referenceRank = 10

// referenceTable returns the referenceRank-th largest table size (the smallest if
// there are fewer peers).
func referenceTable(sizes []int) int {
	if len(sizes) == 0 {
		return 0
	}
	s := slices.Clone(sizes)
	slices.Sort(s)
	slices.Reverse(s)
	return s[min(referenceRank, len(s))-1]
}
