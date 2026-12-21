package refdata

import (
	"context"
	"crypto/md5" //nolint:gosec // integrity check against the RIRs' published MD5 files, not a security control
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
)

var errChecksum = errors.New("checksum mismatch")

type sourceKind int

const (
	kindDelegations sourceKind = iota
	kindASNames
)

// source is one file to download. Delegation files are verified against the MD5
// file each registry publishes next to them.
type source struct {
	name        string
	url         string
	checksumURL string
	kind        sourceKind
}

// defaultSources are the five Regional Internet Registries' delegation files and
// RIPE NCC's AS names file.
var defaultSources = []source{
	delegationSource("ripencc", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"),
	delegationSource("arin", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
	delegationSource("apnic", "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"),
	delegationSource("lacnic", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"),
	delegationSource("afrinic", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest"),
	{name: "asnames", url: "https://ftp.ripe.net/ripe/asnames/asn.txt", kind: kindASNames},
}

func delegationSource(name, url string) source {
	return source{name: name, url: url, checksumURL: url + ".md5", kind: kindDelegations}
}

// Dataset is a complete, validated set of reference data, loaded atomically.
type Dataset struct {
	Blocks   []AddressBlock
	Networks []Network
	Sources  []SourceVersion
}

// SourceVersion records which version of a source a load used.
type SourceVersion struct {
	Name string
	// Version is the source's own identifier, verbatim: the registry file's
	// serial, or the Last-Modified header for files without one.
	Version     string
	PublishedAt time.Time // the server's Last-Modified time; zero if not sent
	Checksum    string    // MD5 of the downloaded file
	Rows        int
}

// Counts are the current row counts in the store.
type Counts struct {
	Blocks, Networks int
}

// Store persists datasets.
type Store interface {
	Counts(ctx context.Context) (Counts, error)
	// LatestChecksums returns, per source, the checksum recorded by the latest load.
	LatestChecksums(ctx context.Context) (map[string]string, error)
	Replace(ctx context.Context, ds Dataset) error
}

// Syncer downloads every source, validates the result and replaces the stored
// reference data in one transaction. Any failure leaves the stored data unchanged.
type Syncer struct {
	fetch       Fetcher
	store       Store
	sources     []source
	minRowRatio float64
	attempts    int
	retryDelay  time.Duration
	log         *slog.Logger
}

// NewSyncer creates a syncer for the default sources.
func NewSyncer(fetch Fetcher, store Store, minRowRatio float64, log *slog.Logger) *Syncer {
	return &Syncer{
		fetch: fetch, store: store, sources: defaultSources, minRowRatio: minRowRatio,
		attempts: 3, retryDelay: 5 * time.Second, log: log,
	}
}

// Run performs one complete synchronisation.
func (s *Syncer) Run(ctx context.Context) error {
	started := time.Now()
	results := make([]sourceResult, len(s.sources))

	// Download in parallel; the first failure cancels the others, since nothing
	// will be loaded anyway.
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(3)
	for i, src := range s.sources {
		g.Go(func() error {
			res, err := retry(gctx, s.attempts, s.retryDelay, func(ctx context.Context) (sourceResult, error) {
				res, err := s.download(ctx, src)
				if err != nil && ctx.Err() == nil {
					s.log.Warn("download failed", "source", src.name, "error", err)
				}
				return res, err
			})
			if err != nil {
				return fmt.Errorf("%s: %w", src.name, err)
			}
			results[i] = res
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return fmt.Errorf("refdata: download: %w", err)
	}

	unchanged, err := s.unchanged(ctx, results)
	if err != nil {
		return err
	}
	if unchanged {
		s.log.Info("reference data unchanged since the last load; nothing to do",
			"duration", time.Since(started).Round(time.Millisecond).String())
		return nil
	}

	ds := merge(results)
	if dup := countPrefixes(results) - len(ds.Blocks); dup > 0 {
		s.log.Info("dropped duplicate prefixes listed by more than one registry", "count", dup)
	}
	for _, r := range results {
		if r.noCountry > 0 {
			s.log.Info("skipped delegated records without a country code", "source", r.version.Name, "count", r.noCountry)
		}
	}
	if err := s.checkShrink(ctx, ds); err != nil {
		return err
	}
	if err := s.store.Replace(ctx, ds); err != nil {
		return fmt.Errorf("refdata: store: %w", err)
	}
	s.log.Info("reference data loaded",
		"address_blocks", len(ds.Blocks), "networks", len(ds.Networks),
		"duration", time.Since(started).Round(time.Millisecond).String())
	return nil
}

// unchanged reports whether every source's file is identical (same checksum) to
// the one used by the latest load. Skipping such loads avoids rewriting the tables
// and makes consumers reload reference data only when it actually changed.
func (s *Syncer) unchanged(ctx context.Context, results []sourceResult) (bool, error) {
	latest, err := s.store.LatestChecksums(ctx)
	if err != nil {
		return false, fmt.Errorf("refdata: latest checksums: %w", err)
	}
	for _, r := range results {
		if latest[r.version.Name] != r.version.Checksum {
			return false, nil
		}
	}
	return true, nil
}

type sourceResult struct {
	version   SourceVersion
	blocks    []AddressBlock
	networks  []Network
	noCountry int
}

// download fetches and parses one source while computing its MD5 in the same pass.
func (s *Syncer) download(ctx context.Context, src source) (sourceResult, error) {
	var want string
	if src.checksumURL != "" {
		var err error
		if want, err = s.fetchChecksum(ctx, src.checksumURL); err != nil {
			return sourceResult{}, err
		}
	}

	var res sourceResult
	h := md5.New() //nolint:gosec // see import comment
	lastModified, err := s.fetch.Fetch(ctx, src.url, func(r io.Reader) error {
		tee := io.TeeReader(r, h)
		switch src.kind {
		case kindDelegations:
			f, err := parseDelegations(tee)
			res.blocks, res.version.Version, res.noCountry = f.Blocks, f.Serial, f.NoCountry
			return err
		case kindASNames:
			nets, err := parseASNames(tee)
			res.networks = nets
			return err
		default:
			return fmt.Errorf("unknown source kind %d", src.kind)
		}
	})
	if err != nil {
		return sourceResult{}, err
	}

	got := hex.EncodeToString(h.Sum(nil))
	if want != "" && got != want {
		return sourceResult{}, fmt.Errorf("%w: published %s, downloaded %s", errChecksum, want, got)
	}
	res.version.Name, res.version.Checksum = src.name, got
	res.version.Rows = len(res.blocks) + len(res.networks)
	if res.version.Version == "" {
		res.version.Version = lastModified
	}
	if t, err := http.ParseTime(lastModified); err == nil {
		res.version.PublishedAt = t.UTC()
	}
	return res, nil
}

var md5Pattern = regexp.MustCompile(`\b[0-9a-f]{32}\b`)

// fetchChecksum reads an MD5 file. Registries use different layouts
// ("MD5 (file) = <hash>" or "<hash>  file"), so the hash is located by pattern.
func (s *Syncer) fetchChecksum(ctx context.Context, url string) (string, error) {
	var sum string
	_, err := s.fetch.Fetch(ctx, url, func(r io.Reader) error {
		b, err := io.ReadAll(io.LimitReader(r, 4096))
		if err != nil {
			return err
		}
		if sum = md5Pattern.FindString(strings.ToLower(string(b))); sum == "" {
			return fmt.Errorf("no MD5 hash in %s", url)
		}
		return nil
	})
	return sum, err
}

// merge combines all sources. A prefix listed by more than one registry (for
// example after an inter-registry transfer) is kept once, preferring the most
// recent delegation date.
func merge(results []sourceResult) Dataset {
	var ds Dataset
	index := make(map[netip.Prefix]int, countPrefixes(results))
	for _, r := range results {
		ds.Sources = append(ds.Sources, r.version)
		ds.Networks = append(ds.Networks, r.networks...)
		for _, b := range r.blocks {
			if i, ok := index[b.Prefix]; ok {
				if b.DelegatedOn.After(ds.Blocks[i].DelegatedOn) {
					ds.Blocks[i] = b
				}
				continue
			}
			index[b.Prefix] = len(ds.Blocks)
			ds.Blocks = append(ds.Blocks, b)
		}
	}
	return ds
}

func countPrefixes(results []sourceResult) int {
	n := 0
	for _, r := range results {
		n += len(r.blocks)
	}
	return n
}

// checkShrink rejects a dataset that would shrink a table below minRowRatio of its
// current size — a sign of a broken or partial upstream file.
func (s *Syncer) checkShrink(ctx context.Context, ds Dataset) error {
	cur, err := s.store.Counts(ctx)
	if err != nil {
		return fmt.Errorf("refdata: counts: %w", err)
	}
	check := func(table string, current, next int) error {
		if current > 0 && float64(next) < s.minRowRatio*float64(current) {
			return fmt.Errorf("refdata: %s would shrink from %d to %d rows (below %.0f%%); keeping current data",
				table, current, next, s.minRowRatio*100)
		}
		return nil
	}
	return errors.Join(
		check("address_blocks", cur.Blocks, len(ds.Blocks)),
		check("networks", cur.Networks, len(ds.Networks)),
	)
}

// retry calls fn up to attempts times, doubling the delay between attempts.
func retry[T any](ctx context.Context, attempts int, delay time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var (
		zero T
		err  error
	)
	for i := range attempts {
		var v T
		if v, err = fn(ctx); err == nil {
			return v, nil
		}
		if i == attempts-1 {
			break
		}
		t := time.NewTimer(delay << i)
		select {
		case <-ctx.Done():
			t.Stop()
			return zero, ctx.Err()
		case <-t.C:
		}
	}
	return zero, err
}
