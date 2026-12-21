package refdata

import (
	"context"
	"crypto/md5" //nolint:gosec // mirrors the RIRs' MD5 files in tests
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFetcher serves files from memory. failures[url] makes that many requests
// fail before the file is served.
type fakeFetcher struct {
	mu       sync.Mutex
	files    map[string]string
	failures map[string]int
}

func (f *fakeFetcher) Fetch(_ context.Context, url string, consume func(io.Reader) error) (string, error) {
	f.mu.Lock()
	if f.failures[url] > 0 {
		f.failures[url]--
		f.mu.Unlock()
		return "", fmt.Errorf("GET %s: 503 Service Unavailable", url)
	}
	body, ok := f.files[url]
	f.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("GET %s: 404 Not Found", url)
	}
	return "Sun, 20 Dec 2026 10:49:01 GMT", consume(strings.NewReader(body))
}

type fakeStore struct {
	counts   Counts
	latest   map[string]string
	replaced *Dataset
}

func (s *fakeStore) Counts(context.Context) (Counts, error) { return s.counts, nil }

func (s *fakeStore) LatestChecksums(context.Context) (map[string]string, error) { return s.latest, nil }

func (s *fakeStore) Replace(_ context.Context, ds Dataset) error {
	s.replaced = &ds
	return nil
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // see import comment
	return hex.EncodeToString(sum[:])
}

// newTestSyncer returns a syncer over two sources: one delegation file (with its
// published MD5) and one AS names file.
func newTestSyncer(t *testing.T) (*Syncer, *fakeFetcher, *fakeStore) {
	t.Helper()
	delegated, err := os.ReadFile("testdata/delegated-sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	asnames := "24560 AIRTELBROADBAND-AS-AP - Bharti Airtel Ltd., Telemedia Services, IN\n15169 GOOGLE - Google LLC, US\n"

	fetcher := &fakeFetcher{
		files: map[string]string{
			"https://rir.test/delegated":     string(delegated),
			"https://rir.test/delegated.md5": "MD5 (delegated) = " + md5Hex(string(delegated)) + "\n",
			"https://ripe.test/asn.txt":      asnames,
		},
		failures: map[string]int{},
	}
	store := &fakeStore{}
	s := &Syncer{
		fetch: fetcher,
		store: store,
		sources: []source{
			delegationSource("apnic", "https://rir.test/delegated"),
			{name: "asnames", url: "https://ripe.test/asn.txt", kind: kindASNames},
		},
		minRowRatio: 0.9,
		attempts:    3,
		retryDelay:  time.Millisecond,
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return s, fetcher, store
}

func TestSyncerLoadsAllSources(t *testing.T) {
	s, fetcher, store := newTestSyncer(t)

	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if store.replaced == nil {
		t.Fatal("store was not updated")
	}
	ds := store.replaced
	if len(ds.Blocks) != 4 || len(ds.Networks) != 2 {
		t.Errorf("got %d blocks and %d networks, want 4 and 2", len(ds.Blocks), len(ds.Networks))
	}
	published := time.Date(2026, 12, 20, 10, 49, 1, 0, time.UTC)
	want := []SourceVersion{
		{Name: "apnic", Version: "20261220", PublishedAt: published, Checksum: md5Hex(fetcher.files["https://rir.test/delegated"]), Rows: 4},
		{Name: "asnames", Version: "Sun, 20 Dec 2026 10:49:01 GMT", PublishedAt: published, Checksum: md5Hex(fetcher.files["https://ripe.test/asn.txt"]), Rows: 2},
	}
	for i := range want {
		if ds.Sources[i] != want[i] {
			t.Errorf("source %d = %+v, want %+v", i, ds.Sources[i], want[i])
		}
	}
}

func TestSyncerSkipsUnchangedData(t *testing.T) {
	s, fetcher, store := newTestSyncer(t)
	store.latest = map[string]string{
		"apnic":   md5Hex(fetcher.files["https://rir.test/delegated"]),
		"asnames": md5Hex(fetcher.files["https://ripe.test/asn.txt"]),
	}
	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if store.replaced != nil {
		t.Fatal("store was rewritten although no source changed")
	}

	// A change in any one source triggers a full load.
	store.latest["asnames"] = md5Hex("yesterday's file")
	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if store.replaced == nil {
		t.Fatal("store was not updated although a source changed")
	}
}

func TestSyncerChangesNothingOnFailure(t *testing.T) {
	tests := map[string]func(*fakeFetcher, *fakeStore){
		"source unavailable": func(f *fakeFetcher, _ *fakeStore) { delete(f.files, "https://ripe.test/asn.txt") },
		"checksum mismatch": func(f *fakeFetcher, _ *fakeStore) {
			f.files["https://rir.test/delegated.md5"] = md5Hex("something else")
		},
		"truncated file": func(f *fakeFetcher, _ *fakeStore) {
			body := f.files["https://rir.test/delegated"]
			body = body[:strings.LastIndex(strings.TrimSpace(body), "\n")]
			f.files["https://rir.test/delegated"] = body
			f.files["https://rir.test/delegated.md5"] = md5Hex(body)
		},
		"tables would shrink": func(_ *fakeFetcher, s *fakeStore) { s.counts = Counts{Blocks: 100, Networks: 2} },
	}
	for name, breakIt := range tests {
		t.Run(name, func(t *testing.T) {
			s, fetcher, store := newTestSyncer(t)
			breakIt(fetcher, store)
			if err := s.Run(context.Background()); err == nil {
				t.Fatal("Run() = nil, want an error")
			}
			if store.replaced != nil {
				t.Fatal("store was updated despite the failure")
			}
		})
	}
}

func TestSyncerRetriesTransientFailures(t *testing.T) {
	s, fetcher, store := newTestSyncer(t)
	fetcher.failures["https://ripe.test/asn.txt"] = 2 // succeeds on the third attempt

	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if store.replaced == nil {
		t.Fatal("store was not updated")
	}
}

func TestMergeKeepsMostRecentDuplicate(t *testing.T) {
	p := netip.MustParsePrefix("192.0.2.0/24")
	old := AddressBlock{Prefix: p, Country: "US", Registry: "arin", DelegatedOn: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)}
	recent := AddressBlock{Prefix: p, Country: "DE", Registry: "ripencc", DelegatedOn: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}

	ds := merge([]sourceResult{{blocks: []AddressBlock{old}}, {blocks: []AddressBlock{recent}}})

	if len(ds.Blocks) != 1 || ds.Blocks[0] != recent {
		t.Fatalf("merge() = %+v, want only the most recent delegation", ds.Blocks)
	}
}

func TestRetryStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := retry(ctx, 5, time.Hour, func(context.Context) (int, error) {
		calls++
		cancel()
		return 0, errors.New("fail")
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("retry() = %v after %d calls, want context.Canceled after 1", err, calls)
	}
}
