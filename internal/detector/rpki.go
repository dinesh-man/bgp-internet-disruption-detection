package detector

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/prefixtable"
)

// rpkiState is the RFC 6811 route origin validation result.
type rpkiState uint8

const (
	rpkiUnknown  rpkiState = iota // no validated RPKI data available yet
	rpkiValid                     // a record authorises this origin and length
	rpkiInvalid                   // records cover the prefix but none authorises it
	rpkiNotFound                  // no record covers the prefix
)

// vrp is a validated ROA payload: asn may originate prefixes up to maxLen.
type vrp struct {
	asn    uint32
	maxLen uint8
}

// vrpSet is an immutable set of validated RPKI records, indexed by prefix.
type vrpSet struct {
	byPrefix  *prefixtable.Table[[]vrp]
	generated time.Time
	count     int
}

// validate applies RFC 6811: every record whose prefix covers p is a candidate;
// p is valid if one of them names its origin and allows its length, invalid if
// candidates exist but none does, and not found otherwise. Origin 0 (unknown or
// an AS set) can never be valid.
func (s *vrpSet) validate(p netip.Prefix, origin uint32) rpkiState {
	if s == nil {
		return rpkiUnknown
	}
	covered := false
	for _, vrps := range s.byPrefix.Containing(p) {
		for _, v := range vrps {
			covered = true
			if origin != 0 && v.asn == origin && p.Bits() <= int(v.maxLen) {
				return rpkiValid
			}
		}
	}
	if covered {
		return rpkiInvalid
	}
	return rpkiNotFound
}

// parseVRPs reads Routinator's CSV export ("ASN,IP Prefix,Max Length,Trust
// Anchor") line by line, so the 30 MB download is never held in memory.
func parseVRPs(sc *bufio.Scanner, generated time.Time) (*vrpSet, error) {
	s := &vrpSet{byPrefix: prefixtable.New[[]vrp](), generated: generated}
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if line == 1 && strings.HasPrefix(text, "ASN,") {
			continue
		}
		fields := strings.Split(text, ",")
		if len(fields) < 3 {
			return nil, fmt.Errorf("rpki: line %d: %q", line, text)
		}
		asn, err := strconv.ParseUint(strings.TrimPrefix(fields[0], "AS"), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("rpki: line %d: ASN %q", line, fields[0])
		}
		p, err := netip.ParsePrefix(fields[1])
		if err != nil {
			return nil, fmt.Errorf("rpki: line %d: prefix %q", line, fields[1])
		}
		maxLen, err := strconv.ParseUint(fields[2], 10, 8)
		if err != nil || int(maxLen) < p.Bits() || int(maxLen) > p.Addr().BitLen() {
			return nil, fmt.Errorf("rpki: line %d: max length %q", line, fields[2])
		}
		p = p.Masked()
		existing, _ := s.byPrefix.Get(p)
		s.byPrefix.Insert(p, append(existing, vrp{asn: uint32(asn), maxLen: uint8(maxLen)}))
		s.count++
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("rpki: read: %w", err)
	}
	return s, nil
}

// RPKI keeps the validated RPKI records from a Routinator instance current. Until
// the first successful load every validation returns "unknown"; afterwards a
// failed refresh keeps the previous records.
type RPKI struct {
	URL     string // Routinator CSV export, e.g. http://routinator:8323/csv
	Refresh time.Duration
	HTTP    *http.Client
	Log     *slog.Logger
	Metrics *Metrics

	current atomic.Pointer[vrpSet]
	etag    string
}

// records returns the latest record set, or nil before the first load.
func (r *RPKI) records() *vrpSet { return r.current.Load() }

// Run refreshes the records until ctx is cancelled. Routinator answers with an
// error until its first validation run completes, which can take many minutes.
func (r *RPKI) Run(ctx context.Context) error {
	for {
		if err := r.load(ctx); err != nil && ctx.Err() == nil {
			r.Log.Info("RPKI data not available; origin validation reports unknown until it is", "error", err)
		}
		wait := r.Refresh
		if r.records() == nil {
			wait = time.Minute
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (r *RPKI) load(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return err
	}
	if r.etag != "" && r.records() != nil {
		req.Header.Set("If-None-Match", r.etag)
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("GET %s: %s", r.URL, resp.Status)
	}
	generated := time.Now().UTC()
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		generated = t.UTC()
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), 4096)
	set, err := parseVRPs(sc, generated)
	if err != nil {
		return err
	}
	r.current.Store(set)
	r.etag = resp.Header.Get("ETag")
	r.Metrics.RPKIRecords.Set(float64(set.count))
	r.Metrics.RPKIDataTime.Set(float64(generated.Unix()))
	r.Log.Info("RPKI data loaded", "records", set.count, "generated", generated)
	return nil
}
