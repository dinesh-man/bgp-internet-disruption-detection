// Command excerpt cuts a small excerpt out of cached RIS archive files for the
// detection regression tests: the prefixes chosen in
// validation/fixtures/<event>/excerpt.json, from the event's snapshots and update
// files, plus the reference data of the networks involved. It is a development
// tool, run when an excerpt is added or changed; the tests only read its output.
//
//	excerpt -event youtube-2008 -snapshots /snap/snapshots -updates /upd/updates
package main

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
)

type selection struct {
	Blocks     []string `json:"blocks"`     // every prefix inside these is kept
	Networks   []uint32 `json:"networks"`   // a sample of these networks' prefixes is kept
	Sample     int      `json:"sample"`     // prefixes per network
	Background int      `json:"background"` // the most widely seen prefixes, to recognise full-table peers
}

type window struct {
	snapshot, from, until time.Time
	collectors            []string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "excerpt:", err)
		os.Exit(1)
	}
}

func run() error {
	event := flag.String("event", "", "event name (validation/events/<event>.env)")
	snapDir := flag.String("snapshots", "", "directory of cached snapshots (<collector>-bview.<YYYYMMDD.HHMM>.gz)")
	updDir := flag.String("updates", "", "directory of cached update files (<collector>/updates.<YYYYMMDD.HHMM>.gz)")
	flag.Parse()
	if *event == "" || *snapDir == "" || *updDir == "" {
		return errors.New("usage: excerpt -event <name> -snapshots <dir> -updates <dir>")
	}
	w, err := loadWindow(filepath.Join("validation", "events", *event+".env"))
	if err != nil {
		return err
	}
	out := filepath.Join("validation", "fixtures", *event)
	var sel selection
	if b, err := os.ReadFile(filepath.Join(out, "excerpt.json")); err != nil { //nolint:gosec // path built from the event name
		return err
	} else if err := json.Unmarshal(b, &sel); err != nil {
		return err
	}

	snaps := map[string]string{}
	for _, c := range w.collectors {
		for _, t := range []time.Time{w.snapshot, w.snapshot.Add(-time.Minute), w.snapshot.Add(time.Minute)} {
			p := filepath.Join(*snapDir, c+"-bview."+t.UTC().Format("20060102.1504")+".gz")
			if _, err := os.Stat(p); err == nil {
				snaps[c] = p
				break
			}
		}
	}
	keep, origins, err := choosePrefixes(snaps, sel)
	if err != nil {
		return err
	}
	blocks := make([]netip.Prefix, 0, len(sel.Blocks))
	for _, b := range sel.Blocks {
		blocks = append(blocks, netip.MustParsePrefix(b))
	}
	kept := func(p netip.Prefix) bool {
		if keep[p] {
			return true
		}
		for _, b := range blocks {
			if b.Bits() <= p.Bits() && b.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}

	asns := map[uint32]bool{}
	for _, a := range origins {
		asns[a] = true
	}
	var total int64
	for _, c := range slices.Sorted(maps.Keys(snaps)) {
		n, err := writeSnapshot(snaps[c], filepath.Join(out, c+"-bview.gz"), kept)
		if err != nil {
			return err
		}
		m, err := writeUpdates(*updDir, c, w, filepath.Join(out, c+"-updates.gz"), kept, asns)
		if err != nil {
			return err
		}
		total += n + m
	}
	if err := writeRefdata(filepath.Join(out, "refdata.json"), asns); err != nil {
		return err
	}
	fmt.Printf("%s: %d prefixes kept, %d collectors, %d networks, %.1f KB\n", *event, len(keep), len(snaps), len(asns), float64(total)/1024)
	return nil
}

// choosePrefixes picks the background and network prefixes from the snapshots,
// deterministically, and returns every snapshot origin of the kept prefixes.
func choosePrefixes(snaps map[string]string, sel selection) (map[netip.Prefix]bool, []uint32, error) {
	routes := map[netip.Prefix]int{}
	byNetwork := map[uint32]map[netip.Prefix]bool{}
	wanted := map[uint32]bool{}
	for _, a := range sel.Networks {
		wanted[a] = true
		byNetwork[a] = map[netip.Prefix]bool{}
	}
	originsOf := map[netip.Prefix]map[uint32]bool{}
	for _, path := range snaps {
		if err := eachRIB(path, func(_ *mrt.Snapshot, rib mrt.RIB) {
			routes[rib.Prefix] += len(rib.Routes)
			for _, r := range rib.Routes {
				if originsOf[rib.Prefix] == nil {
					originsOf[rib.Prefix] = map[uint32]bool{}
				}
				originsOf[rib.Prefix][r.OriginASN] = true
				if wanted[r.OriginASN] {
					byNetwork[r.OriginASN][rib.Prefix] = true
				}
			}
		}); err != nil {
			return nil, nil, err
		}
	}
	keep := map[netip.Prefix]bool{}
	all := slices.Collect(maps.Keys(routes))
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(routes[b], routes[a]), a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	for _, p := range all[:min(sel.Background, len(all))] {
		keep[p] = true
	}
	for _, a := range sel.Networks {
		ps := slices.SortedFunc(maps.Keys(byNetwork[a]), func(x, y netip.Prefix) int {
			return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
		})
		for _, p := range ps[:min(sel.Sample, len(ps))] {
			keep[p] = true
		}
	}
	var origins []uint32
	for p := range keep {
		for o := range originsOf[p] {
			origins = append(origins, o)
		}
	}
	return keep, origins, nil
}

func writeSnapshot(in, out string, kept func(netip.Prefix) bool) (int64, error) {
	var (
		peers []mrt.Peer
		at    time.Time
		ribs  []mrttest.RIB
	)
	err := eachRIB(in, func(s *mrt.Snapshot, rib mrt.RIB) {
		peers, at = s.Peers, s.Time
		if !kept(rib.Prefix) {
			return
		}
		r := mrttest.RIB{Prefix: rib.Prefix}
		for _, rt := range rib.Routes {
			route := mrttest.Route{Peer: rt.PeerIndex, Path: []uint32{rt.OriginASN}}
			if rt.OriginASN == 0 {
				route = mrttest.Route{Peer: rt.PeerIndex, SetOrigin: []uint32{0}}
			}
			r.Routes = append(r.Routes, route)
		}
		ribs = append(ribs, r)
	})
	if err != nil {
		return 0, err
	}
	addrs := make([]netip.Addr, len(peers))
	asns := make([]uint32, len(peers))
	for i, p := range peers {
		addrs[i], asns[i] = p.Addr, p.ASN
	}
	return writeGzip(out, mrttest.Snapshot(at, addrs, asns, ribs, mrttest.Options{}))
}

func writeUpdates(dir, collector string, w window, out string, kept func(netip.Prefix) bool, asns map[uint32]bool) (int64, error) {
	var ups []mrttest.Update
	for t := w.from.Truncate(ris.Slot); t.Before(w.until); t = t.Add(ris.Slot) {
		path := filepath.Join(dir, collector, "updates."+t.UTC().Format("20060102.1504")+".gz")
		if _, err := os.Stat(path); err != nil {
			continue // collector not active then
		}
		err := ris.MergeFiles(context.Background(), map[string]string{collector: path}, func(_, _ string, _ int, u mrt.Update) error {
			if u.Time.Before(w.from) || !u.Time.Before(w.until) {
				return nil
			}
			if u.StateChange {
				ups = append(ups, mrttest.Update{Time: u.Time, Peer: u.PeerAddr, PeerASN: u.PeerASN, State: [2]uint16{u.OldState, u.NewState}})
				return nil
			}
			x := mrttest.Update{Time: u.Time, Peer: u.PeerAddr, PeerASN: u.PeerASN, Path: u.Path}
			for _, a := range u.Announced {
				for _, p := range a.Prefixes {
					if kept(p) {
						x.Announce, x.NextHop = append(x.Announce, p), a.NextHop
					}
				}
			}
			for _, p := range u.Withdrawn {
				if kept(p) {
					x.Withdraw = append(x.Withdraw, p)
				}
			}
			if len(x.Announce) > 0 || len(x.Withdraw) > 0 {
				if len(x.Announce) > 0 && u.Origin != 0 {
					asns[u.Origin] = true
				}
				if !x.NextHop.IsValid() {
					x.NextHop = netip.AddrFrom4([4]byte{192, 0, 2, 1})
					if len(x.Announce) > 0 && x.Announce[0].Addr().Is6() {
						x.NextHop = netip.MustParseAddr("2001:db8::1")
					}
				}
				ups = append(ups, x)
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return writeGzip(out, mrttest.Updates(ups))
}

func writeRefdata(out string, asns map[uint32]bool) error {
	url := os.Getenv("REFDATA_URL")
	if url == "" {
		return errors.New("REFDATA_URL must point at a database with reference data")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	list := make([]int64, 0, len(asns))
	for a := range asns {
		list = append(list, int64(a))
	}
	rows, err := conn.Query(ctx, `SELECT asn, name, org, coalesce(country, '') FROM refdata.networks WHERE asn = ANY($1) ORDER BY asn`, list)
	if err != nil {
		return err
	}
	type network struct {
		ASN     uint32 `json:"asn"`
		Name    string `json:"name"`
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	var (
		nets []network
		n    network
		asn  int64
	)
	if _, err := pgx.ForEachRow(rows, []any{&asn, &n.Name, &n.Org, &n.Country}, func() error {
		n.ASN = uint32(asn) //nolint:gosec // stored from a uint32
		nets = append(nets, n)
		return nil
	}); err != nil {
		return err
	}
	b, err := json.MarshalIndent(nets, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644) //nolint:gosec // fixture files are meant to be shared
}

func eachRIB(path string, fn func(*mrt.Snapshot, mrt.RIB)) error {
	f, err := os.Open(path) //nolint:gosec // operator-given path
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return err
	}
	s, err := mrt.Read(gz)
	if err != nil {
		return err
	}
	for rib, err := range s.RIBs() {
		if err != nil {
			return err
		}
		fn(s, rib)
	}
	return nil
}

func writeGzip(path string, b []byte) (int64, error) {
	f, err := os.Create(path) //nolint:gosec // path built from the event name
	if err != nil {
		return 0, err
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write(b); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return 0, err
	}
	return fi.Size(), f.Close()
}

// loadWindow reads an event's replay window (validation/events/<event>.env).
func loadWindow(path string) (window, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path built from the event name
	if err != nil {
		return window{}, err
	}
	var w window
	for line := range strings.SplitSeq(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		switch k {
		case "REPLAY_SNAPSHOT_TIME":
			w.snapshot, err = time.Parse(time.RFC3339, v)
		case "REPLAY_FROM":
			w.from, err = time.Parse(time.RFC3339, v)
		case "REPLAY_UNTIL":
			w.until, err = time.Parse(time.RFC3339, v)
		case "REPLAY_COLLECTORS":
			w.collectors = strings.Split(v, ",")
		}
		if err != nil {
			return window{}, fmt.Errorf("%s: %s: %w", path, k, err)
		}
	}
	return w, nil
}
