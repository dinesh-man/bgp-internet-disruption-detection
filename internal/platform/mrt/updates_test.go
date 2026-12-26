package mrt_test

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
)

var (
	t0    = time.Date(2011, 1, 27, 22, 30, 0, 0, time.UTC)
	peer4 = netip.MustParseAddr("192.0.2.1")
	peer6 = netip.MustParseAddr("2001:db8::1")
	pfx   = netip.MustParsePrefix
)

func readUpdates(t *testing.T, b []byte) []mrt.Update {
	t.Helper()
	r := mrt.NewUpdateReader(bytes.NewReader(b))
	var out []mrt.Update
	for {
		u, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("Next() error: %v", err)
		}
		out = append(out, u)
	}
}

func TestUpdateReader(t *testing.T) {
	file := mrttest.Updates([]mrttest.Update{
		// 4-byte session: IPv4 announcement and withdrawal.
		{Time: t0, Peer: peer4, PeerASN: 3356, Path: []uint32{3356, 24863}, NextHop: peer4,
			Announce: []netip.Prefix{pfx("41.32.0.0/12"), pfx("196.219.0.0/16")}, Withdraw: []netip.Prefix{pfx("62.240.96.0/19")}},
		// KEEPALIVEs carry no routes and are skipped.
		{Time: t0, Peer: peer4, PeerASN: 3356, Keepalive: true},
		// 2-byte session: AS_PATH shows AS_TRANS, AS4_PATH has the real 4-byte origin.
		{Time: t0.Add(time.Second), Peer: peer4, PeerASN: 1299, AS2: true, Path: []uint32{1299, 196745}, NextHop: peer4,
			Announce: []netip.Prefix{pfx("203.0.113.0/24")}},
		// IPv6 through MP_REACH / MP_UNREACH, with ADD-PATH identifiers.
		{Time: t0.Add(2 * time.Second), Peer: peer6, PeerASN: 6939, AddPath: true, Path: []uint32{6939, 36992}, NextHop: peer6,
			Announce: []netip.Prefix{pfx("2c0f:fc88::/32")}, Withdraw: []netip.Prefix{pfx("2001:db8:1::/48")}},
		// Session state change: Established (6) to Idle (1).
		{Time: t0.Add(3 * time.Second), Peer: peer4, PeerASN: 3356, State: [2]uint16{6, 1}},
	})
	got := readUpdates(t, file)
	if len(got) != 4 {
		t.Fatalf("got %d updates, want 4 (KEEPALIVE skipped)", len(got))
	}

	a := got[0]
	if !a.Time.Equal(t0) || a.PeerAddr != peer4 || a.PeerASN != 3356 || a.Origin != 24863 || !slices.Equal(a.Path, []uint32{3356, 24863}) ||
		len(a.Announced) != 1 || a.Announced[0].NextHop != peer4 ||
		!slices.Equal(a.Announced[0].Prefixes, []netip.Prefix{pfx("41.32.0.0/12"), pfx("196.219.0.0/16")}) ||
		!slices.Equal(a.Withdrawn, []netip.Prefix{pfx("62.240.96.0/19")}) {
		t.Errorf("IPv4 update: %+v", a)
	}
	if b := got[1]; !slices.Equal(b.Path, []uint32{1299, 196745}) || b.Origin != 196745 {
		t.Errorf("AS4_PATH not merged: path %v origin %d", b.Path, b.Origin)
	}
	if c := got[2]; c.PeerAddr != peer6 || c.Origin != 36992 || len(c.Announced) != 1 || c.Announced[0].NextHop != peer6 ||
		!slices.Equal(c.Announced[0].Prefixes, []netip.Prefix{pfx("2c0f:fc88::/32")}) || !slices.Equal(c.Withdrawn, []netip.Prefix{pfx("2001:db8:1::/48")}) {
		t.Errorf("IPv6 ADD-PATH update: %+v", c)
	}
	if d := got[3]; !d.StateChange || d.OldState != 6 || d.NewState != 1 || d.Established() {
		t.Errorf("state change: %+v", d)
	}
}

func TestUpdateReaderRejectsCorruptData(t *testing.T) {
	good := mrttest.Updates([]mrttest.Update{{Time: t0, Peer: peer4, PeerASN: 1, Path: []uint32{1}, NextHop: peer4,
		Announce: []netip.Prefix{pfx("192.0.2.0/24")}}})
	for name, b := range map[string][]byte{
		"truncated record": good[:len(good)-3],
		"truncated header": good[:7],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := mrt.NewUpdateReader(bytes.NewReader(b)).Next()
			if !errors.Is(err, mrt.ErrFormat) {
				t.Fatalf("got %v, want ErrFormat", err)
			}
		})
	}
}

func TestUpdateReaderSkipsMalformedMessages(t *testing.T) {
	ups := []mrttest.Update{
		{Time: t0, Peer: peer4, PeerASN: 1, Path: []uint32{1}, NextHop: peer4, Announce: []netip.Prefix{pfx("192.0.2.0/24")}},
		{Time: t0.Add(time.Second), Peer: peer4, PeerASN: 1, Path: []uint32{1}, NextHop: peer4, Announce: []netip.Prefix{pfx("198.51.100.0/24")}},
	}
	bad := mrttest.Updates(ups[:1])
	bad[len(bad)-4] = 40 // the NLRI length byte: a /40 IPv4 prefix
	file := slices.Concat(bad, mrttest.Updates(ups[1:]))
	r := mrt.NewUpdateReader(bytes.NewReader(file))
	u, err := r.Next()
	if err != nil || u.Announced[0].Prefixes[0] != pfx("198.51.100.0/24") || r.Skipped() != 1 {
		t.Fatalf("Next() = %+v, %v, skipped %d; want the valid message after skipping the malformed one", u, err, r.Skipped())
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF, got %v", err)
	}
}

// TestRealUpdateFiles reads RIS update files from three eras when UPDATES_DIR
// points at downloaded files (rrc00 2008, 2011 and 2021 are used in validation).
func TestRealUpdateFiles(t *testing.T) {
	dir := os.Getenv("UPDATES_DIR")
	if dir == "" {
		t.Skip("UPDATES_DIR not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*updates*.gz"))
	if len(files) == 0 {
		t.Skip("no update files in UPDATES_DIR")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			fh, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			defer fh.Close()
			gz, err := gzip.NewReader(fh)
			if err != nil {
				t.Fatal(err)
			}
			r := mrt.NewUpdateReader(gz)
			var updates, states, announced, withdrawn, v6, as4 int
			var first, last time.Time
			for {
				u, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("after %d updates: %v", updates, err)
				}
				if first.IsZero() {
					first = u.Time
				}
				last = u.Time
				if u.StateChange {
					states++
					continue
				}
				updates++
				withdrawn += len(u.Withdrawn)
				for _, a := range u.Announced {
					announced += len(a.Prefixes)
					if a.Prefixes[0].Addr().Is6() {
						v6 += len(a.Prefixes)
					}
				}
				if u.Origin > 0xffff {
					as4++
				}
			}
			t.Logf("%s..%s: %d updates, %d state changes, %d announced (%d IPv6), %d withdrawn, %d with 4-byte origins",
				first.Format(time.TimeOnly), last.Format(time.TimeOnly), updates, states, announced, v6, withdrawn, as4)
			if updates == 0 || announced == 0 || last.Sub(first) > 6*time.Minute {
				t.Errorf("implausible content")
			}
		})
	}
}

func FuzzUpdateReader(f *testing.F) {
	f.Add(mrttest.Updates([]mrttest.Update{
		{Time: t0, Peer: peer4, PeerASN: 1299, AS2: true, Path: []uint32{1299, 196745}, NextHop: peer4, Announce: []netip.Prefix{pfx("203.0.113.0/24")}},
		{Time: t0, Peer: peer6, PeerASN: 6939, AddPath: true, Path: []uint32{6939}, NextHop: peer6,
			Announce: []netip.Prefix{pfx("2001:db8::/32")}, Withdraw: []netip.Prefix{pfx("2001:db8:1::/48")}},
		{Time: t0, Peer: peer4, PeerASN: 3356, State: [2]uint16{1, 6}},
	}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		r := mrt.NewUpdateReader(bytes.NewReader(b))
		for range 1000 {
			if _, err := r.Next(); err != nil {
				return
			}
		}
	})
}
