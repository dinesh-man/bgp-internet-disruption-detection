package mrt_test

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt/mrttest"
)

var (
	snapTime = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	peers    = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	asns     = []uint32{64496, 4200000000}
	ribs     = []mrttest.RIB{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Routes: []mrttest.Route{
			{Peer: 0, Path: []uint32{64496, 64500}},
			{Peer: 1, Path: []uint32{4200000000, 3356, 64500}},
		}},
		{Prefix: netip.MustParsePrefix("198.51.100.0/23"), Routes: []mrttest.Route{
			{Peer: 0, Path: []uint32{64496}, SetOrigin: []uint32{64501, 64502}}, // ends in an AS set
		}},
		{Prefix: netip.MustParsePrefix("2001:db8:1::/48"), Routes: []mrttest.Route{{Peer: 1, Path: []uint32{4200000000, 64510}}}},
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Routes: []mrttest.Route{{Peer: 0}}}, // empty path
	}
)

func readAll(t *testing.T, data []byte) (*mrt.Snapshot, []mrt.RIB) {
	t.Helper()
	snap, err := mrt.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Read() error: %v", err)
	}
	var out []mrt.RIB
	for rib, err := range snap.RIBs() {
		if err != nil {
			t.Fatalf("RIBs() error: %v", err)
		}
		out = append(out, mrt.RIB{Prefix: rib.Prefix, Routes: append([]mrt.Route(nil), rib.Routes...)})
	}
	return snap, out
}

func TestReadSnapshot(t *testing.T) {
	for _, addPath := range []bool{false, true} {
		snap, got := readAll(t, mrttest.Snapshot(snapTime, peers, asns, ribs, mrttest.Options{AddPath: addPath}))
		if !snap.Time.Equal(snapTime) || len(snap.Peers) != 2 ||
			snap.Peers[0] != (mrt.Peer{Addr: peers[0], ASN: 64496}) || snap.Peers[1] != (mrt.Peer{Addr: peers[1], ASN: 4200000000}) {
			t.Fatalf("peer table = %+v at %v", snap.Peers, snap.Time)
		}
		want := []struct {
			prefix  string
			origins []uint32
		}{
			{"203.0.113.0/24", []uint32{64500, 64500}},
			{"198.51.100.0/23", []uint32{0}}, // AS set: no single origin
			{"2001:db8:1::/48", []uint32{64510}},
			{"0.0.0.0/0", []uint32{0}},
		}
		if len(got) != len(want) {
			t.Fatalf("addPath=%v: got %d RIBs, want %d", addPath, len(got), len(want))
		}
		for i, w := range want {
			if got[i].Prefix.String() != w.prefix || len(got[i].Routes) != len(w.origins) {
				t.Fatalf("RIB %d = %+v, want %s", i, got[i], w.prefix)
			}
			for j, o := range w.origins {
				if got[i].Routes[j].OriginASN != o {
					t.Errorf("addPath=%v %s route %d origin = %d, want %d", addPath, w.prefix, j, got[i].Routes[j].OriginASN, o)
				}
			}
		}
		if got[0].Routes[1].PeerIndex != 1 {
			t.Error("peer index not decoded")
		}
	}
}

func TestReadRejectsMalformed(t *testing.T) {
	good := mrttest.Snapshot(snapTime, peers, asns, ribs, mrttest.Options{})
	for name, data := range map[string][]byte{
		"truncated record": good[:len(good)-3],
		"truncated header": append(append([]byte(nil), good...), 0, 0, 0),
	} {
		t.Run(name, func(t *testing.T) {
			snap, err := mrt.Read(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			var last error
			for _, err := range snap.RIBs() {
				last = err
			}
			if !errors.Is(last, mrt.ErrFormat) {
				t.Fatalf("got %v, want ErrFormat", last)
			}
		})
	}
	if _, err := mrt.Read(bytes.NewReader(good[12+60:])); err == nil {
		t.Error("Read() accepted data that does not start with a peer table")
	}
}

func FuzzRead(f *testing.F) {
	f.Add(mrttest.Snapshot(snapTime, peers, asns, ribs, mrttest.Options{}))
	f.Add(mrttest.Snapshot(snapTime, peers, asns, ribs, mrttest.Options{AddPath: true}))
	f.Fuzz(func(t *testing.T, data []byte) {
		snap, err := mrt.Read(bytes.NewReader(data))
		if err != nil {
			return
		}
		for rib, err := range snap.RIBs() {
			if err != nil {
				return
			}
			for _, r := range rib.Routes {
				if int(r.PeerIndex) >= len(snap.Peers) {
					t.Fatalf("peer index %d out of range %d", r.PeerIndex, len(snap.Peers))
				}
			}
		}
	})
}
