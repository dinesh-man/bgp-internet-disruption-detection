// Package mrttest writes small MRT snapshots (TABLE_DUMP_V2) and update files
// (BGP4MP) for tests.
package mrttest

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net/netip"
	"time"
)

// Route is one peer's route; Path is the AS path (AS_SEQUENCE), and SetOrigin
// appends an AS_SET instead of ending with a single origin.
type Route struct {
	Peer      uint16
	Path      []uint32
	SetOrigin []uint32
}

// RIB is a prefix and its routes.
type RIB struct {
	Prefix netip.Prefix
	Routes []Route
}

// Options select record variants.
type Options struct {
	AddPath bool // write RIB records with path identifiers (RFC 8050)
}

// Snapshot returns an uncompressed MRT snapshot.
func Snapshot(at time.Time, peers []netip.Addr, asns []uint32, ribs []RIB, opt Options) []byte {
	var out bytes.Buffer
	ts := uint32(at.Unix()) //nolint:gosec // test data

	var pt []byte
	pt = append(pt, 192, 0, 2, 1) // collector BGP ID
	pt = binary.BigEndian.AppendUint16(pt, 4)
	pt = append(pt, "test"...)
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(peers))) //nolint:gosec // test data
	for i, a := range peers {
		typ := byte(0x2) // 4-byte AS
		if a.Is6() {
			typ |= 0x1
		}
		pt = append(pt, typ, 10, 0, 0, byte(i))
		pt = append(pt, a.AsSlice()...)
		pt = binary.BigEndian.AppendUint32(pt, asns[i])
	}
	record(&out, ts, 1, pt)

	for seq, r := range ribs {
		var b []byte
		b = binary.BigEndian.AppendUint32(b, uint32(seq)) //nolint:gosec // test data
		bits := r.Prefix.Bits()
		b = append(b, byte(bits)) //nolint:gosec // test data
		b = append(b, r.Prefix.Addr().AsSlice()[:(bits+7)/8]...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.Routes))) //nolint:gosec // test data
		for _, rt := range r.Routes {
			b = binary.BigEndian.AppendUint16(b, rt.Peer)
			b = binary.BigEndian.AppendUint32(b, ts)
			if opt.AddPath {
				b = binary.BigEndian.AppendUint32(b, 1)
			}
			attrs := []byte{0x40, 1, 1, 0} // ORIGIN IGP, then AS_PATH:
			var path []byte
			if len(rt.Path) > 0 {
				path = append(path, 2, byte(len(rt.Path))) //nolint:gosec // test data
				for _, asn := range rt.Path {
					path = binary.BigEndian.AppendUint32(path, asn)
				}
			}
			if len(rt.SetOrigin) > 0 {
				path = append(path, 1, byte(len(rt.SetOrigin))) //nolint:gosec // test data
				for _, asn := range rt.SetOrigin {
					path = binary.BigEndian.AppendUint32(path, asn)
				}
			}
			attrs = append(attrs, 0x50, 2)                                  // extended length
			attrs = binary.BigEndian.AppendUint16(attrs, uint16(len(path))) //nolint:gosec // test data
			attrs = append(attrs, path...)
			b = binary.BigEndian.AppendUint16(b, uint16(len(attrs))) //nolint:gosec // test data
			b = append(b, attrs...)
		}
		sub := uint16(2)
		if r.Prefix.Addr().Is6() {
			sub = 4
		}
		if opt.AddPath {
			sub += 6 // 8 and 10
		}
		record(&out, ts, sub, b)
	}
	return out.Bytes()
}

// Gzip compresses b, as RIS publishes snapshots.
func Gzip(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

func record(out *bytes.Buffer, ts uint32, subtype uint16, body []byte) {
	recordType(out, ts, 13, subtype, body)
}

func recordType(out *bytes.Buffer, ts uint32, typ, subtype uint16, body []byte) {
	var h [12]byte
	binary.BigEndian.PutUint32(h[0:], ts)
	binary.BigEndian.PutUint16(h[4:], typ)
	binary.BigEndian.PutUint16(h[6:], subtype)
	binary.BigEndian.PutUint32(h[8:], uint32(len(body))) //nolint:gosec // test data
	out.Write(h[:])
	out.Write(body)
}

// Update is one BGP4MP record of an update file.
type Update struct {
	Time      time.Time
	Peer      netip.Addr
	PeerASN   uint32
	AS2       bool       // 2-byte AS session: path with AS_TRANS plus AS4_PATH (BGP4MP_MESSAGE)
	AddPath   bool       // path identifiers before each prefix (RFC 8050)
	State     [2]uint16  // old and new state, for a state change (when New is non-zero)
	Keepalive bool       // write a KEEPALIVE instead of an UPDATE
	Path      []uint32   // AS_SEQUENCE
	NextHop   netip.Addr // IPv4 NEXT_HOP or IPv6 MP_REACH next hop
	Announce  []netip.Prefix
	Withdraw  []netip.Prefix
}

// Updates returns an uncompressed MRT update file.
func Updates(ups []Update) []byte {
	var out bytes.Buffer
	for _, u := range ups {
		var b []byte
		if u.AS2 {
			b = binary.BigEndian.AppendUint16(b, uint16(u.PeerASN)) //nolint:gosec // test data
			b = binary.BigEndian.AppendUint16(b, 12654)
		} else {
			b = binary.BigEndian.AppendUint32(b, u.PeerASN)
			b = binary.BigEndian.AppendUint32(b, 12654)
		}
		b = binary.BigEndian.AppendUint16(b, 0) // interface index
		if u.Peer.Is6() {
			b = binary.BigEndian.AppendUint16(b, 2)
			b = append(b, u.Peer.AsSlice()...)
			b = append(b, make([]byte, 16)...)
		} else {
			b = binary.BigEndian.AppendUint16(b, 1)
			b = append(b, u.Peer.AsSlice()...)
			b = append(b, 0, 0, 0, 0)
		}
		sub := uint16(4) // MESSAGE_AS4
		switch {
		case u.State[1] != 0:
			sub = 5
			if u.AS2 {
				sub = 0
			}
			b = binary.BigEndian.AppendUint16(b, u.State[0])
			b = binary.BigEndian.AppendUint16(b, u.State[1])
		default:
			if u.AS2 {
				sub = 1
			}
			if u.AddPath {
				sub = 9 // MESSAGE_AS4_ADDPATH
				if u.AS2 {
					sub = 8 // MESSAGE_ADDPATH
				}
			}
			b = append(b, bgpMessage(u)...)
		}
		recordType(&out, uint32(u.Time.Unix()), 16, sub, b) //nolint:gosec // test data
	}
	return out.Bytes()
}

func bgpMessage(u Update) []byte {
	msgType := byte(2)
	var body []byte
	if u.Keepalive {
		msgType = 4
	} else {
		var v4w, v4a, v6w, v6a []netip.Prefix
		for _, p := range u.Withdraw {
			if p.Addr().Is6() {
				v6w = append(v6w, p)
			} else {
				v4w = append(v4w, p)
			}
		}
		for _, p := range u.Announce {
			if p.Addr().Is6() {
				v6a = append(v6a, p)
			} else {
				v4a = append(v4a, p)
			}
		}
		w := nlri(v4w, u.AddPath)
		body = binary.BigEndian.AppendUint16(body, uint16(len(w))) //nolint:gosec // test data
		body = append(body, w...)
		var attrs []byte
		if len(u.Announce) > 0 {
			attrs = append(attrs, 0x40, 1, 1, 0) // ORIGIN
			attrs = attr(attrs, 2, path(u.Path, u.AS2))
			if u.AS2 {
				attrs = attr(attrs, 17, path(u.Path, false))
			}
			if len(v4a) > 0 {
				attrs = attr(attrs, 3, u.NextHop.AsSlice())
			}
			if len(v6a) > 0 {
				mp := []byte{0, 2, 1, 16}
				mp = append(mp, u.NextHop.AsSlice()...)
				mp = append(mp, 0)
				attrs = attr(attrs, 14, append(mp, nlri(v6a, u.AddPath)...))
			}
		}
		if len(v6w) > 0 {
			attrs = attr(attrs, 15, append([]byte{0, 2, 1}, nlri(v6w, u.AddPath)...))
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(attrs))) //nolint:gosec // test data
		body = append(body, attrs...)
		body = append(body, nlri(v4a, u.AddPath)...)
	}
	msg := bytes.Repeat([]byte{0xff}, 16)
	msg = binary.BigEndian.AppendUint16(msg, uint16(19+len(body))) //nolint:gosec // test data
	msg = append(msg, msgType)
	return append(msg, body...)
}

func attr(b []byte, typ byte, val []byte) []byte {
	b = append(b, 0x50, typ)                               // optional transitive, extended length
	b = binary.BigEndian.AppendUint16(b, uint16(len(val))) //nolint:gosec // test data
	return append(b, val...)
}

// path encodes an AS_SEQUENCE; for 2-byte sessions, AS numbers above 65535
// become AS_TRANS (23456).
func path(asns []uint32, as2 bool) []byte {
	if len(asns) == 0 {
		return nil
	}
	b := []byte{2, byte(len(asns))} //nolint:gosec // test data
	for _, a := range asns {
		if as2 {
			if a > 0xffff {
				a = 23456
			}
			b = binary.BigEndian.AppendUint16(b, uint16(a)) //nolint:gosec // bounded above
		} else {
			b = binary.BigEndian.AppendUint32(b, a)
		}
	}
	return b
}

func nlri(ps []netip.Prefix, addPath bool) []byte {
	var b []byte
	for _, p := range ps {
		if addPath {
			b = binary.BigEndian.AppendUint32(b, 7)
		}
		b = append(b, byte(p.Bits())) //nolint:gosec // 0..128
		b = append(b, p.Addr().AsSlice()[:(p.Bits()+7)/8]...)
	}
	return b
}
