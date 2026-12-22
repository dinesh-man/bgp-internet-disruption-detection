// Package mrttest writes small MRT TABLE_DUMP_V2 snapshots for tests.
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
	var h [12]byte
	binary.BigEndian.PutUint32(h[0:], ts)
	binary.BigEndian.PutUint16(h[4:], 13)
	binary.BigEndian.PutUint16(h[6:], subtype)
	binary.BigEndian.PutUint32(h[8:], uint32(len(body))) //nolint:gosec // test data
	out.Write(h[:])
	out.Write(body)
}
