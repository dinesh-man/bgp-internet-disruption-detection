// Package mrt reads routing table snapshots in the MRT format (RFC 6396),
// as published by RIPE RIS ("bview" files): TABLE_DUMP_V2 records, including the
// ADD-PATH variants of RFC 8050.
//
// Only what the platform needs is decoded: the peer table, and for every prefix
// which peers have a route to it and the route's origin AS.
package mrt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/netip"
	"time"
)

// MRT record types and TABLE_DUMP_V2 subtypes (RFC 6396 §4, RFC 8050 §3).
const (
	typeTableDumpV2 = 13

	subPeerIndexTable     = 1
	subRIBIPv4Unicast     = 2
	subRIBIPv6Unicast     = 4
	subRIBIPv4UnicastAddP = 8
	subRIBIPv6UnicastAddP = 10

	attrASPath    = 2
	segASSet      = 1
	segASSequence = 2

	maxRecordLen = 16 << 20 // far above any real record; guards against corrupt lengths
)

// ErrFormat reports malformed MRT data.
var ErrFormat = errors.New("mrt: malformed data")

// Peer is one BGP peer of the route collector.
type Peer struct {
	Addr netip.Addr
	ASN  uint32
}

// Route is one peer's route to a prefix.
type Route struct {
	PeerIndex uint16 // index into Snapshot.Peers
	OriginASN uint32 // last AS of the AS path; 0 if the path ends in an AS set or is empty
}

// RIB is every peer's route to one prefix.
type RIB struct {
	Prefix netip.Prefix
	Routes []Route
}

// Snapshot is a routing table dump. Peers and Time are available as soon as
// Read returns; RIBs streams the prefixes.
type Snapshot struct {
	Time  time.Time // when the collector took the snapshot
	Peers []Peer
	r     *bufio.Reader
}

// Read reads the peer table that starts every TABLE_DUMP_V2 snapshot.
func Read(r io.Reader) (*Snapshot, error) {
	s := &Snapshot{r: bufio.NewReaderSize(r, 1<<20)}
	ts, sub, body, err := s.next(nil)
	if err != nil {
		return nil, fmt.Errorf("mrt: read peer table: %w", err)
	}
	if sub != subPeerIndexTable {
		return nil, fmt.Errorf("%w: first record is subtype %d, not a peer table", ErrFormat, sub)
	}
	if s.Peers, err = parsePeers(body); err != nil {
		return nil, err
	}
	s.Time = time.Unix(int64(ts), 0).UTC()
	return s, nil
}

// RIBs yields every unicast prefix and its routes. The yielded RIB and its Routes
// slice are reused between iterations; copy what must be kept. Records of other
// kinds (multicast, generic) are skipped.
func (s *Snapshot) RIBs() iter.Seq2[RIB, error] {
	return func(yield func(RIB, error) bool) {
		var (
			buf []byte
			rib RIB
		)
		for {
			_, sub, body, err := s.next(buf)
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				yield(RIB{}, err)
				return
			}
			buf = body[:0]
			var ipv6, addPath bool
			switch sub {
			case subRIBIPv4Unicast:
			case subRIBIPv6Unicast:
				ipv6 = true
			case subRIBIPv4UnicastAddP:
				addPath = true
			case subRIBIPv6UnicastAddP:
				ipv6, addPath = true, true
			default:
				continue
			}
			if err := parseRIB(body, ipv6, addPath, len(s.Peers), &rib); err != nil {
				yield(RIB{}, err)
				return
			}
			if !yield(rib, nil) {
				return
			}
		}
	}
}

// next reads one TABLE_DUMP_V2 record, reusing buf for the body. Records of other
// MRT types are skipped.
func (s *Snapshot) next(buf []byte) (ts uint32, subtype uint16, body []byte, err error) {
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, 0, nil, fmt.Errorf("%w: truncated record header", ErrFormat)
			}
			return 0, 0, nil, err
		}
		ts = binary.BigEndian.Uint32(hdr[0:4])
		typ := binary.BigEndian.Uint16(hdr[4:6])
		subtype = binary.BigEndian.Uint16(hdr[6:8])
		n := binary.BigEndian.Uint32(hdr[8:12])
		if n > maxRecordLen {
			return 0, 0, nil, fmt.Errorf("%w: record length %d", ErrFormat, n)
		}
		if typ != typeTableDumpV2 {
			if _, err := s.r.Discard(int(n)); err != nil {
				return 0, 0, nil, fmt.Errorf("%w: truncated record", ErrFormat)
			}
			continue
		}
		if cap(buf) < int(n) {
			buf = make([]byte, n)
		}
		body = buf[:n]
		if _, err := io.ReadFull(s.r, body); err != nil {
			return 0, 0, nil, fmt.Errorf("%w: truncated record", ErrFormat)
		}
		return ts, subtype, body, nil
	}
}

// parsePeers decodes a PEER_INDEX_TABLE (RFC 6396 §4.3.1).
func parsePeers(b []byte) ([]Peer, error) {
	d := decoder{b: b}
	d.skip(4) // collector BGP ID
	d.skip(int(d.u16()))
	count := int(d.u16())
	peers := make([]Peer, 0, count)
	for range count {
		typ := d.u8()
		d.skip(4) // peer BGP ID
		var p Peer
		if typ&0x1 != 0 {
			p.Addr = netip.AddrFrom16([16]byte(d.bytes(16)))
		} else {
			p.Addr = netip.AddrFrom4([4]byte(d.bytes(4)))
		}
		if typ&0x2 != 0 {
			p.ASN = d.u32()
		} else {
			p.ASN = uint32(d.u16())
		}
		if d.err != nil {
			break
		}
		peers = append(peers, p)
	}
	if d.err != nil {
		return nil, fmt.Errorf("%w: peer table: %w", ErrFormat, d.err)
	}
	return peers, nil
}

// parseRIB decodes a RIB_IPV4/IPV6_UNICAST record (RFC 6396 §4.3.2) into rib,
// reusing its Routes slice.
func parseRIB(b []byte, ipv6, addPath bool, peerCount int, rib *RIB) error {
	d := decoder{b: b}
	d.skip(4) // sequence number
	bits := int(d.u8())
	maxBits := 32
	if ipv6 {
		maxBits = 128
	}
	if bits > maxBits {
		return fmt.Errorf("%w: prefix length %d", ErrFormat, bits)
	}
	raw := d.bytes((bits + 7) / 8)
	var addr netip.Addr
	if ipv6 {
		var a [16]byte
		copy(a[:], raw)
		addr = netip.AddrFrom16(a)
	} else {
		var a [4]byte
		copy(a[:], raw)
		addr = netip.AddrFrom4(a)
	}
	rib.Prefix = netip.PrefixFrom(addr, bits).Masked()

	count := int(d.u16())
	rib.Routes = rib.Routes[:0]
	for range count {
		idx := d.u16()
		d.skip(4) // originated time
		if addPath {
			d.skip(4) // path identifier
		}
		attrs := d.bytes(int(d.u16()))
		if d.err != nil {
			break
		}
		if int(idx) >= peerCount {
			return fmt.Errorf("%w: peer index %d of %d", ErrFormat, idx, peerCount)
		}
		origin, err := originASN(attrs)
		if err != nil {
			return err
		}
		rib.Routes = append(rib.Routes, Route{PeerIndex: idx, OriginASN: origin})
	}
	if d.err != nil {
		return fmt.Errorf("%w: RIB entry: %w", ErrFormat, d.err)
	}
	return nil
}

// originASN finds the AS_PATH attribute and returns its last AS. In TABLE_DUMP_V2
// AS numbers are always 4 bytes (RFC 6396 §4.3.4).
func originASN(attrs []byte) (uint32, error) {
	d := decoder{b: attrs}
	for d.err == nil && len(d.b) > 0 {
		flags := d.u8()
		typ := d.u8()
		var n int
		if flags&0x10 != 0 { // extended length
			n = int(d.u16())
		} else {
			n = int(d.u8())
		}
		val := d.bytes(n)
		if d.err != nil || typ != attrASPath {
			continue
		}
		var origin uint32
		p := decoder{b: val}
		for p.err == nil && len(p.b) > 0 {
			segType := p.u8()
			asns := int(p.u8())
			seg := p.bytes(4 * asns)
			if p.err != nil {
				break
			}
			switch {
			case segType == segASSequence && asns > 0:
				origin = binary.BigEndian.Uint32(seg[len(seg)-4:])
			case segType == segASSet:
				origin = 0 // aggregated: no single origin
			}
		}
		if p.err != nil {
			return 0, fmt.Errorf("%w: AS path: %w", ErrFormat, p.err)
		}
		return origin, nil
	}
	if d.err != nil {
		return 0, fmt.Errorf("%w: attributes: %w", ErrFormat, d.err)
	}
	return 0, nil
}

// decoder reads big-endian fields; after the first short read every call returns
// zero values and err is set, so callers check once at the end.
type decoder struct {
	b   []byte
	err error
}

var errShort = errors.New("unexpected end of data")

func (d *decoder) bytes(n int) []byte {
	if d.err != nil || n < 0 || n > len(d.b) {
		d.err = errShort
		return make([]byte, max(n, 0))
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}

func (d *decoder) skip(n int) { d.bytes(n) }
func (d *decoder) u8() uint8  { return d.bytes(1)[0] }
func (d *decoder) u16() uint16 {
	return binary.BigEndian.Uint16(d.bytes(2))
}
func (d *decoder) u32() uint32 { return binary.BigEndian.Uint32(d.bytes(4)) }
