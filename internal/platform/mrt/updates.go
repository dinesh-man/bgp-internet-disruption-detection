package mrt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// BGP4MP record types and subtypes (RFC 6396 §4.4, RFC 8050 §3).
const (
	typeBGP4MP   = 16
	typeBGP4MPET = 17 // same, with a microsecond timestamp field

	subStateChange       = 0
	subMessage           = 1
	subMessageAS4        = 4
	subStateChangeAS4    = 5
	subMessageAddPath    = 8
	subMessageAS4AddPath = 9

	bgpUpdate = 2

	attrNextHop  = 3
	attrMPReach  = 14
	attrMPUnreac = 15
	attrAS4Path  = 17

	afiIPv4      = 1
	afiIPv6      = 2
	safiUnicast  = 1
	asTrans      = 23456
	stateEstabl  = 6
	maxPrefixLen = 128
)

// Update is one entry of an update file: a BGP UPDATE received from a peer, or a
// change of the peer session's state.
type Update struct {
	Time     time.Time
	PeerAddr netip.Addr
	PeerASN  uint32

	// State changes (StateChange true): BGP finite-state-machine states, where 6
	// is Established.
	StateChange bool
	OldState    uint16
	NewState    uint16

	// UPDATE contents. Path is the AS path with AS sets flattened; Origin is its
	// last AS, or 0 when the path ends in a set or is empty.
	Path      []uint32
	Origin    uint32
	Announced []Announcement
	Withdrawn []netip.Prefix
}

// Announcement is a group of prefixes announced with one next hop.
type Announcement struct {
	NextHop  netip.Addr
	Prefixes []netip.Prefix
}

// Established reports whether a state change brought the session up.
func (u Update) Established() bool { return u.NewState == stateEstabl }

// UpdateReader reads update files ("updates.YYYYMMDD.HHMM.gz", decompressed).
type UpdateReader struct {
	r       *bufio.Reader
	buf     []byte
	skipped int
}

// Skipped returns how many malformed BGP messages were skipped. The archive
// records what peers sent, including invalid messages that routers discard or
// treat as withdrawals (RFC 7606) — for example an attribute whose length runs
// past the end of the message — so one of them must not stop reading a file.
func (u *UpdateReader) Skipped() int { return u.skipped }

// NewUpdateReader returns a reader over an uncompressed update file.
func NewUpdateReader(r io.Reader) *UpdateReader {
	return &UpdateReader{r: bufio.NewReaderSize(r, 1<<20)}
}

// Next returns the next UPDATE or state change, skipping other records (OPEN,
// KEEPALIVE, NOTIFICATION, locally generated messages, other MRT types) and
// malformed BGP messages (see Skipped). It returns io.EOF at the end, and
// ErrFormat if the file itself is damaged. The returned Update owns its slices.
func (u *UpdateReader) Next() (Update, error) {
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(u.r, hdr[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return Update{}, fmt.Errorf("%w: truncated record header", ErrFormat)
			}
			return Update{}, err
		}
		ts := binary.BigEndian.Uint32(hdr[0:4])
		typ := binary.BigEndian.Uint16(hdr[4:6])
		sub := binary.BigEndian.Uint16(hdr[6:8])
		n := binary.BigEndian.Uint32(hdr[8:12])
		if n > maxRecordLen {
			return Update{}, fmt.Errorf("%w: record length %d", ErrFormat, n)
		}
		if cap(u.buf) < int(n) {
			u.buf = make([]byte, n)
		}
		body := u.buf[:n]
		if _, err := io.ReadFull(u.r, body); err != nil {
			return Update{}, fmt.Errorf("%w: truncated record", ErrFormat)
		}
		if typ != typeBGP4MP && typ != typeBGP4MPET {
			continue
		}
		t := time.Unix(int64(ts), 0).UTC()
		if typ == typeBGP4MPET {
			if len(body) < 4 {
				return Update{}, fmt.Errorf("%w: short BGP4MP_ET record", ErrFormat)
			}
			t = t.Add(time.Duration(binary.BigEndian.Uint32(body[:4])) * time.Microsecond)
			body = body[4:]
		}
		up, ok, err := parseBGP4MP(sub, body)
		if err != nil {
			u.skipped++ // the record's framing is intact, so the next record can be read
			continue
		}
		if ok {
			up.Time = t
			return up, nil
		}
	}
}

// parseBGP4MP decodes one BGP4MP record. ok is false for records that carry no
// route information.
func parseBGP4MP(sub uint16, b []byte) (Update, bool, error) {
	var as4, addPath, state bool
	switch sub {
	case subStateChange:
		state = true
	case subStateChangeAS4:
		state, as4 = true, true
	case subMessage:
	case subMessageAS4:
		as4 = true
	case subMessageAddPath:
		addPath = true
	case subMessageAS4AddPath:
		as4, addPath = true, true
	default:
		return Update{}, false, nil // locally generated messages and unknown subtypes
	}
	d := decoder{b: b}
	var u Update
	if as4 {
		u.PeerASN = d.u32()
		d.skip(4) // local AS
	} else {
		u.PeerASN = uint32(d.u16())
		d.skip(2)
	}
	d.skip(2) // interface index
	afi := d.u16()
	switch afi {
	case afiIPv4:
		u.PeerAddr = netip.AddrFrom4([4]byte(d.bytes(4)))
		d.skip(4)
	case afiIPv6:
		u.PeerAddr = netip.AddrFrom16([16]byte(d.bytes(16)))
		d.skip(16)
	default:
		if d.err == nil {
			return Update{}, false, fmt.Errorf("%w: BGP4MP address family %d", ErrFormat, afi)
		}
	}
	if state {
		u.StateChange = true
		u.OldState, u.NewState = d.u16(), d.u16()
		if d.err != nil {
			return Update{}, false, fmt.Errorf("%w: state change: %w", ErrFormat, d.err)
		}
		return u, true, nil
	}
	d.skip(16) // marker
	length := int(d.u16())
	msgType := d.u8()
	if d.err != nil {
		return Update{}, false, fmt.Errorf("%w: BGP header: %w", ErrFormat, d.err)
	}
	if msgType != bgpUpdate {
		return Update{}, false, nil
	}
	if length < 19 || length-19 > len(d.b) {
		return Update{}, false, fmt.Errorf("%w: BGP message length %d", ErrFormat, length)
	}
	if err := parseUpdate(d.b[:length-19], as4, addPath, &u); err != nil {
		return Update{}, false, err
	}
	return u, true, nil
}

// parseUpdate decodes a BGP UPDATE message body (RFC 4271 §4.3), including
// MP_REACH/MP_UNREACH for IPv6 (RFC 4760) and AS4_PATH for 2-byte sessions
// (RFC 6793). Only unicast routes are kept.
func parseUpdate(b []byte, as4, addPath bool, u *Update) error {
	d := decoder{b: b}
	withdrawn := d.bytes(int(d.u16()))
	attrs := d.bytes(int(d.u16()))
	nlri := d.b
	if d.err != nil {
		return fmt.Errorf("%w: UPDATE: %w", ErrFormat, d.err)
	}
	var err error
	if u.Withdrawn, err = parsePrefixes(withdrawn, false, addPath, u.Withdrawn); err != nil {
		return err
	}
	var v4NextHop netip.Addr
	var asPath, as4Path []uint32
	var setAtEnd, as4SetAtEnd bool
	a := decoder{b: attrs}
	for a.err == nil && len(a.b) > 0 {
		flags := a.u8()
		typ := a.u8()
		var n int
		if flags&0x10 != 0 {
			n = int(a.u16())
		} else {
			n = int(a.u8())
		}
		val := a.bytes(n)
		if a.err != nil {
			break
		}
		switch typ {
		case attrASPath:
			if asPath, setAtEnd, err = parsePath(val, as4); err != nil {
				return err
			}
		case attrAS4Path:
			if as4Path, as4SetAtEnd, err = parsePath(val, true); err != nil {
				return err
			}
		case attrNextHop:
			if len(val) == 4 {
				v4NextHop = netip.AddrFrom4([4]byte(val))
			}
		case attrMPReach:
			if err := parseMPReach(val, addPath, u); err != nil {
				return err
			}
		case attrMPUnreac:
			if err := parseMPUnreach(val, addPath, u); err != nil {
				return err
			}
		}
	}
	if a.err != nil {
		return fmt.Errorf("%w: path attributes: %w", ErrFormat, a.err)
	}
	// A 2-byte session shows 4-byte AS numbers as AS_TRANS; AS4_PATH carries the
	// real trailing part of the path (RFC 6793 §4.2.3).
	if !as4 && len(as4Path) > 0 && len(as4Path) <= len(asPath) {
		asPath = append(asPath[:len(asPath)-len(as4Path)], as4Path...)
		setAtEnd = as4SetAtEnd
	}
	u.Path = asPath
	if len(asPath) > 0 && !setAtEnd {
		u.Origin = asPath[len(asPath)-1]
	}
	v4, err := parsePrefixes(nlri, false, addPath, nil)
	if err != nil {
		return err
	}
	if len(v4) > 0 {
		u.Announced = append(u.Announced, Announcement{NextHop: v4NextHop, Prefixes: v4})
	}
	return nil
}

// parsePath flattens an AS_PATH or AS4_PATH and reports whether it ends in an AS set.
func parsePath(b []byte, as4 bool) ([]uint32, bool, error) {
	size := 2
	if as4 {
		size = 4
	}
	var path []uint32
	setAtEnd := false
	d := decoder{b: b}
	for d.err == nil && len(d.b) > 0 {
		segType := d.u8()
		count := int(d.u8())
		seg := d.bytes(size * count)
		if d.err != nil {
			break
		}
		for i := range count {
			if as4 {
				path = append(path, binary.BigEndian.Uint32(seg[4*i:]))
			} else {
				path = append(path, uint32(binary.BigEndian.Uint16(seg[2*i:])))
			}
		}
		setAtEnd = segType == segASSet
	}
	if d.err != nil {
		return nil, false, fmt.Errorf("%w: AS path: %w", ErrFormat, d.err)
	}
	return path, setAtEnd, nil
}

func parseMPReach(b []byte, addPath bool, u *Update) error {
	d := decoder{b: b}
	afi, safi := d.u16(), d.u8()
	nh := d.bytes(int(d.u8()))
	d.skip(1) // reserved
	if d.err != nil {
		return fmt.Errorf("%w: MP_REACH_NLRI: %w", ErrFormat, d.err)
	}
	if safi != safiUnicast || (afi != afiIPv4 && afi != afiIPv6) {
		return nil
	}
	var nextHop netip.Addr
	switch {
	case afi == afiIPv6 && len(nh) >= 16: // global address, optionally followed by link-local
		nextHop = netip.AddrFrom16([16]byte(nh[:16]))
	case afi == afiIPv4 && len(nh) >= 4:
		nextHop = netip.AddrFrom4([4]byte(nh[:4]))
	}
	prefixes, err := parsePrefixes(d.b, afi == afiIPv6, addPath, nil)
	if err != nil {
		return err
	}
	if len(prefixes) > 0 {
		u.Announced = append(u.Announced, Announcement{NextHop: nextHop, Prefixes: prefixes})
	}
	return nil
}

func parseMPUnreach(b []byte, addPath bool, u *Update) error {
	d := decoder{b: b}
	afi, safi := d.u16(), d.u8()
	if d.err != nil {
		return fmt.Errorf("%w: MP_UNREACH_NLRI: %w", ErrFormat, d.err)
	}
	if safi != safiUnicast || (afi != afiIPv4 && afi != afiIPv6) {
		return nil
	}
	var err error
	u.Withdrawn, err = parsePrefixes(d.b, afi == afiIPv6, addPath, u.Withdrawn)
	return err
}

// parsePrefixes decodes NLRI: a length in bits followed by the minimum number of
// bytes, each optionally preceded by a 4-byte ADD-PATH path identifier.
func parsePrefixes(b []byte, ipv6, addPath bool, out []netip.Prefix) ([]netip.Prefix, error) {
	maxBits := 32
	if ipv6 {
		maxBits = maxPrefixLen
	}
	d := decoder{b: b}
	for d.err == nil && len(d.b) > 0 {
		if addPath {
			d.skip(4)
		}
		bits := int(d.u8())
		if bits > maxBits {
			return nil, fmt.Errorf("%w: prefix length %d", ErrFormat, bits)
		}
		raw := d.bytes((bits + 7) / 8)
		if d.err != nil {
			break
		}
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
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}
	if d.err != nil {
		return nil, fmt.Errorf("%w: NLRI: %w", ErrFormat, d.err)
	}
	return out, nil
}
