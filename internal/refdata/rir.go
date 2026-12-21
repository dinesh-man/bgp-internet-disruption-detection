package refdata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var errInvalidDelegations = errors.New("invalid delegation file")

// AddressBlock is a delegated range of IP addresses and the country it is
// registered to.
type AddressBlock struct {
	Prefix      netip.Prefix
	Country     string
	Registry    string
	Status      string
	DelegatedOn time.Time // zero when the registry does not publish a date
}

// delegationFile is one parsed RIR "delegated-<rir>-extended" file.
type delegationFile struct {
	Registry string
	Serial   string
	Blocks   []AddressBlock
	// NoCountry counts delegated IP records published without a country code
	// (for example some exchange-point assignments); they cannot be attributed.
	NoCountry int
}

// parseDelegations parses an RIR statistics exchange file
// (https://www.nro.net/about/rirs/statistics/). It keeps IPv4 and IPv6 records that
// are allocated or assigned to a country and verifies the per-type record counts
// against the file's summary lines, which detects truncated downloads.
//
// Line formats:
//
//	header   version|registry|serial|records|startdate|enddate|UTCoffset
//	summary  registry|*|type|*|count|summary
//	record   registry|cc|type|start|value|date|status[|opaque-id[|extensions]]
func parseDelegations(r io.Reader) (delegationFile, error) {
	var (
		f       delegationFile
		header  bool
		counted = map[string]int{}
		summary = map[string]int{}
	)
	for line, err := range dataLines(r) {
		if err != nil {
			return delegationFile{}, fmt.Errorf("%w: %w", errInvalidDelegations, err)
		}
		fields := strings.Split(line, "|")
		switch {
		case !header:
			if len(fields) < 7 {
				return delegationFile{}, fmt.Errorf("%w: bad header %s", errInvalidDelegations, quote(line))
			}
			f.Registry, f.Serial, header = fields[1], fields[2], true
		case len(fields) >= 6 && fields[1] == "*" && fields[5] == "summary":
			n, err := strconv.Atoi(fields[4])
			if err != nil {
				return delegationFile{}, fmt.Errorf("%w: bad summary %s", errInvalidDelegations, quote(line))
			}
			summary[fields[2]] = n
		case len(fields) >= 7:
			counted[fields[2]]++
			blocks, err := parseRecord(fields)
			if errors.Is(err, errNoCountry) {
				f.NoCountry++
				continue
			}
			if err != nil {
				return delegationFile{}, fmt.Errorf("%w: %w in %s", errInvalidDelegations, err, quote(line))
			}
			f.Blocks = append(f.Blocks, blocks...)
		default:
			return delegationFile{}, fmt.Errorf("%w: unexpected line %s", errInvalidDelegations, quote(line))
		}
	}

	if !header {
		return delegationFile{}, fmt.Errorf("%w: empty file", errInvalidDelegations)
	}
	for _, typ := range []string{"ipv4", "ipv6"} {
		want, ok := summary[typ]
		if !ok {
			return delegationFile{}, fmt.Errorf("%w: no %s summary line", errInvalidDelegations, typ)
		}
		if counted[typ] != want {
			return delegationFile{}, fmt.Errorf("%w: %s summary says %d records, found %d (truncated download?)",
				errInvalidDelegations, typ, want, counted[typ])
		}
	}
	return f, nil
}

// errNoCountry marks a delegated IP record published without a country code.
var errNoCountry = errors.New("no country code")

// parseRecord converts one record into address blocks. Records for other resource
// types (asn) or not delegated (available, reserved) produce no blocks.
func parseRecord(fields []string) ([]AddressBlock, error) {
	registry, cc, typ, start, value, date, status := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
	if typ != "ipv4" && typ != "ipv6" {
		return nil, nil
	}
	if status != "allocated" && status != "assigned" {
		return nil, nil
	}
	if cc == "" {
		return nil, errNoCountry
	}
	if !isCountryCode(cc) {
		return nil, fmt.Errorf("invalid country code %q", cc)
	}

	prefixes, err := toPrefixes(typ, start, value)
	if err != nil {
		return nil, err
	}
	delegatedOn, _ := time.Parse("20060102", date) // zero when absent or "00000000"

	blocks := make([]AddressBlock, len(prefixes))
	for i, p := range prefixes {
		blocks[i] = AddressBlock{Prefix: p, Country: cc, Registry: registry, Status: status, DelegatedOn: delegatedOn}
	}
	return blocks, nil
}

// toPrefixes interprets a record's start and value. For IPv6 the value is a prefix
// length; for IPv4 it is an address count, which is not always a power of two.
func toPrefixes(typ, start, value string) ([]netip.Prefix, error) {
	addr, err := netip.ParseAddr(start)
	if err != nil {
		return nil, fmt.Errorf("invalid start address: %w", err)
	}
	if typ == "ipv6" {
		length, err := strconv.Atoi(value)
		if err != nil || !addr.Is6() || length < 0 || length > 128 {
			return nil, fmt.Errorf("invalid IPv6 prefix %s/%s", start, value)
		}
		p := netip.PrefixFrom(addr, length)
		if p.Masked() != p {
			return nil, fmt.Errorf("IPv6 prefix %s has host bits set", p)
		}
		return []netip.Prefix{p}, nil
	}

	count, err := strconv.ParseUint(value, 10, 64)
	if err != nil || !addr.Is4() {
		return nil, fmt.Errorf("invalid IPv4 range %s+%s", start, value)
	}
	return rangeToPrefixes(addr, count)
}

// rangeToPrefixes returns the smallest set of CIDR prefixes that exactly covers
// count IPv4 addresses starting at start. For example 10.0.0.0 with 768 addresses
// becomes 10.0.0.0/23 and 10.0.2.0/24.
func rangeToPrefixes(start netip.Addr, count uint64) ([]netip.Prefix, error) {
	a4 := start.As4()
	first := uint64(binary.BigEndian.Uint32(a4[:]))
	end := first + count // exclusive
	if count == 0 || end > 1<<32 {
		return nil, fmt.Errorf("IPv4 range %s+%d is empty or exceeds the address space", start, count)
	}

	var out []netip.Prefix
	for cur := first; cur < end; {
		// Largest block aligned at cur that still fits in the remaining range.
		size := uint64(1) << 32
		if cur != 0 {
			size = cur & -cur
		}
		for size > end-cur {
			size >>= 1
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(cur)) //nolint:gosec // cur < 2^32 by construction
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32-bits.TrailingZeros64(size)))
		cur += size
	}
	return out, nil
}

// isCountryCode reports whether s is a two-letter upper-case ISO 3166 code.
func isCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}
