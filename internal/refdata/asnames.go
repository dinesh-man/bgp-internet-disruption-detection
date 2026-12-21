package refdata

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var errInvalidASNames = errors.New("invalid AS names file")

// Network is an autonomous system (one independently operated network) with its
// registered name, organisation and country.
type Network struct {
	ASN     uint32
	Name    string // short handle, e.g. AIRTELBROADBAND-AS-AP
	Org     string // organisation, e.g. Bharti Airtel Ltd., Telemedia Services
	Country string // ISO 3166 code; empty when not published
}

// parseASNames parses RIPE NCC's asn.txt (https://ftp.ripe.net/ripe/asnames/asn.txt).
// Each line is "<asn> <name> - <organisation>, <country>", for example:
//
//	24560 AIRTELBROADBAND-AS-AP - Bharti Airtel Ltd., Telemedia Services, IN
//
// The organisation and country are optional in practice, so they are parsed
// leniently; the AS number must always be valid.
func parseASNames(r io.Reader) ([]Network, error) {
	var out []Network
	for line, err := range dataLines(r) {
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errInvalidASNames, err)
		}
		asnText, rest, _ := strings.Cut(line, " ")
		asn, err := strconv.ParseUint(asnText, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%w: bad AS number in %s", errInvalidASNames, quote(line))
		}
		out = append(out, parseNetwork(uint32(asn), rest))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no records", errInvalidASNames)
	}
	return out, nil
}

// parseNetwork splits "<name> - <organisation>, <country>" into its parts.
func parseNetwork(asn uint32, rest string) Network {
	// PostgreSQL text must be valid UTF-8 without NUL bytes.
	rest = strings.ReplaceAll(strings.ToValidUTF8(rest, "\uFFFD"), "\x00", "")
	rest = strings.TrimSpace(rest)

	n := Network{ASN: asn}
	if i := strings.LastIndex(rest, ", "); i >= 0 && isCountryCode(rest[i+2:]) {
		n.Country, rest = rest[i+2:], rest[:i]
	}
	if name, org, ok := strings.Cut(rest, " - "); ok {
		n.Name, n.Org = strings.TrimSpace(name), strings.TrimSpace(org)
	} else {
		n.Name = rest
	}
	return n
}
