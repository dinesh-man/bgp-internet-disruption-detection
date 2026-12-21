package refdata

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseDelegations(t *testing.T) {
	data, err := os.ReadFile("testdata/delegated-sample.txt")
	if err != nil {
		t.Fatal(err)
	}

	f, err := parseDelegations(strings.NewReader(string(data)))
	if err != nil {
		t.Fatalf("parseDelegations() error: %v", err)
	}
	if f.Registry != "apnic" || f.Serial != "20261220" {
		t.Errorf("registry/serial = %q/%q", f.Registry, f.Serial)
	}
	if f.NoCountry != 1 {
		t.Errorf("NoCountry = %d, want 1 (assigned record without a country code is skipped)", f.NoCountry)
	}

	want := []AddressBlock{
		{Prefix: netip.MustParsePrefix("1.6.0.0/15"), Country: "IN", Registry: "apnic", Status: "allocated",
			DelegatedOn: time.Date(2011, 3, 31, 0, 0, 0, 0, time.UTC)},
		// 768 addresses are not a power of two: split into a /23 and a /24.
		{Prefix: netip.MustParsePrefix("203.0.112.0/23"), Country: "IN", Registry: "apnic", Status: "assigned",
			DelegatedOn: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)},
		{Prefix: netip.MustParsePrefix("203.0.114.0/24"), Country: "IN", Registry: "apnic", Status: "assigned",
			DelegatedOn: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Country: "AU", Registry: "apnic", Status: "allocated"},
	}
	if len(f.Blocks) != len(want) {
		t.Fatalf("got %d blocks, want %d: %+v", len(f.Blocks), len(want), f.Blocks)
	}
	for i := range want {
		if f.Blocks[i] != want[i] {
			t.Errorf("block %d = %+v, want %+v", i, f.Blocks[i], want[i])
		}
	}
}

func TestParseDelegationsRejectsInvalidFiles(t *testing.T) {
	sample, err := os.ReadFile("testdata/delegated-sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	full := string(sample)
	lines := strings.Split(strings.TrimSpace(full), "\n")

	tests := map[string]string{
		"empty":             "",
		"bad header":        "2.3|apnic\n",
		"truncated":         strings.Join(lines[:len(lines)-3], "\n"),
		"missing summary":   strings.Replace(full, "apnic|*|ipv6|*|3|summary\n", "", 1),
		"bad country code":  strings.Replace(full, "|IN|ipv4|1.6.0.0", "|in|ipv4|1.6.0.0", 1),
		"bad address":       strings.Replace(full, "1.6.0.0", "1.6.0.999", 1),
		"range overflow":    strings.Replace(full, "1.6.0.0|131072", "255.255.255.0|512", 1),
		"ipv6 host bits":    strings.Replace(full, "2001:db8::|32", "2001:db8::1|32", 1),
		"unexpected format": full + "garbage\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDelegations(strings.NewReader(input)); !errors.Is(err, errInvalidDelegations) {
				t.Fatalf("parseDelegations() = %v, want errInvalidDelegations", err)
			}
		})
	}
}

func TestRangeToPrefixes(t *testing.T) {
	tests := []struct {
		start string
		count uint64
		want  []string
	}{
		{"10.0.0.0", 256, []string{"10.0.0.0/24"}},
		{"10.0.0.0", 768, []string{"10.0.0.0/23", "10.0.2.0/24"}},
		{"10.0.1.0", 512, []string{"10.0.1.0/24", "10.0.2.0/24"}}, // unaligned start
		{"10.0.0.0", 1, []string{"10.0.0.0/32"}},
		{"0.0.0.0", 1 << 32, []string{"0.0.0.0/0"}},
	}
	for _, tt := range tests {
		got, err := rangeToPrefixes(netip.MustParseAddr(tt.start), tt.count)
		if err != nil {
			t.Fatalf("rangeToPrefixes(%s, %d) error: %v", tt.start, tt.count, err)
		}
		if len(got) != len(tt.want) {
			t.Fatalf("rangeToPrefixes(%s, %d) = %v, want %v", tt.start, tt.count, got, tt.want)
		}
		for i := range got {
			if got[i].String() != tt.want[i] {
				t.Errorf("rangeToPrefixes(%s, %d)[%d] = %s, want %s", tt.start, tt.count, i, got[i], tt.want[i])
			}
		}
	}
}

// TestRangeToPrefixesCoversExactly checks random ranges: the prefixes must be
// contiguous, aligned, non-overlapping and cover exactly the requested addresses.
func TestRangeToPrefixesCoversExactly(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test data
	for range 2000 {
		first := uint64(r.Uint32())
		count := 1 + r.Uint64N(min(1<<24, (1<<32)-first))
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(first)) //nolint:gosec // first < 2^32

		prefixes, err := rangeToPrefixes(netip.AddrFrom4(b), count)
		if err != nil {
			t.Fatal(err)
		}
		next := first
		for _, p := range prefixes {
			a := p.Addr().As4()
			start := uint64(binary.BigEndian.Uint32(a[:]))
			size := uint64(1) << (32 - p.Bits())
			if start != next || start%size != 0 || p.Masked() != p {
				t.Fatalf("range %d+%d: prefix %s is not contiguous or aligned", first, count, p)
			}
			next += size
		}
		if next != first+count {
			t.Fatalf("range %d+%d: prefixes cover up to %d", first, count, next)
		}
	}
}

func FuzzParseDelegations(f *testing.F) {
	if sample, err := os.ReadFile("testdata/delegated-sample.txt"); err == nil {
		f.Add(sample)
	}
	f.Add([]byte("2|x|1|1|1|1|0\nx|*|ipv4|*|1|summary\nx|*|ipv6|*|0|summary\nx|US|ipv4|0.0.0.0|4294967296|20200101|allocated\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := parseDelegations(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		for _, b := range file.Blocks {
			if !b.Prefix.IsValid() || b.Prefix.Masked() != b.Prefix || !isCountryCode(b.Country) {
				t.Fatalf("invalid block accepted: %+v", b)
			}
		}
	})
}
