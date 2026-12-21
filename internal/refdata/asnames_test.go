package refdata

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseASNames(t *testing.T) {
	input := strings.Join([]string{
		"24560 AIRTELBROADBAND-AS-AP - Bharti Airtel Ltd., Telemedia Services, IN",
		"15169 GOOGLE - Google LLC, US",
		"64500 EXAMPLE-NET",               // no organisation or country
		"64501 SOME-NET - Example, Inc.",  // no country
		"64502 BAD-\xff-NET - Broken, DE", // invalid UTF-8 is replaced
		"",
	}, "\n")

	got, err := parseASNames(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseASNames() error: %v", err)
	}
	want := []Network{
		{ASN: 24560, Name: "AIRTELBROADBAND-AS-AP", Org: "Bharti Airtel Ltd., Telemedia Services", Country: "IN"},
		{ASN: 15169, Name: "GOOGLE", Org: "Google LLC", Country: "US"},
		{ASN: 64500, Name: "EXAMPLE-NET"},
		{ASN: 64501, Name: "SOME-NET", Org: "Example, Inc."},
		{ASN: 64502, Name: "BAD-\uFFFD-NET", Org: "Broken", Country: "DE"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d networks, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("network %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseASNamesRejectsInvalid(t *testing.T) {
	for name, input := range map[string]string{
		"empty":         "",
		"not a number":  "AS1 NAME - Org, US\n",
		"out of range":  "4294967296 NAME - Org, US\n",
		"negative":      "-1 NAME - Org, US\n",
		"line too long": "1 " + strings.Repeat("x", maxLineBytes+1) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseASNames(strings.NewReader(input)); !errors.Is(err, errInvalidASNames) {
				t.Fatalf("parseASNames() = %v, want errInvalidASNames", err)
			}
		})
	}
}

func FuzzParseASNames(f *testing.F) {
	f.Add([]byte("24560 AIRTELBROADBAND-AS-AP - Bharti Airtel Ltd., Telemedia Services, IN\n"))
	f.Add([]byte("1 X - , US\n2 \x00\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		nets, err := parseASNames(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		for _, n := range nets {
			for _, s := range []string{n.Name, n.Org, n.Country} {
				if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
					t.Fatalf("network %d has text PostgreSQL would reject: %q", n.ASN, s)
				}
			}
		}
	})
}
