package validate

import (
	"strings"
	"testing"
	"time"
)

var ref = time.Date(2011, 1, 27, 22, 28, 0, 0, time.UTC)

func TestCheck(t *testing.T) {
	incidents := []Incident{
		{ID: "a", Kind: "visibility_loss", ASN: 8452, StartedAt: ref.Add(3 * time.Minute), Peak: 80, EvidenceHash: "h1"},
		{ID: "b", Kind: "country_visibility_loss", Country: "EG", StartedAt: ref.Add(2 * time.Hour), Peak: 900, Networks: 5},
		{ID: "c", Kind: "possible_hijack", ASN: 36561, NewOrigin: 17557, StartedAt: ref, Peak: 1, prefixes: []string{"208.65.153.0/24"}},
	}
	e := Event{Expect: []Expectation{
		{Title: "Telecom Egypt", Kind: "visibility_loss", ASN: 8452, Reference: ref, MaxDelay: Duration(30 * time.Minute), MinPrefixes: 50},
		{Title: "Egypt", Kind: "country_visibility_loss", Country: "EG", Reference: ref, MaxDelay: Duration(30 * time.Minute), MinNetworks: 3},
		{Title: "YouTube", Kind: "possible_hijack", ASN: 36561, NewOrigin: 17557, Reference: ref, MaxDelay: Duration(10 * time.Minute),
			MustIncludePfx: "208.65.153.0/24"},
		{Title: "absent", Kind: "visibility_loss", ASN: 1, Reference: ref, MaxDelay: Duration(time.Hour)},
	}}
	got := Check(e, incidents)
	if !got[0].Passed || got[0].DelaySec != 180 {
		t.Errorf("Telecom Egypt: %+v", got[0])
	}
	if got[1].Passed || !strings.Contains(got[1].Detail, "2h0m0s from the reference") {
		t.Errorf("an incident outside the allowed delay must fail with an explanation: %+v", got[1])
	}
	if !got[2].Passed {
		t.Errorf("YouTube: %+v", got[2])
	}
	if got[3].Passed || got[3].Detail != "no matching incident" {
		t.Errorf("absent: %+v", got[3])
	}
}

func TestReproducible(t *testing.T) {
	run1 := []Incident{{ID: "a", EvidenceHash: "h1"}, {ID: "b", EvidenceHash: "h2"}}
	if ok, msg := Reproducible(run1, []Incident{{ID: "b", EvidenceHash: "h2"}, {ID: "a", EvidenceHash: "h1"}}); !ok {
		t.Fatalf("identical runs reported different: %s", msg)
	}
	ok, msg := Reproducible(run1, []Incident{{ID: "a", EvidenceHash: "hX"}, {ID: "c", EvidenceHash: "h3"}})
	if ok || !strings.Contains(msg, "different evidence: a") || !strings.Contains(msg, "missing in this run: b") || !strings.Contains(msg, "new in this run: c") {
		t.Fatalf("differences not reported: %v %s", ok, msg)
	}
}
