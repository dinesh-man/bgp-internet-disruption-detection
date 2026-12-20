package ingestor

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestParseEnvelope(t *testing.T) {
	sample, err := os.ReadFile("testdata/ris_message.json")
	if err != nil {
		t.Fatal(err)
	}

	env, err := parseEnvelope(sample)
	if err != nil {
		t.Fatalf("parseEnvelope() error: %v", err)
	}
	if env.Kind != kindMessage || env.Data.Type != "UPDATE" {
		t.Errorf("kind/type = %q/%q", env.Kind, env.Data.Type)
	}
	if got, want := string(env.key()), "rrc13.ripe.net|195.208.208.147"; got != want {
		t.Errorf("key() = %q, want %q", got, want)
	}
	want := time.Date(2026, time.December, 20, 5, 49, 31, 510_000_000, time.UTC)
	if got := env.eventTime(); got.Sub(want).Abs() > time.Millisecond {
		t.Errorf("eventTime() = %v, want %v", got, want)
	}
}

func TestParseEnvelopeRejectsInvalid(t *testing.T) {
	tests := map[string]string{
		"not json":          `{"type":`,
		"missing host":      `{"type":"ris_message","data":{"peer":"192.0.2.1","timestamp":1}}`,
		"missing peer":      `{"type":"ris_message","data":{"host":"rrc00","timestamp":1}}`,
		"missing timestamp": `{"type":"ris_message","data":{"host":"rrc00","peer":"192.0.2.1"}}`,
	}
	for name, msg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parseEnvelope([]byte(msg)); !errors.Is(err, errInvalidMessage) {
				t.Fatalf("parseEnvelope() = %v, want errInvalidMessage", err)
			}
		})
	}
}

func TestParseEnvelopeOtherKinds(t *testing.T) {
	env, err := parseEnvelope([]byte(`{"type":"ris_error","data":{"message":"slow client"}}`))
	if err != nil {
		t.Fatalf("parseEnvelope() error: %v", err)
	}
	if env.Kind != kindError || env.Data.Message != "slow client" {
		t.Errorf("got %+v", env)
	}
}

func FuzzParseEnvelope(f *testing.F) {
	if sample, err := os.ReadFile("testdata/ris_message.json"); err == nil {
		f.Add(sample)
	}
	f.Add([]byte(`{"type":"ris_error","data":{"message":"x"}}`))
	f.Add([]byte(`{"type":"ris_message","data":{"host":"a","peer":"b","timestamp":1e308}}`))
	f.Add([]byte(`null`))

	f.Fuzz(func(_ *testing.T, msg []byte) {
		env, err := parseEnvelope(msg)
		if err == nil && env.Kind == kindMessage {
			_ = env.key()
			_ = env.eventTime()
		}
	})
}

func BenchmarkParseEnvelope(b *testing.B) {
	sample, err := os.ReadFile("testdata/ris_message.json")
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(sample)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseEnvelope(sample); err != nil {
			b.Fatal(err)
		}
	}
}
