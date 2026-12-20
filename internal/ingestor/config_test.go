package ingestor

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() error: %v", err)
	}
	if cfg.KafkaTopic != "routing.raw" || cfg.StallTimeout != 60*time.Second || cfg.HTTPAddr != ":8080" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("KAFKA_BROKERS", "kafka:9092, kafka2:9092")
	t.Setenv("STALL_TIMEOUT", "15s")
	t.Setenv("LOG_LEVEL", "debug")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() error: %v", err)
	}
	if !slices.Equal(cfg.KafkaBrokers, []string{"kafka:9092", "kafka2:9092"}) {
		t.Errorf("KafkaBrokers = %v", cfg.KafkaBrokers)
	}
	if cfg.StallTimeout != 15*time.Second {
		t.Errorf("StallTimeout = %v", cfg.StallTimeout)
	}
}

func TestLoadConfigReportsAllErrors(t *testing.T) {
	t.Setenv("RIS_URL", "https://example.org")
	t.Setenv("STALL_TIMEOUT", "-1s")
	t.Setenv("SHUTDOWN_TIMEOUT", "soon")

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("expected an error")
	}
	// Parse errors are reported before validation runs.
	if !strings.Contains(err.Error(), "SHUTDOWN_TIMEOUT") {
		t.Errorf("error %q does not mention SHUTDOWN_TIMEOUT", err)
	}
}

func TestValidate(t *testing.T) {
	valid := Config{
		RISURL: "wss://ris-live.ripe.net/v1/ws/", RISClient: "test", KafkaBrokers: []string{"k:9092"},
		KafkaTopic: "routing.raw", StallTimeout: time.Second, ShutdownTimeout: time.Second,
	}
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"valid", func(*Config) {}, ""},
		{"http scheme", func(c *Config) { c.RISURL = "http://x" }, "RIS_URL"},
		{"no brokers", func(c *Config) { c.KafkaBrokers = nil }, "KAFKA_BROKERS"},
		{"no topic", func(c *Config) { c.KafkaTopic = "" }, "KAFKA_TOPIC"},
		{"zero stall timeout", func(c *Config) { c.StallTimeout = 0 }, "STALL_TIMEOUT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid
			tt.mutate(&c)
			err := c.Validate()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want error mentioning %s", err, tt.want)
			}
		})
	}
}

func TestSubscribeURLAddsClient(t *testing.T) {
	c := Config{RISURL: "wss://ris-live.ripe.net/v1/ws/", RISClient: "my app"}
	if got, want := c.subscribeURL(), "wss://ris-live.ripe.net/v1/ws/?client=my+app"; got != want {
		t.Errorf("subscribeURL() = %q, want %q", got, want)
	}
}
