package ingestor

import (
	"testing"
	"time"
)

func TestBackoffDelay(t *testing.T) {
	b := backoff{Base: time.Second, Max: time.Minute}
	tests := []struct {
		attempt  int
		min, max time.Duration
	}{
		{0, 500 * time.Millisecond, time.Second},
		{1, time.Second, 2 * time.Second},
		{3, 4 * time.Second, 8 * time.Second},
		{6, 30 * time.Second, time.Minute}, // 64s capped at 60s
		{100, 30 * time.Second, time.Minute},
	}
	for _, tt := range tests {
		for range 100 {
			if d := b.delay(tt.attempt); d < tt.min || d > tt.max {
				t.Fatalf("delay(%d) = %v, want within [%v, %v]", tt.attempt, d, tt.min, tt.max)
			}
		}
	}
}
