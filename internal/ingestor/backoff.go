package ingestor

import (
	"math/rand/v2"
	"time"
)

// backoff computes reconnect delays: exponential growth from Base up to Max, with
// "equal jitter" (half fixed, half random) so many clients reconnecting after the
// same outage do not retry in lockstep, while never retrying immediately.
type backoff struct {
	Base time.Duration
	Max  time.Duration
}

// delay returns the wait before reconnect attempt n (0-based).
func (b backoff) delay(n int) time.Duration {
	ceiling := b.Max
	if n < 32 { // avoid overflowing the shift
		if d := b.Base << n; d > 0 && d < b.Max {
			ceiling = d
		}
	}
	half := ceiling / 2
	return half + rand.N(half+1) //nolint:gosec // jitter does not need a cryptographic source
}
