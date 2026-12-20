package ingestor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	// maxMessageBytes bounds a single RIS Live message. Real messages are a few KB;
	// anything far larger is treated as hostile or broken and closes the connection.
	maxMessageBytes = 1 << 20
	// stableAfter is how long a connection must last before the backoff resets.
	stableAfter = time.Minute
)

var errStalled = errors.New("no message received within the stall timeout")

// Message is one RIS Live message, exactly as received.
type Message struct {
	Data       []byte
	ReceivedAt time.Time
}

// Handler processes a message. It is called sequentially from the read loop and
// must not block, otherwise RIS Live disconnects the client as too slow.
type Handler func(Message)

// subscription asks for the complete stream (no filters). socketOptions keeps the
// large base64 "raw" BGP field out and requests a ris_subscribe_ok confirmation.
var subscription = map[string]any{
	"type": "ris_subscribe",
	"data": map[string]any{
		"socketOptions": map[string]bool{"includeRaw": false, "acknowledge": true},
	},
}

// RISClient keeps a WebSocket connection to RIS Live open, reconnecting with
// backoff whenever it closes, fails or stalls.
type RISClient struct {
	url          string
	stallTimeout time.Duration
	backoff      backoff
	metrics      *Metrics
	log          *slog.Logger

	connected     atomic.Bool
	lastMessageAt time.Time // only touched by the Run goroutine
}

// NewRISClient creates a client for the configured RIS Live endpoint.
func NewRISClient(cfg Config, m *Metrics, log *slog.Logger) *RISClient {
	return &RISClient{
		url:          cfg.subscribeURL(),
		stallTimeout: cfg.StallTimeout,
		backoff:      backoff{Base: time.Second, Max: time.Minute},
		metrics:      m,
		log:          log,
	}
}

// Ready reports whether the client is currently connected; used as a readiness check.
func (c *RISClient) Ready(context.Context) error {
	if !c.connected.Load() {
		return errors.New("not connected to RIS Live")
	}
	return nil
}

// Run streams messages to handle until ctx is cancelled. Connection problems are
// retried forever, so Run only returns when ctx is done.
func (c *RISClient) Run(ctx context.Context, handle Handler) error {
	for attempt := 0; ; attempt++ {
		started := time.Now()
		err := c.session(ctx, handle)
		select {
		case <-ctx.Done(): // shutdown requested; the session ended because of it
			return nil
		default:
		}
		if time.Since(started) >= stableAfter {
			attempt = 0
		}
		wait := c.backoff.delay(attempt)
		c.metrics.Reconnects.Inc()
		c.log.Warn("RIS Live connection lost, reconnecting", "error", err, "retry_in", wait.String())

		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// session runs one connection from dial to failure.
func (c *RISClient) session(ctx context.Context, handle Handler) error {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, c.url, nil)
	cancel()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseNow() //nolint:errcheck // best-effort cleanup; the session is already over
	conn.SetReadLimit(maxMessageBytes)

	if err := wsjson.Write(ctx, conn, subscription); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}

	c.connected.Store(true)
	c.metrics.Connected.Set(1)
	defer func() {
		c.connected.Store(false)
		c.metrics.Connected.Set(0)
	}()
	c.log.Info("connected to RIS Live")

	first := true
	for {
		readCtx, cancel := context.WithTimeout(ctx, c.stallTimeout)
		typ, data, err := conn.Read(readCtx)
		cancel()
		if err != nil {
			switch {
			case ctx.Err() != nil:
				_ = conn.Close(websocket.StatusNormalClosure, "shutting down")
				return ctx.Err()
			case errors.Is(err, context.DeadlineExceeded):
				return errStalled
			default:
				return fmt.Errorf("read: %w", err)
			}
		}
		if typ != websocket.MessageText {
			continue
		}

		now := time.Now().UTC()
		if first && !c.lastMessageAt.IsZero() {
			c.metrics.ReconnectGap.Observe(now.Sub(c.lastMessageAt).Seconds())
		}
		first = false
		c.lastMessageAt = now
		handle(Message{Data: data, ReceivedAt: now})
	}
}
