package ingestor

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
)

// fakeRIS starts a WebSocket server that runs session for every connection and
// returns its ws:// URL. n counts connections.
func fakeRIS(t *testing.T, session func(ctx context.Context, conn *websocket.Conn, n int32)) string {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow() //nolint:errcheck
		session(r.Context(), conn, conns.Add(1))
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

func newTestClient(url string, stall time.Duration) *RISClient {
	return &RISClient{
		url:          url,
		stallTimeout: stall,
		backoff:      backoff{Base: 10 * time.Millisecond, Max: 20 * time.Millisecond},
		metrics:      NewMetrics(prometheus.NewRegistry()),
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// runClient runs c until want messages arrive or the test times out, then stops it.
func runClient(t *testing.T, c *RISClient, want int) []Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	got := make(chan Message, want)
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, func(m Message) { got <- m }) }()

	var msgs []Message
	for len(msgs) < want {
		select {
		case m := <-got:
			msgs = append(msgs, m)
		case <-ctx.Done():
			t.Fatalf("received %d of %d messages before timeout", len(msgs), want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() = %v, want nil after cancellation", err)
	}
	return msgs
}

func readSubscription(ctx context.Context, conn *websocket.Conn) (map[string]any, error) {
	_, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	var sub map[string]any
	return sub, json.Unmarshal(data, &sub)
}

func TestRISClientSubscribesAndDelivers(t *testing.T) {
	subscribed := make(chan map[string]any, 1)
	url := fakeRIS(t, func(ctx context.Context, conn *websocket.Conn, _ int32) {
		sub, err := readSubscription(ctx, conn)
		if err != nil {
			return
		}
		subscribed <- sub
		for _, m := range []string{`{"type":"ris_message","n":1}`, `{"type":"ris_message","n":2}`} {
			if conn.Write(ctx, websocket.MessageText, []byte(m)) != nil {
				return
			}
		}
		<-ctx.Done()
	})

	msgs := runClient(t, newTestClient(url, time.Second), 2)

	if string(msgs[1].Data) != `{"type":"ris_message","n":2}` || msgs[0].ReceivedAt.IsZero() {
		t.Errorf("unexpected messages: %+v", msgs)
	}
	sub := <-subscribed
	opts := sub["data"].(map[string]any)["socketOptions"].(map[string]any)
	if sub["type"] != "ris_subscribe" || opts["includeRaw"] != false || opts["acknowledge"] != true {
		t.Errorf("unexpected subscription: %v", sub)
	}
}

func TestRISClientReconnectsAfterServerCloses(t *testing.T) {
	url := fakeRIS(t, func(ctx context.Context, conn *websocket.Conn, n int32) {
		if _, err := readSubscription(ctx, conn); err != nil {
			return
		}
		_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ris_message"}`))
		if n == 1 {
			_ = conn.Close(websocket.StatusGoingAway, "restart")
			return
		}
		<-ctx.Done()
	})

	c := newTestClient(url, time.Second)
	runClient(t, c, 2)

	if got := testutil.ToFloat64(c.metrics.Reconnects); got != 1 {
		t.Errorf("reconnects = %v, want 1", got)
	}
	var gap dto.Metric
	if err := c.metrics.ReconnectGap.Write(&gap); err != nil {
		t.Fatal(err)
	}
	if got := gap.GetHistogram().GetSampleCount(); got != 1 {
		t.Errorf("reconnect gap observations = %d, want 1", got)
	}
}

func TestRISClientReconnectsWhenStalled(t *testing.T) {
	url := fakeRIS(t, func(ctx context.Context, conn *websocket.Conn, n int32) {
		if _, err := readSubscription(ctx, conn); err != nil {
			return
		}
		if n > 1 { // the first connection stays silent
			_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ris_message"}`))
		}
		<-ctx.Done()
	})

	c := newTestClient(url, 50*time.Millisecond)
	runClient(t, c, 1)

	if got := testutil.ToFloat64(c.metrics.Reconnects); got < 1 {
		t.Errorf("reconnects = %v, want at least 1 after a stall", got)
	}
}

func TestRISClientReadiness(t *testing.T) {
	connected := make(chan struct{})
	url := fakeRIS(t, func(ctx context.Context, conn *websocket.Conn, _ int32) {
		if _, err := readSubscription(ctx, conn); err != nil {
			return
		}
		close(connected)
		<-ctx.Done()
	})
	c := newTestClient(url, time.Second)
	if c.Ready(context.Background()) == nil {
		t.Fatal("Ready() = nil before connecting")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, func(Message) {}) }()
	<-connected
	deadline := time.Now().Add(time.Second)
	for c.Ready(ctx) != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := c.Ready(ctx); err != nil {
		t.Errorf("Ready() = %v while connected", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() = %v, want nil after cancellation", err)
	}
	if c.Ready(context.Background()) == nil {
		t.Error("Ready() = nil after shutdown")
	}
}
