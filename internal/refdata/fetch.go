package refdata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

var errTooLarge = errors.New("download exceeds the size limit")

// Fetcher streams a remote file to a consumer.
type Fetcher interface {
	// Fetch downloads url and passes the body to consume. It returns the server's
	// Last-Modified header, consume's error, or the transfer error.
	Fetch(ctx context.Context, url string, consume func(io.Reader) error) (lastModified string, err error)
}

// HTTPFetcher downloads over HTTPS with timeouts and a size limit.
type HTTPFetcher struct {
	client    *http.Client
	maxBytes  int64
	userAgent string
}

// NewHTTPFetcher returns a fetcher whose requests, including reading the body,
// must finish within timeout and may not exceed maxBytes.
func NewHTTPFetcher(timeout time.Duration, maxBytes int64, version string) *HTTPFetcher {
	return &HTTPFetcher{
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
				ForceAttemptHTTP2:     true,
			},
		},
		maxBytes:  maxBytes,
		userAgent: "bgp-internet-disruption-detection-refdata/" + version + " (+https://github.com/dinesh-man/bgp-internet-disruption-detection)",
	}
}

// Fetch implements Fetcher.
func (f *HTTPFetcher) Fetch(ctx context.Context, url string, consume func(io.Reader) error) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", f.userAgent)

	resp, err := f.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body; nothing to recover
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}

	// Read at most one byte beyond the limit so an oversized file is detected
	// rather than silently truncated.
	body := &io.LimitedReader{R: resp.Body, N: f.maxBytes + 1}
	if err := consume(body); err != nil {
		if body.N <= 0 {
			return "", fmt.Errorf("GET %s: %w", url, errTooLarge)
		}
		return "", err
	}
	if body.N <= 0 {
		return "", fmt.Errorf("GET %s: %w", url, errTooLarge)
	}
	return resp.Header.Get("Last-Modified"), nil
}
