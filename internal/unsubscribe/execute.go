package unsubscribe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hermex/internal/ssrfguard"
)

const (
	// DefaultHTTPTimeoutSec is the default timeout for an RFC 8058 POST request.
	DefaultHTTPTimeoutSec = 10
	maxResponseDrainBytes = 4096
)

// OneClickPost sends an RFC 8058 one-click unsubscribe POST without cookies,
// Authorization, Referer, or redirect following. It enforces ssrfguard unless
// allowInternal is explicitly enabled by operator policy or a loopback test.
func OneClickPost(ctx context.Context, client *http.Client, targetURL string, allowInternal bool) (int, error) {
	if err := ssrfguard.ValidateURL(targetURL, allowInternal); err != nil {
		return 0, fmt.Errorf("unsubscribe: invalid target URL: %w", err)
	}
	httpClient := client
	if httpClient == nil {
		httpClient = ssrfguard.Client(allowInternal)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(oneClickPostValue))
	if err != nil {
		return 0, fmt.Errorf("unsubscribe: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Del("Cookie")
	req.Header.Del("Authorization")
	req.Header.Del("Referer")
	req.Header.Set("User-Agent", "hermEX-OneClick-Unsubscribe/1.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("unsubscribe: POST failed: %w", err)
	}
	return finishOneClickResponse(resp)
}

// NewClient returns an SSRF-guarded HTTP client configured with timeoutSec.
func NewClient(timeoutSec int, allowInternal bool) *http.Client {
	c := ssrfguard.Client(allowInternal)
	if timeoutSec > 0 {
		c.Timeout = time.Duration(timeoutSec) * time.Second
	}
	return c
}

func finishOneClickResponse(resp *http.Response) (int, error) {
	drainErr := drainAndClose(resp.Body)
	if drainErr != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, drainErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("unsubscribe: remote returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func drainAndClose(body io.ReadCloser) error {
	if body == nil {
		return errors.New("unsubscribe: nil response body")
	}
	_, copyErr := io.Copy(io.Discard, io.LimitReader(body, maxResponseDrainBytes))
	closeErr := body.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
