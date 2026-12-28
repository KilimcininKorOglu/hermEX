package rss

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

const maxRedirects = 3

// FetchOptions configures one SSRF-guarded feed fetch.
type FetchOptions struct {
	AllowInternal bool
	Timeout       time.Duration
	MaxBytes      int64
	ETag          string
	LastModified  string
	Client        *http.Client
}

// FetchResult holds the outcome of one conditional GET request.
type FetchResult struct {
	NotModified  bool
	ETag         string
	LastModified string
	Feed         Feed
}

// Fetch downloads and parses an RSS/Atom feed while enforcing ssrfguard on the
// initial URL, every redirect hop, and every resolved DNS address.
func Fetch(ctx context.Context, feedURL string, opt FetchOptions) (res FetchResult, err error) {
	if err := ssrfguard.ValidateURL(feedURL, opt.AllowInternal); err != nil {
		return FetchResult{}, err
	}
	if opt.Timeout <= 0 {
		opt.Timeout = ssrfguard.PostTimeout
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 5 * 1024 * 1024
	}
	client := opt.Client
	if client == nil {
		client = newGuardedClient(opt.AllowInternal, opt.Timeout)
	}
	req, err := buildFetchRequest(ctx, feedURL, opt.ETag, opt.LastModified)
	if err != nil {
		return FetchResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, err
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			err = errors.Join(err, cErr)
		}
	}()
	return decodeFetchResponse(resp, opt.MaxBytes)
}

func newGuardedClient(allowInternal bool, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("rss: too many redirects")
			}
			return ssrfguard.ValidateURL(req.URL.String(), allowInternal)
		},
		Transport: &http.Transport{
			DialContext:         ssrfguard.GuardedDial(allowInternal),
			TLSHandshakeTimeout: ssrfguard.DialTimeout,
			DisableKeepAlives:   true,
		},
	}
}

func buildFetchRequest(ctx context.Context, feedURL, etag, lastModified string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1")
	req.Header.Set("User-Agent", "hermEX-RSS-Fetcher/1.0")
	if strings.TrimSpace(etag) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(etag))
	}
	if strings.TrimSpace(lastModified) != "" {
		req.Header.Set("If-Modified-Since", strings.TrimSpace(lastModified))
	}
	return req, nil
}

func decodeFetchResponse(resp *http.Response, maxBytes int64) (FetchResult, error) {
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	lastMod := strings.TrimSpace(resp.Header.Get("Last-Modified"))
	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{NotModified: true, ETag: etag, LastModified: lastMod}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return FetchResult{}, fmt.Errorf("rss: unexpected HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return FetchResult{}, err
	}
	if int64(len(raw)) > maxBytes {
		return FetchResult{}, errors.New("rss: feed exceeds max size")
	}
	feed, err := Parse(raw)
	if err != nil {
		return FetchResult{}, err
	}
	return FetchResult{ETag: etag, LastModified: lastMod, Feed: feed}, nil
}
