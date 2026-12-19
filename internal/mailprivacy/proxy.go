package mailprivacy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hermex/internal/ssrfguard"
)

const (
	// DefaultMaxImageBytes is the default image payload cap (5 MiB).
	DefaultMaxImageBytes = 5 << 20
	// DefaultHTTPTimeoutSec is the default outbound proxy fetch timeout.
	DefaultHTTPTimeoutSec = 10
	// DefaultCacheTTLSec is the default in-memory image cache TTL (1 hour).
	DefaultCacheTTLSec = 3600
	maxProxyRedirects  = 3
)

// Sentinel errors returned by FetchImage for deterministic HTTP mapping.
var (
	ErrTooLarge             = errors.New("mailprivacy: remote image exceeds size limit")
	ErrUnsupportedMediaType = errors.New("mailprivacy: remote resource is not an allowed raster image")
	ErrTrackingPixel        = errors.New("mailprivacy: remote image is a 1x1 tracking pixel")
)

// ProxyConfig configures FetchImage security and cache behavior.
type ProxyConfig struct {
	MaxImageBytes  int
	TimeoutSec     int
	CacheTTLSec    int
	AllowInternal  bool
	Block1x1Pixel  bool
	Matcher        DomainMatcher
	BlockTrackers  bool
	CheckTrackerAt bool
}

// ProxyResult holds validated raster image bytes and safe response metadata.
type ProxyResult struct {
	Data        []byte
	ContentType string
	Blocked     bool
	Reason      string
}

type cacheEntry struct {
	result    ProxyResult
	expiresAt time.Time
	sizeBytes int
}

// ProxyCache is a bounded, thread-safe TTL cache for proxied raster images
// and blocked-pixel decisions.
type ProxyCache struct {
	mu         sync.Mutex
	entries    map[string]cacheEntry
	order      []string
	maxEntries int
	maxBytes   int
	usedBytes  int
}

// NewProxyCache constructs an in-memory cache bounded by entry count and bytes.
func NewProxyCache(maxEntries, maxBytes int) *ProxyCache {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}
	return &ProxyCache{
		entries:    make(map[string]cacheEntry),
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
	}
}

func (c *ProxyCache) get(key string, now time.Time) (ProxyResult, bool) {
	if c == nil {
		return ProxyResult{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		return ProxyResult{}, false
	}
	if !now.Before(ent.expiresAt) {
		c.deleteLocked(key)
		return ProxyResult{}, false
	}
	return ent.result, true
}

func (c *ProxyCache) set(key string, res ProxyResult, ttl time.Duration, now time.Time) {
	if c == nil || ttl <= 0 {
		return
	}
	size := len(res.Data)
	if size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		c.deleteLocked(key)
	}
	for len(c.entries) >= c.maxEntries || c.usedBytes+size > c.maxBytes {
		if len(c.order) == 0 {
			break
		}
		oldest := c.order[0]
		c.order = c.order[1:]
		c.removeMapEntryLocked(oldest)
	}
	c.entries[key] = cacheEntry{result: res, expiresAt: now.Add(ttl), sizeBytes: size}
	c.order = append(c.order, key)
	c.usedBytes += size
}

func (c *ProxyCache) deleteLocked(key string) {
	c.removeMapEntryLocked(key)
	next := c.order[:0]
	for i := range c.order {
		if c.order[i] != key {
			next = append(next, c.order[i])
		}
	}
	c.order = next
}

func (c *ProxyCache) removeMapEntryLocked(key string) {
	if ent, ok := c.entries[key]; ok {
		c.usedBytes -= ent.sizeBytes
		delete(c.entries, key)
	}
}

// FetchImage fetches a remote raster image without forwarding recipient identity,
// validating SSRF rules on every redirect hop and blocking 1x1 tracking pixels.
func FetchImage(ctx context.Context, client *http.Client, cache *ProxyCache, targetURL string, cfg ProxyConfig) (ProxyResult, error) {
	norm := normalizeProxyConfig(cfg)
	if err := validateFetchTarget(targetURL, norm); err != nil {
		return ProxyResult{}, err
	}
	now := time.Now()
	cacheKey := fmt.Sprintf("%t|%t|%s", norm.Block1x1Pixel, norm.BlockTrackers, targetURL)
	if cached, ok := cache.get(cacheKey, now); ok {
		if cached.Blocked {
			return cached, ErrTrackingPixel
		}
		return cached, nil
	}
	httpClient := client
	if httpClient == nil {
		httpClient = newProxyHTTPClient(norm.TimeoutSec, norm.AllowInternal)
	}
	res, err := doValidatedFetch(ctx, httpClient, targetURL, norm)
	ttl := time.Duration(norm.CacheTTLSec) * time.Second
	if errors.Is(err, ErrTrackingPixel) {
		cache.set(cacheKey, ProxyResult{Blocked: true, Reason: ReasonPixelSize}, ttl, now)
		return ProxyResult{Blocked: true, Reason: ReasonPixelSize}, err
	}
	if err != nil {
		return ProxyResult{}, err
	}
	cache.set(cacheKey, res, ttl, now)
	return res, nil
}

func normalizeProxyConfig(cfg ProxyConfig) ProxyConfig {
	if cfg.MaxImageBytes <= 0 {
		cfg.MaxImageBytes = DefaultMaxImageBytes
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = DefaultHTTPTimeoutSec
	}
	return cfg
}

func validateFetchTarget(rawURL string, cfg ProxyConfig) error {
	if err := ssrfguard.ValidateURL(rawURL, cfg.AllowInternal); err != nil {
		return err
	}
	if cfg.BlockTrackers {
		if u, err := url.Parse(rawURL); err == nil {
			if _, blocked := MatchTrackerURL(u, cfg.Matcher); blocked {
				return ErrTrackingPixel
			}
		}
	}
	return nil
}

func newProxyHTTPClient(timeoutSec int, allowInternal bool) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxProxyRedirects {
				return errors.New("mailprivacy: too many redirects")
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

func doValidatedFetch(ctx context.Context, client *http.Client, targetURL string, cfg ProxyConfig) (ProxyResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return ProxyResult{}, err
	}
	req.Header.Set("User-Agent", "hermEX-Image-Proxy/1.0")
	req.Header.Set("Accept", "image/png,image/jpeg,image/gif,image/webp,image/avif,image/x-icon;q=0.8")
	req.Header.Del("Cookie")
	req.Header.Del("Authorization")
	req.Header.Del("Referer")
	req.Header.Del("Accept-Language")

	resp, err := client.Do(req)
	if err != nil {
		return ProxyResult{}, err
	}
	data, readErr := readBoundedAndClose(resp.Body, cfg.MaxImageBytes)
	if readErr != nil {
		return ProxyResult{}, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProxyResult{}, fmt.Errorf("mailprivacy: remote returned HTTP %d", resp.StatusCode)
	}
	return validateImagePayload(data, cfg.Block1x1Pixel)
}

func readBoundedAndClose(body io.ReadCloser, maxBytes int) ([]byte, error) {
	if body == nil {
		return nil, errors.New("mailprivacy: nil response body")
	}
	data, readErr := io.ReadAll(io.LimitReader(body, int64(maxBytes)+1))
	closeErr := body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(data) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

func validateImagePayload(data []byte, block1x1 bool) (ProxyResult, error) {
	ct, ok := detectAllowedImageType(data)
	if !ok {
		return ProxyResult{}, ErrUnsupportedMediaType
	}
	if block1x1 && is1x1RasterImage(data, ct) {
		return ProxyResult{Blocked: true, Reason: ReasonPixelSize}, ErrTrackingPixel
	}
	return ProxyResult{Data: data, ContentType: ct}, nil
}

func detectAllowedImageType(data []byte) (string, bool) {
	if len(data) < 4 {
		return "", false
	}
	if ct, ok := detectSimpleImageMagic(data); ok {
		return ct, true
	}
	return detectContainerImageMagic(data)
}

func detectSimpleImageMagic(data []byte) (string, bool) {
	switch {
	case bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}):
		return "image/png", true
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		return "image/jpeg", true
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return "image/gif", true
	case bytes.HasPrefix(data, []byte{0x00, 0x00, 0x01, 0x00}):
		return "image/x-icon", true
	}
	return "", false
}

func detectContainerImageMagic(data []byte) (string, bool) {
	if len(data) < 12 {
		return "", false
	}
	if bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	if bytes.Equal(data[4:8], []byte("ftyp")) && (bytes.Equal(data[8:12], []byte("avif")) || bytes.Equal(data[8:12], []byte("avis"))) {
		return "image/avif", true
	}
	return "", false
}

func is1x1RasterImage(data []byte, contentType string) bool {
	var cfg image.Config
	var err error
	r := bytes.NewReader(data)
	switch contentType {
	case "image/png":
		cfg, err = png.DecodeConfig(r)
	case "image/jpeg":
		cfg, err = jpeg.DecodeConfig(r)
	case "image/gif":
		cfg, err = gif.DecodeConfig(r)
	default:
		return false
	}
	if err != nil {
		return false
	}
	return cfg.Width <= 1 && cfg.Height <= 1
}

// IsAllowedContentType reports whether ct is a safe raster image content type.
func IsAllowedContentType(ct string) bool {
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/x-icon":
		return true
	}
	return false
}
