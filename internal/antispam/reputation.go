package antispam

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hermex/internal/mime"
	"hermex/internal/ssrfguard"
)

const (
	// DefaultAbuseIPDBBaseURL is the pinned AbuseIPDB v2 REST endpoint.
	DefaultAbuseIPDBBaseURL = "https://api.abuseipdb.com"
	// DefaultVirusTotalBaseURL is the pinned VirusTotal v3 REST endpoint.
	DefaultVirusTotalBaseURL = "https://www.virustotal.com"
	// DefaultAbuseIPDBMinScore is the abuseConfidenceScore cutoff (0..100).
	DefaultAbuseIPDBMinScore = 75
	// DefaultVTMinMalicious is the malicious engine count cutoff for VirusTotal.
	DefaultVTMinMalicious = 2
	// MaxVTURLs caps VirusTotal URL lookups per message.
	MaxVTURLs = 5
	// MaxVTFiles caps VirusTotal attachment SHA-256 lookups per message.
	MaxVTFiles = 5

	maxVTAttachmentBytes = 25 << 20
	maxReputationBody    = 64 << 10
	maxReputationCache   = 4096
	apiTimeout           = 3 * time.Second
	cacheCleanTTL        = 60 * time.Minute
	cacheListedTTL       = 30 * time.Minute
	cacheNotFoundTTL     = 30 * time.Minute
)

// DefaultAbuseIPDBClient is the process-wide SSRF-guarded AbuseIPDB client.
var DefaultAbuseIPDBClient = NewAbuseIPDBClient(DefaultAbuseIPDBBaseURL, nil)

// DefaultVirusTotalClient is the process-wide SSRF-guarded VirusTotal client.
var DefaultVirusTotalClient = NewVirusTotalClient(DefaultVirusTotalBaseURL, nil)

// ApplyDQSKey computes the DNS lookup zone and redacted display zone for a
// blocklist zone. It supports Spamhaus DQS (*.dq.spamhaus.net) and explicit
// {key} placeholders while never exposing the query key in displayZone.
func ApplyDQSKey(rawZone, rawKey string) (queryZone, displayZone string) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawZone), "."))
	key := strings.TrimSpace(rawKey)
	if clean == "" {
		return "", ""
	}
	if strings.Contains(clean, "{key}") {
		display := strings.TrimPrefix(strings.ReplaceAll(clean, "{key}", ""), ".")
		if key == "" {
			return "", display
		}
		return strings.ReplaceAll(clean, "{key}", key), display
	}
	displayZone = stripSpamhausDQSKeyPrefix(clean)
	if key == "" {
		return clean, displayZone
	}
	if strings.HasSuffix(displayZone, ".dq.spamhaus.net") {
		return key + "." + displayZone, displayZone
	}
	return clean, displayZone
}

func stripSpamhausDQSKeyPrefix(zone string) string {
	const suffix = ".dq.spamhaus.net"
	if !strings.HasSuffix(zone, suffix) {
		return zone
	}
	base := strings.TrimSuffix(zone, suffix)
	if base == "" || !strings.Contains(base, ".") {
		return zone
	}
	first, rest, ok := strings.Cut(base, ".")
	if !ok || first == "" || rest == "" {
		return zone
	}
	// Preserve known unkeyed DQS subdomain shapes such as _v6.zen.dq.spamhaus.net.
	if strings.HasPrefix(first, "_") {
		return zone
	}
	return rest + suffix
}

// RedactKey replaces any occurrence of secret (exact or lowercased) inside msg with "[redacted]".
func RedactKey(msg, secret string) string {
	if secret == "" || msg == "" {
		return msg
	}
	out := strings.ReplaceAll(msg, secret, "[redacted]")
	return strings.ReplaceAll(out, strings.ToLower(secret), "[redacted]")
}

type repCacheEntry struct {
	score     int
	listed    bool
	expiresAt time.Time
}

type repCache struct {
	mu      sync.Mutex
	entries map[string]repCacheEntry
}

func newRepCache() *repCache {
	return &repCache{entries: make(map[string]repCacheEntry)}
}

func repCacheKey(apiKey, target string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:8]) + "|" + target
}

func (c *repCache) get(key string, now time.Time) (repCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok || !now.Before(ent.expiresAt) {
		delete(c.entries, key)
		return repCacheEntry{}, false
	}
	return ent, true
}

func (c *repCache) set(key string, ent repCacheEntry, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxReputationCache {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxReputationCache {
			clear(c.entries)
		}
	}
	c.entries[key] = ent
}

// AbuseIPDBClient performs cached, SSRF-guarded AbuseIPDB v2 IP reputation checks.
type AbuseIPDBClient struct {
	baseURL string
	httpCli *http.Client
	cache   *repCache
	now     func() time.Time
}

// NewAbuseIPDBClient constructs an AbuseIPDB v2 client. Passing a nil client uses
// ssrfguard.Client(false), blocking internal networks and redirects.
func NewAbuseIPDBClient(baseURL string, httpCli *http.Client) *AbuseIPDBClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultAbuseIPDBBaseURL
	}
	if httpCli == nil {
		httpCli = ssrfguard.Client(false)
	}
	return &AbuseIPDBClient{
		baseURL: base,
		httpCli: httpCli,
		cache:   newRepCache(),
		now:     time.Now,
	}
}

type abuseIPDBResponse struct {
	Data struct {
		AbuseConfidenceScore int  `json:"abuseConfidenceScore"`
		IsWhitelisted        bool `json:"isWhitelisted"`
	} `json:"data"`
}

// CheckIP queries AbuseIPDB v2 for ip. Non-public IPs and empty keys are skipped.
func (c *AbuseIPDBClient) CheckIP(ctx context.Context, ip net.IP, apiKey string, minScore int, timeout time.Duration) (int, bool, error) {
	key := strings.TrimSpace(apiKey)
	if key == "" || ip == nil || !ssrfguard.IsPublicIP(ip) {
		return 0, false, nil
	}
	minScore, timeout = normalizeAbuseOpts(minScore, timeout)
	ipStr, ck, now := ip.String(), repCacheKey(key, ip.String()), c.now()
	if ent, ok := c.cache.get(ck, now); ok {
		return ent.score, ent.listed && ent.score >= minScore, nil
	}
	score, whitelisted, err := c.fetchIP(ctx, ipStr, key, timeout)
	if err != nil {
		return 0, false, fmt.Errorf("abuseipdb lookup failed: %s", RedactKey(err.Error(), key))
	}
	listed := !whitelisted && score >= minScore
	c.cache.set(ck, repCacheEntry{score: score, listed: !whitelisted, expiresAt: now.Add(abuseCacheTTL(listed))}, now)
	return score, listed, nil
}

func normalizeAbuseOpts(minScore int, timeout time.Duration) (int, time.Duration) {
	if minScore <= 0 {
		minScore = DefaultAbuseIPDBMinScore
	}
	if timeout <= 0 {
		timeout = apiTimeout
	}
	return minScore, timeout
}

func abuseCacheTTL(listed bool) time.Duration {
	if listed {
		return cacheListedTTL
	}
	return cacheCleanTTL
}

func (c *AbuseIPDBClient) fetchIP(ctx context.Context, ipStr, apiKey string, timeout time.Duration) (int, bool, error) {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoint := c.baseURL + "/api/v2/check?ipAddress=" + url.QueryEscape(ipStr) + "&maxAgeInDays=90"
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed abuseIPDBResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReputationBody)).Decode(&parsed); err != nil {
		return 0, false, err
	}
	return parsed.Data.AbuseConfidenceScore, parsed.Data.IsWhitelisted, nil
}

// VirusTotalClient performs read-only, cached, SSRF-guarded VirusTotal v3
// GET lookups for message URLs and attachment SHA-256 digests.
type VirusTotalClient struct {
	baseURL string
	httpCli *http.Client
	cache   *repCache
	now     func() time.Time
}

// NewVirusTotalClient constructs a VirusTotal v3 read-only client. Passing a
// nil client uses ssrfguard.Client(false).
func NewVirusTotalClient(baseURL string, httpCli *http.Client) *VirusTotalClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultVirusTotalBaseURL
	}
	if httpCli == nil {
		httpCli = ssrfguard.Client(false)
	}
	return &VirusTotalClient{
		baseURL: base,
		httpCli: httpCli,
		cache:   newRepCache(),
		now:     time.Now,
	}
}

type vtAnalysisResponse struct {
	Data struct {
		Attributes struct {
			LastAnalysisStats struct {
				Malicious int `json:"malicious"`
			} `json:"last_analysis_stats"`
		} `json:"attributes"`
	} `json:"data"`
}

// CheckMessage inspects up to MaxVTURLs URLs and MaxVTFiles attachment SHA-256
// hashes in raw via read-only VirusTotal v3 GET endpoints.
func (c *VirusTotalClient) CheckMessage(ctx context.Context, raw []byte, apiKey string, minMalicious int, timeout time.Duration) []string {
	key := strings.TrimSpace(apiKey)
	if key == "" || len(raw) == 0 {
		return nil
	}
	if minMalicious <= 0 {
		minMalicious = DefaultVTMinMalicious
	}
	if timeout <= 0 {
		timeout = apiTimeout
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var hits []string
	hits = append(hits, c.checkURLs(qctx, raw, key, minMalicious)...)
	hits = append(hits, c.checkFiles(qctx, raw, key, minMalicious)...)
	return hits
}

func (c *VirusTotalClient) checkURLs(ctx context.Context, raw []byte, apiKey string, minMalicious int) []string {
	urls := ExtractVTURLs(raw)
	var hits []string
	for i := range urls {
		if ctx.Err() != nil {
			break
		}
		id := base64.RawURLEncoding.EncodeToString([]byte(urls[i]))
		mal, ok := c.lookupStats(ctx, "/api/v3/urls/"+id, apiKey)
		if ok && mal >= minMalicious {
			hits = append(hits, "url:"+safeURLHost(urls[i]))
		}
	}
	return hits
}

func (c *VirusTotalClient) checkFiles(ctx context.Context, raw []byte, apiKey string, minMalicious int) []string {
	hashes := ExtractAttachmentSHA256s(raw)
	var hits []string
	for i := range hashes {
		if ctx.Err() != nil {
			break
		}
		mal, ok := c.lookupStats(ctx, "/api/v3/files/"+hashes[i], apiKey)
		if ok && mal >= minMalicious {
			hits = append(hits, "file:"+hashes[i][:min(12, len(hashes[i]))])
		}
	}
	return hits
}

func (c *VirusTotalClient) lookupStats(ctx context.Context, path, apiKey string) (int, bool) {
	ck := repCacheKey(apiKey, path)
	now := c.now()
	if ent, ok := c.cache.get(ck, now); ok {
		return ent.score, ent.listed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return 0, false
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		c.cache.set(ck, repCacheEntry{score: 0, listed: false, expiresAt: now.Add(cacheNotFoundTTL)}, now)
		return 0, false
	}
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	var parsed vtAnalysisResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReputationBody)).Decode(&parsed); err != nil {
		return 0, false
	}
	mal := parsed.Data.Attributes.LastAnalysisStats.Malicious
	ttl := cacheCleanTTL
	if mal > 0 {
		ttl = cacheListedTTL
	}
	c.cache.set(ck, repCacheEntry{score: mal, listed: mal > 0, expiresAt: now.Add(ttl)}, now)
	return mal, mal > 0
}

// ExtractVTURLs returns up to MaxVTURLs unique http(s) URLs from message bodies.
func ExtractVTURLs(raw []byte) []string {
	msg := newSAMessage(raw)
	seen := make(map[string]bool, MaxVTURLs)
	var out []string
	for _, candidate := range msg.uris {
		clean := strings.TrimSpace(candidate)
		if !strings.HasPrefix(strings.ToLower(clean), "http://") && !strings.HasPrefix(strings.ToLower(clean), "https://") {
			continue
		}
		u, err := url.Parse(clean)
		if err != nil || u.Host == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= MaxVTURLs {
			break
		}
	}
	return out
}

// ExtractAttachmentSHA256s hashes up to MaxVTFiles non-inline attachments in raw.
func ExtractAttachmentSHA256s(raw []byte) []string {
	seen := make(map[string]bool, MaxVTFiles)
	var out []string
	collectAttachmentHashes(mime.ParseStructure(raw), seen, &out)
	return out
}

func collectAttachmentHashes(p *mime.Part, seen map[string]bool, out *[]string) {
	if p == nil || len(*out) >= MaxVTFiles {
		return
	}
	appendPartHash(p, seen, out)
	for _, ch := range p.Children {
		collectAttachmentHashes(ch, seen, out)
		if len(*out) >= MaxVTFiles {
			return
		}
	}
}

func appendPartHash(p *mime.Part, seen map[string]bool, out *[]string) {
	if !isHashableAttachment(p) || p.Size <= 0 || p.Size > maxVTAttachmentBytes {
		return
	}
	data, err := p.DecodedContent()
	if err != nil || len(data) == 0 || len(data) > maxVTAttachmentBytes {
		return
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if seen[digest] {
		return
	}
	seen[digest] = true
	*out = append(*out, digest)
}

func isHashableAttachment(p *mime.Part) bool {
	if p.Type == "multipart" {
		return false
	}
	if p.Disposition == "attachment" {
		return true
	}
	if p.DispParams["filename"] != "" || p.Params["name"] != "" {
		return true
	}
	return p.Type != "text"
}

func safeURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "unknown"
	}
	return strings.ToLower(u.Hostname())
}

func closeBodyQuiet(rc io.ReadCloser) {
	if rc == nil {
		return
	}
	if err := rc.Close(); err != nil {
		return
	}
}

func realAbuseIPDB(ip net.IP, apiKey string, minScore int) (int, bool) {
	score, listed, err := DefaultAbuseIPDBClient.CheckIP(context.Background(), ip, apiKey, minScore, apiTimeout)
	if err != nil {
		return 0, false
	}
	return score, listed
}

func realVirusTotal(raw []byte, apiKey string, minMalicious int) []string {
	return DefaultVirusTotalClient.CheckMessage(context.Background(), raw, apiKey, minMalicious, apiTimeout)
}
