// Package dns01 implements built-in ACME DNS-01 (RFC 8555 section 8.4) providers
// and a dynamic per-domain CertMagic solver backed by directory.ACMEDNSProvider.
package dns01

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	maxResponseBytes = 1 << 20
	defaultHTTPTTL   = 120 * time.Second
)

// Provider satisfies CertMagic's DNSProvider contract plus credential/API verification.
type Provider interface {
	certmagic.DNSProvider
	Verify(ctx context.Context) error
}

// Build constructs a concrete DNS-01 Provider from directory settings.
func Build(cfg directory.ACMEDNSProvider) (Provider, error) {
	allowInternal := strings.EqualFold(cfg.Config["allow_internal"], "true")
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case directory.ACMEDNSProviderCloudflare:
		return newCloudflare(cfg, allowInternal)
	case directory.ACMEDNSProviderRoute53:
		return newRoute53(cfg, allowInternal)
	case directory.ACMEDNSProviderHetzner:
		return newHetzner(cfg, allowInternal)
	case directory.ACMEDNSProviderDigitalOcean:
		return newDigitalOcean(cfg, allowInternal)
	case directory.ACMEDNSProviderPowerDNS:
		return newPowerDNS(cfg, allowInternal)
	case directory.ACMEDNSProviderRFC2136:
		return newRFC2136(cfg)
	case directory.ACMEDNSProviderAcmeDNS:
		return newAcmeDNS(cfg, allowInternal)
	case directory.ACMEDNSProviderWebhook:
		return newWebhook(cfg, allowInternal)
	default:
		return nil, fmt.Errorf("dns01: unsupported provider %q", cfg.Provider)
	}
}

func httpClient(allowInternal bool) *http.Client {
	c := ssrfguard.Client(allowInternal)
	c.Timeout = 20 * time.Second
	return c
}

func validateEndpoint(raw string, allowInternal bool) error {
	return ssrfguard.ValidateURL(raw, allowInternal)
}

func doJSONRequest(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body any, dst any) (int, []byte, error) {
	req, err := buildJSONRequest(ctx, method, endpoint, headers, body)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	status, rawResp, rErr := readHTTPResponse(resp)
	if rErr != nil {
		return status, nil, rErr
	}
	if status < 200 || status >= 300 {
		return status, rawResp, fmt.Errorf("dns01: HTTP %d from %s: %s", status, endpoint, truncateText(string(rawResp), 240))
	}
	if dst != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if jErr := json.Unmarshal(rawResp, dst); jErr != nil {
			return status, rawResp, fmt.Errorf("dns01: decode response: %w", jErr)
		}
	}
	return status, rawResp, nil
}

func buildJSONRequest(ctx context.Context, method, endpoint string, headers map[string]string, body any) (*http.Request, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

func readHTTPResponse(resp *http.Response) (int, []byte, error) {
	rawResp, rErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	cErr := resp.Body.Close()
	if rErr != nil {
		return resp.StatusCode, nil, rErr
	}
	if cErr != nil {
		return resp.StatusCode, nil, cErr
	}
	return resp.StatusCode, rawResp, nil
}

func truncateText(s string, maxLen int) string {
	t := strings.TrimSpace(s)
	if len(t) <= maxLen {
		return t
	}
	return t[:maxLen]
}

func normalizeZone(zone string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

func absFQDN(name, zone string) string {
	z := normalizeZone(zone)
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" || n == "@" {
		return z
	}
	if n == z || strings.HasSuffix(n, "."+z) {
		return n
	}
	return n + "." + z
}

func relName(name, zone string) string {
	z := normalizeZone(zone)
	abs := absFQDN(name, z)
	if abs == z {
		return "@"
	}
	return strings.TrimSuffix(abs, "."+z)
}

func recordTTLSeconds(rr libdns.RR, fallback time.Duration) int {
	ttl := rr.TTL
	if ttl <= 0 {
		ttl = fallback
	}
	if ttl <= 0 {
		ttl = defaultHTTPTTL
	}
	secs := int(ttl.Seconds())
	if secs < 1 {
		return 1
	}
	return secs
}

func txtRecordsOnly(recs []libdns.Record) ([]libdns.TXT, error) {
	if len(recs) == 0 {
		return nil, nil
	}
	out := make([]libdns.TXT, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if rr.Type != "" && !strings.EqualFold(rr.Type, "TXT") {
			return nil, fmt.Errorf("dns01: unsupported record type %q (expected TXT)", rr.Type)
		}
		out = append(out, libdns.TXT{
			Name:         rr.Name,
			TTL:          rr.TTL,
			Text:         rr.Data,
			ProviderData: providerDataOf(r),
		})
	}
	return out, nil
}

func providerDataOf(r libdns.Record) any {
	if t, ok := r.(libdns.TXT); ok {
		return t.ProviderData
	}
	return nil
}

func unquoteTXTValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
	}
	return s
}

func quoteTXTValue(raw string) string {
	return strconv.Quote(raw)
}

func mergeTXTValues(existing []string, add []string) []string {
	seen := make(map[string]bool, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, v := range existing {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func subtractTXTValues(existing []string, remove []string) ([]string, []string) {
	rmSet := make(map[string]bool, len(remove))
	clearAll := len(remove) == 0
	for _, r := range remove {
		norm := unquoteTXTValue(r)
		if norm == "" {
			clearAll = true
		} else {
			rmSet[norm] = true
		}
	}
	var kept, deleted []string
	for _, v := range existing {
		norm := unquoteTXTValue(v)
		if clearAll || rmSet[norm] {
			deleted = append(deleted, norm)
		} else {
			kept = append(kept, norm)
		}
	}
	return kept, deleted
}

func ensureNonEmptyEndpoint(ep, def string) string {
	s := strings.TrimSpace(ep)
	if s == "" {
		return def
	}
	return strings.TrimRight(s, "/")
}

func requireCred(cfg directory.ACMEDNSProvider, key string) (string, error) {
	v := strings.TrimSpace(cfg.Credentials[key])
	if v == "" {
		return "", fmt.Errorf("dns01: provider %s missing credential %q", cfg.Provider, key)
	}
	return v, nil
}
