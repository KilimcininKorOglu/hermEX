// Package bimi implements Brand Indicators for Message Identification (BIMI)
// TXT record lookup, parsing, verification evaluation, and safe SVG fetching.
package bimi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxSVGBytes = 64 * 1024

// Resolver looks up TXT records for a DNS name.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Record holds the parsed fields of a v=BIMI1 TXT record.
type Record struct {
	Version   string
	Location  string
	Authority string
}

// Result holds the evaluated BIMI state for an inbound message.
type Result struct {
	Location  string
	Authority string
	Verified  bool
}

// ParseRecord parses a BIMI TXT record (e.g. "v=BIMI1; l=https://...; a=https://...").
func ParseRecord(txt string) (Record, bool) {
	var rec Record
	for part := range strings.SplitSeq(txt, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "v":
			rec.Version = val
		case "l":
			if isHTTPSURL(val) {
				rec.Location = val
			}
		case "a":
			if isHTTPSURL(val) {
				rec.Authority = val
			}
		}
	}
	if !strings.EqualFold(rec.Version, "BIMI1") || rec.Location == "" {
		return Record{}, false
	}
	return rec, true
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

// Evaluate looks up default._bimi.<domain> when dmarcPass is true and returns
// the BIMI location and whether the indicator is considered verified.
func Evaluate(ctx context.Context, r Resolver, domain string, dmarcPass bool, dmarcPolicy string) Result {
	if !dmarcPass || r == nil || domain == "" {
		return Result{}
	}
	txts, err := r.LookupTXT(ctx, "default._bimi."+strings.TrimSuffix(domain, "."))
	if err != nil {
		return Result{}
	}
	for _, txt := range txts {
		rec, ok := ParseRecord(txt)
		if !ok {
			continue
		}
		pol := strings.ToLower(strings.TrimSpace(dmarcPolicy))
		verified := rec.Authority != "" || pol == "quarantine" || pol == "reject"
		return Result{
			Location:  rec.Location,
			Authority: rec.Authority,
			Verified:  verified,
		}
	}
	return Result{}
}

// SafeClient returns an HTTP client configured for fetching BIMI SVG logos
// with a short timeout and SSRF protection against private/loopback networks.
func SafeClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if isPrivateOrLoopback(ip.IP) {
					return nil, errors.New("bimi: blocked private or loopback address")
				}
			}
			if len(ips) == 0 {
				return nil, errors.New("bimi: no IP addresses resolved")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: tr,
	}
}

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// FetchSVG downloads a BIMI SVG logo from rawURL using client and validates
// that it is an HTTPS URL returning an SVG payload within the size limit.
func FetchSVG(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if !isHTTPSURL(rawURL) {
		return nil, errors.New("bimi: invalid SVG URL")
	}
	if client == nil {
		client = SafeClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "image/svg+xml")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("bimi: non-200 response")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSVGBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSVGBytes {
		return nil, errors.New("bimi: SVG exceeds size limit")
	}
	lower := strings.ToLower(string(data))
	if !strings.Contains(lower, "<svg") {
		return nil, errors.New("bimi: response is not an SVG")
	}
	return data, nil
}
