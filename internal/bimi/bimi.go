// Package bimi implements Brand Indicators for Message Identification (BIMI)
// TXT record lookup, parsing, verification evaluation, and safe SVG fetching.
package bimi

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/mail"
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
	Declined  bool
}

// Result holds the evaluated BIMI state for an inbound message.
type Result struct {
	Status       string
	Location     string
	Authority    string
	Selector     string
	Verified     bool
	IndicatorSVG []byte
}

// EvaluateOptions customizes BIMI lookup and VMC verification.
type EvaluateOptions struct {
	Selector   string
	HTTPClient *http.Client
	ExtraRoots []*x509.Certificate
	Now        time.Time
}

type parseRecordState struct {
	rec       Record
	emptyLoc  bool
	emptyAuth bool
	badURL    bool
}

// ParseRecord parses a BIMI TXT record (e.g. "v=BIMI1; l=https://...; a=https://...").
func ParseRecord(txt string) (Record, bool) {
	var st parseRecordState
	for part := range strings.SplitSeq(txt, ";") {
		applyBIMITagPart(&st, part)
	}
	if !strings.EqualFold(st.rec.Version, "BIMI1") || st.badURL {
		return Record{}, false
	}
	if st.rec.Location == "" && st.rec.Authority == "" && (st.emptyLoc || st.emptyAuth) {
		st.rec.Declined = true
		return st.rec, true
	}
	if st.rec.Location == "" {
		return Record{}, false
	}
	return st.rec, true
}

func applyBIMITagPart(st *parseRecordState, part string) {
	k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
	if !ok {
		return
	}
	key := strings.ToLower(strings.TrimSpace(k))
	val := strings.TrimSpace(v)
	switch key {
	case "v":
		st.rec.Version = val
	case "l":
		st.emptyLoc, st.badURL = parseBIMITagURL(val, &st.rec.Location, st.emptyLoc, st.badURL)
	case "a":
		st.emptyAuth, st.badURL = parseBIMITagURL(val, &st.rec.Authority, st.emptyAuth, st.badURL)
	}
}

func parseBIMITagURL(val string, dst *string, wasEmpty, wasBad bool) (bool, bool) {
	if val == "" {
		return true, wasBad
	}
	if isHTTPSURL(val) {
		*dst = val
		return wasEmpty, wasBad
	}
	return wasEmpty, true
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

// ParseSelectorHeader extracts the BIMI selector from an inbound BIMI-Selector
// header, defaulting to "default" when absent or malformed.
func ParseSelectorHeader(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "default"
	}
	hdr := strings.TrimSpace(msg.Header.Get("BIMI-Selector"))
	if hdr == "" {
		return "default"
	}
	var sel string
	for part := range strings.SplitSeq(hdr, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "s") {
			sel = strings.TrimSpace(v)
		}
	}
	if sel == "" || strings.ContainsAny(sel, " \t\r\n/\\;") {
		return "default"
	}
	return sel
}

// Evaluate looks up default._bimi.<domain> when dmarcPass is true and returns
// the BIMI location and verification state.
func Evaluate(ctx context.Context, r Resolver, domain string, dmarcPass bool, dmarcPolicy string) Result {
	return EvaluateWithOptions(ctx, r, domain, dmarcPass, dmarcPolicy, EvaluateOptions{})
}

// EvaluateWithOptions looks up <selector>._bimi.<domain> and verifies any
// published VMC against system roots and opts.ExtraRoots.
func EvaluateWithOptions(ctx context.Context, r Resolver, domain string, dmarcPass bool, dmarcPolicy string, opts EvaluateOptions) Result {
	pol := strings.ToLower(strings.TrimSpace(dmarcPolicy))
	if !dmarcPass || (pol != "quarantine" && pol != "reject") || r == nil || domain == "" {
		return Result{Status: "none"}
	}
	sel := strings.TrimSpace(opts.Selector)
	if sel == "" {
		sel = "default"
	}
	txts, err := r.LookupTXT(ctx, sel+"._bimi."+strings.TrimSuffix(domain, "."))
	if err != nil {
		return Result{Status: "none", Selector: sel}
	}
	for _, txt := range txts {
		rec, ok := ParseRecord(txt)
		if !ok {
			continue
		}
		return evalMatchedRecord(ctx, rec, domain, sel, opts)
	}
	return Result{Status: "none", Selector: sel}
}

func evalMatchedRecord(ctx context.Context, rec Record, domain, sel string, opts EvaluateOptions) Result {
	if rec.Declined {
		return Result{Status: "declined", Selector: sel}
	}
	if rec.Authority == "" {
		return Result{
			Status:   "pass",
			Location: rec.Location,
			Selector: sel,
			Verified: false,
		}
	}
	vmcRes, err := VerifyVMC(ctx, VerifyOptions{
		Client:       opts.HTTPClient,
		AuthorityURL: rec.Authority,
		Domain:       domain,
		ExtraRoots:   opts.ExtraRoots,
		Now:          opts.Now,
	})
	if err != nil {
		return Result{
			Status:    "fail",
			Location:  rec.Location,
			Authority: rec.Authority,
			Selector:  sel,
			Verified:  false,
		}
	}
	return Result{
		Status:       "pass",
		Location:     rec.Location,
		Authority:    rec.Authority,
		Selector:     sel,
		Verified:     true,
		IndicatorSVG: vmcRes.SVG,
	}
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
func FetchSVG(ctx context.Context, client *http.Client, rawURL string) (data []byte, err error) {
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
	defer func() {
		err = closeBodyErr(resp.Body, err)
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("bimi: non-200 response")
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxSVGBytes+1))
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

func closeBodyErr(body io.ReadCloser, curErr error) error {
	if cErr := body.Close(); curErr == nil && cErr != nil {
		return cErr
	}
	return curErr
}
