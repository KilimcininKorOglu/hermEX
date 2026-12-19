// Package mailprivacy rewrites HTML email bodies to strip tracking pixels and
// tracking query parameters, and proxies legitimate remote images through an
// HMAC-authenticated, SSRF-guarded server fetcher.
package mailprivacy

import (
	"net/url"
	"strings"
)

// Tracker reason labels reported in RewriteHTML output.
const (
	ReasonKnownDomain = "known_domain"
	ReasonKnownPath   = "known_path"
	ReasonPixelSize   = "pixel_size"
	ReasonHiddenStyle = "hidden_style"
)

var builtinTrackerDomains = []string{
	"list-manage.com",
	"sendgrid.net",
	"mailgun.net",
	"mandrillapp.com",
	"exacttarget.com",
	"rs6.net",
	"hubspotemail.net",
	"hubspotlinks.com",
	"klclick.com",
	"klaviyomail.com",
	"awstrack.me",
	"mjt.lu",
	"createsend1.com",
	"createsend.com",
	"cmail19.com",
	"cmail20.com",
	"pardot.com",
	"marketo.net",
	"mktdns.com",
	"eloqua.com",
	"mailtrack.io",
	"yesware.com",
	"mixmax.com",
	"streak.com",
	"bananatag.com",
	"getsidekick.com",
	"pixel.mail",
	"google-analytics.com",
	"doubleclick.net",
	"facebook.com",
	"bat.bing.com",
}

var builtinTrackerPaths = []string{
	"/track/open",
	"/wf/open",
	"/open.gif",
	"/open.png",
	"/pixel.gif",
	"/pixel.png",
	"/beacon",
	"/api/v1/email/open",
	"/collect",
	"/tr/open",
	"/t/o/",
	"/o/track",
	"/e/o/",
	"/email/open",
	"/img/open",
	"/1x1.",
	"/spacer.gif",
}

var exactTrackingParams = map[string]bool{
	"fbclid":      true,
	"gclid":       true,
	"dclid":       true,
	"msclkid":     true,
	"yclid":       true,
	"twclid":      true,
	"ttclid":      true,
	"li_fat_id":   true,
	"igshid":      true,
	"mc_cid":      true,
	"mc_eid":      true,
	"_hsenc":      true,
	"_hsmi":       true,
	"mkt_tok":     true,
	"oly_anon_id": true,
	"oly_enc_id":  true,
	"vero_id":     true,
	"rb_clickid":  true,
	"s_cid":       true,
	"wickedid":    true,
	"spm":         true,
	"ref_src":     true,
	"ref_url":     true,
}

var prefixTrackingParams = []string{
	"utm_",
	"hsa_",
	"trk_",
}

// DomainMatcher evaluates custom allow/block domain lists against a host.
type DomainMatcher struct {
	allow []string
	block []string
}

// NewDomainMatcher normalizes operator allow and block lists into a matcher.
func NewDomainMatcher(allow, block []string) DomainMatcher {
	return DomainMatcher{
		allow: NormalizeDomainList(allow),
		block: NormalizeDomainList(block),
	}
}

// NormalizeDomainList lowercases, trims, strips leading dots, and deduplicates domains.
func NormalizeDomainList(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i := range in {
		d := normalizeDomain(in[i])
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	return d
}

// IsAllowed reports whether host matches the explicit operator allowlist.
func (m DomainMatcher) IsAllowed(host string) bool {
	return matchesAnyDomain(normalizeDomain(host), m.allow)
}

// IsBlocked reports whether host matches the explicit operator blocklist.
func (m DomainMatcher) IsBlocked(host string) bool {
	return matchesAnyDomain(normalizeDomain(host), m.block)
}

func matchesAnyDomain(host string, list []string) bool {
	if host == "" {
		return false
	}
	for i := range list {
		pat := list[i]
		if host == pat || strings.HasSuffix(host, "."+pat) {
			return true
		}
	}
	return false
}

// MatchTrackerURL returns a tracker reason if u matches operator or built-in
// domain/path rules. An explicit operator allowlist entry overrides built-in rules.
func MatchTrackerURL(u *url.URL, matcher DomainMatcher) (reason string, blocked bool) {
	if u == nil {
		return "", false
	}
	host := normalizeDomain(u.Hostname())
	if matcher.IsAllowed(host) {
		return "", false
	}
	if matcher.IsBlocked(host) || matchesAnyDomain(host, builtinTrackerDomains) {
		return ReasonKnownDomain, true
	}
	if matchesTrackerPath(u.Path) {
		return ReasonKnownPath, true
	}
	return "", false
}

func matchesTrackerPath(rawPath string) bool {
	low := strings.ToLower(strings.TrimSpace(rawPath))
	if low == "" {
		return false
	}
	for i := range builtinTrackerPaths {
		if strings.Contains(low, builtinTrackerPaths[i]) {
			return true
		}
	}
	return false
}

// IsTrackingParam reports whether a query parameter key is a known tracker token.
func IsTrackingParam(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	if exactTrackingParams[low] {
		return true
	}
	for i := range prefixTrackingParams {
		if strings.HasPrefix(low, prefixTrackingParams[i]) {
			return true
		}
	}
	return false
}

// StripTrackingParams removes known tracking query parameters while keeping
// functional query parameters and URL fragments intact.
func StripTrackingParams(rawURL string) (cleaned string, stripped int) {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return rawURL, 0
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return rawURL, 0
	}
	return removeTrackedQueryKeys(u)
}

func removeTrackedQueryKeys(u *url.URL) (string, int) {
	pairs := strings.Split(u.RawQuery, "&")
	kept := make([]string, 0, len(pairs))
	removed := 0
	for i := range pairs {
		p := pairs[i]
		if p == "" {
			continue
		}
		rawKey := p
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			rawKey = p[:eq]
		}
		key, decErr := url.QueryUnescape(rawKey)
		if decErr != nil {
			key = rawKey
		}
		if IsTrackingParam(key) {
			removed++
			continue
		}
		kept = append(kept, p)
	}
	if removed == 0 {
		return u.String(), 0
	}
	u.RawQuery = strings.Join(kept, "&")
	return u.String(), removed
}
