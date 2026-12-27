package antispam

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// MaxURIBLDomains caps distinct registrable domains extracted from one message
// so a link-stuffed spam cannot amplify outbound URIBL DNS queries.
const MaxURIBLDomains = 10

// URIResolver resolves an IPv4 URIBL query FQDN (e.g. "bad.example.dbl.spamhaus.org").
type URIResolver func(ctx context.Context, fqdn string) ([]net.IP, error)

var wwwHostPattern = regexp.MustCompile(`(?i)\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+`)

func defaultURIResolver(ctx context.Context, fqdn string) ([]net.IP, error) {
	return resolver.LookupIP(ctx, "ip4", fqdn)
}

func realURIBL(raw []byte, zones []string) []string {
	return checkURIBLZonesWithKey(raw, zones, "", defaultURIResolver)
}

func realURIBLWithKey(raw []byte, zones []string, dqsKey string) []string {
	return checkURIBLZonesWithKey(raw, zones, dqsKey, defaultURIResolver)
}

func checkURIBLZones(raw []byte, zones []string, lookup URIResolver) []string {
	return checkURIBLZonesWithKey(raw, zones, "", lookup)
}

func checkURIBLZonesWithKey(raw []byte, zones []string, dqsKey string, lookup URIResolver) []string {
	if len(zones) == 0 || lookup == nil {
		return nil
	}
	domains := ExtractURIDomains(raw)
	if len(domains) == 0 {
		return nil
	}
	var hits []string
	for _, rawZone := range zones {
		queryZone, displayZone := ApplyDQSKey(rawZone, dqsKey)
		if queryZone == "" {
			continue
		}
		if dom, listed := firstListedDomain(domains, queryZone, 0, lookup); listed {
			hits = append(hits, dom+"@"+displayZone)
		}
	}
	return hits
}

func firstListedDomain(domains []string, zone string, mask byte, lookup URIResolver) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	for _, dom := range domains {
		if ctx.Err() != nil {
			return "", false
		}
		if isDomainListedOnURIBL(ctx, dom, zone, mask, lookup) {
			return dom, true
		}
	}
	return "", false
}

func isDomainListedOnURIBL(ctx context.Context, dom, zone string, mask byte, lookup URIResolver) bool {
	if lookup == nil {
		lookup = defaultURIResolver
	}
	fqdn := strings.TrimSuffix(dom, ".") + "." + strings.TrimSuffix(zone, ".")
	ips, err := lookup(ctx, fqdn)
	if err != nil {
		return false
	}
	return isValidURIBLReply(ips, mask)
}

func isValidURIBLReply(ips []net.IP, mask byte) bool {
	for idx := range ips {
		if isURIBLHitIP(ips[idx], mask) {
			return true
		}
	}
	return false
}

func isURIBLHitIP(ip net.IP, mask byte) bool {
	a4 := ip.To4()
	if a4 == nil || a4[0] != 127 {
		return false
	}
	if a4[1] == 0 && a4[2] == 0 && a4[3] == 1 {
		return false // ignore localhost loopback responses
	}
	if a4[1] == 255 && a4[2] == 255 && a4[3] >= 252 {
		return false // ignore DNSBL rate-limit / query-refused sentinel codes
	}
	return mask == 0 || (a4[3]&mask) != 0
}

// ExtractURIDomains collects unique registrable domains referenced by URLs in
// raw's text/HTML parts using the public suffix list, capped at MaxURIBLDomains.
func ExtractURIDomains(raw []byte) []string {
	msg := newSAMessage(raw)
	candidates := append([]string(nil), msg.uris...)
	candidates = append(candidates, wwwHostPattern.FindAllString(msg.rawbody, -1)...)

	seen := make(map[string]bool, MaxURIBLDomains)
	var out []string
	for _, rawURI := range candidates {
		dom, ok := registrableDomainFromURI(rawURI)
		if !ok || seen[dom] {
			continue
		}
		seen[dom] = true
		out = append(out, dom)
		if len(out) >= MaxURIBLDomains {
			break
		}
	}
	return out
}

func registrableDomainFromURI(rawURI string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(rawURI))
	if strings.HasPrefix(lower, "mailto:") {
		return "", false
	}
	if !strings.Contains(lower, "://") {
		rawURI = "http://" + rawURI
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || net.ParseIP(host) != nil {
		return "", false
	}
	etld, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || etld == "" {
		return "", false
	}
	return etld, true
}
