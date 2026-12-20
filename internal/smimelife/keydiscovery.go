package smimelife

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/miekg/dns"

	"hermex/internal/directory"
	hxpgp "hermex/internal/openpgp"
	"hermex/internal/ssrfguard"
)

// Key source identifiers recorded in gateway_encryption_events.
const (
	KeySourcePartnerStore  = "partner_store"
	KeySourceLocalUser     = "local_user"
	KeySourceDNSSMIMEA     = "dns_smimea"
	KeySourceDNSOpenPGPKey = "dns_openpgpkey"
	KeySourceWKD           = "wkd"
)

// DNSRRResolver queries RFC 8162 SMIMEA and RFC 7929 OPENPGPKEY DNS records.
type DNSRRResolver interface {
	LookupSMIMEA(ctx context.Context, fqdn string) ([][]byte, error)
	LookupOPENPGPKEY(ctx context.Context, fqdn string) ([][]byte, error)
}

// DiscoveredSMIME holds a resolved recipient S/MIME certificate and its source.
type DiscoveredSMIME struct {
	Cert   *x509.Certificate
	Source string
}

// DiscoveredPGP holds a resolved recipient OpenPGP entity and its source.
type DiscoveredPGP struct {
	Entity *openpgp.Entity
	Source string
}

type systemDNSResolver struct{}

// RecipientHashHex returns the 56-char lowercase hex prefix (28 octets) of SHA-256(localPart)
// per RFC 8162 section 3 and RFC 7929 section 3.
func RecipientHashHex(localPart string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(localPart)))
	return hex.EncodeToString(sum[:28])
}

func splitEmailParts(addr string) (local, domain string, ok bool) {
	clean := strings.ToLower(strings.TrimSpace(addr))
	l, d, found := strings.Cut(clean, "@")
	if !found || l == "" || d == "" {
		return "", "", false
	}
	return l, d, true
}

func (systemDNSResolver) LookupSMIMEA(ctx context.Context, fqdn string) ([][]byte, error) {
	resp, err := querySystemDNS(ctx, fqdn, dns.TypeSMIMEA)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, rr := range resp.Answer {
		rec, ok := rr.(*dns.SMIMEA)
		if !ok || rec.Selector != 0 || rec.MatchingType != 0 {
			continue
		}
		raw, derr := hex.DecodeString(strings.TrimSpace(rec.Certificate))
		if derr == nil && len(raw) > 0 {
			out = append(out, raw)
		}
	}
	return out, nil
}

func (systemDNSResolver) LookupOPENPGPKEY(ctx context.Context, fqdn string) ([][]byte, error) {
	resp, err := querySystemDNS(ctx, fqdn, dns.TypeOPENPGPKEY)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, rr := range resp.Answer {
		rec, ok := rr.(*dns.OPENPGPKEY)
		if !ok {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.PublicKey))
		if derr == nil && len(raw) > 0 {
			out = append(out, raw)
		}
	}
	return out, nil
}

func querySystemDNS(ctx context.Context, fqdn string, qtype uint16) (*dns.Msg, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return nil, errors.New("smimelife: no system DNS resolver configured")
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fqdn), qtype)
	msg.RecursionDesired = true
	client := &dns.Client{Timeout: 4 * time.Second}
	addr := net.JoinHostPort(cfg.Servers[0], cfg.Port)
	resp, rtt, err := client.ExchangeContext(ctx, msg, addr)
	if err != nil || rtt < 0 {
		return nil, err
	}
	return resp, nil
}

// DiscoverSMIMECert resolves a usable recipient certificate in order:
// partner_store, local_user, then RFC 8162 DNS SMIMEA.
func DiscoverSMIMECert(ctx context.Context, deps GatewayDeps, senderDomainID int64, rcpt string, rule directory.GatewayEncryptionRule, now time.Time) (DiscoveredSMIME, bool) {
	if found, ok := discoverSMIMEPartnerStore(deps, senderDomainID, rcpt, now); ok {
		return found, true
	}
	if found, ok := discoverSMIMELocalUser(deps, rcpt, now); ok {
		return found, true
	}
	if rule.LookupDNSSMIMEA {
		return discoverSMIMEViaDNS(ctx, deps, rcpt, now)
	}
	return DiscoveredSMIME{}, false
}

func discoverSMIMEPartnerStore(deps GatewayDeps, senderDomainID int64, rcpt string, now time.Time) (DiscoveredSMIME, bool) {
	if deps.Dir == nil {
		return DiscoveredSMIME{}, false
	}
	keys, err := deps.Dir.ResolveGatewayPartnerKeys(senderDomainID, rcpt, directory.GatewayKeyKindSMIMECert)
	if err != nil {
		return DiscoveredSMIME{}, false
	}
	for _, k := range keys {
		cert, cerr := ParseLeafCert([]byte(k.KeyData))
		if cerr == nil && now.Before(cert.NotAfter) {
			return DiscoveredSMIME{Cert: cert, Source: KeySourcePartnerStore}, true
		}
	}
	return DiscoveredSMIME{}, false
}

func discoverSMIMELocalUser(deps GatewayDeps, rcpt string, now time.Time) (DiscoveredSMIME, bool) {
	if deps.Accounts == nil {
		return DiscoveredSMIME{}, false
	}
	maildir, ok := deps.Accounts.Resolve(rcpt)
	if !ok || maildir == "" {
		return DiscoveredSMIME{}, false
	}
	der, found := ReadPublishedCertDER(maildir)
	if !found {
		return DiscoveredSMIME{}, false
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !now.Before(cert.NotAfter) {
		return DiscoveredSMIME{}, false
	}
	return DiscoveredSMIME{Cert: cert, Source: KeySourceLocalUser}, true
}

func discoverSMIMEViaDNS(ctx context.Context, deps GatewayDeps, rcpt string, now time.Time) (DiscoveredSMIME, bool) {
	local, domain, ok := splitEmailParts(rcpt)
	if !ok {
		return DiscoveredSMIME{}, false
	}
	resolver := deps.Resolver
	if resolver == nil {
		resolver = systemDNSResolver{}
	}
	fqdn := RecipientHashHex(local) + "._smimecert." + domain
	blobs, err := resolver.LookupSMIMEA(ctx, fqdn)
	if err != nil {
		return DiscoveredSMIME{}, false
	}
	for _, b := range blobs {
		cert, cerr := ParseLeafCert(b)
		if cerr == nil && now.Before(cert.NotAfter) {
			return DiscoveredSMIME{Cert: cert, Source: KeySourceDNSSMIMEA}, true
		}
	}
	return DiscoveredSMIME{}, false
}

// DiscoverOpenPGPKey resolves a recipient OpenPGP public key in order:
// partner_store, local_user, RFC 7929 DNS OPENPGPKEY, then WKD.
func DiscoverOpenPGPKey(ctx context.Context, deps GatewayDeps, senderDomainID int64, rcpt string, rule directory.GatewayEncryptionRule) (DiscoveredPGP, bool) {
	if found, ok := discoverPGPPartnerStore(deps, senderDomainID, rcpt); ok {
		return found, true
	}
	if found, ok := discoverPGPLocalUser(deps, rcpt); ok {
		return found, true
	}
	if rule.LookupDNSOpenPGPKey {
		if found, ok := discoverPGPViaDNS(ctx, deps, rcpt); ok {
			return found, true
		}
	}
	if rule.LookupWKD {
		return discoverPGPViaWKD(ctx, deps, rcpt)
	}
	return DiscoveredPGP{}, false
}

func discoverPGPPartnerStore(deps GatewayDeps, senderDomainID int64, rcpt string) (DiscoveredPGP, bool) {
	if deps.Dir == nil {
		return DiscoveredPGP{}, false
	}
	keys, err := deps.Dir.ResolveGatewayPartnerKeys(senderDomainID, rcpt, directory.GatewayKeyKindOpenPGPKey)
	if err != nil {
		return DiscoveredPGP{}, false
	}
	for _, k := range keys {
		ent, info, perr := hxpgp.ParsePublicKey(k.KeyData)
		if perr == nil && !info.Revoked {
			return DiscoveredPGP{Entity: ent, Source: KeySourcePartnerStore}, true
		}
	}
	return DiscoveredPGP{}, false
}

func discoverPGPLocalUser(deps GatewayDeps, rcpt string) (DiscoveredPGP, bool) {
	if deps.Accounts == nil {
		return DiscoveredPGP{}, false
	}
	maildir, ok := deps.Accounts.Resolve(rcpt)
	if !ok || maildir == "" {
		return DiscoveredPGP{}, false
	}
	armored, found := ReadPublishedOpenPGP(maildir)
	if !found {
		return DiscoveredPGP{}, false
	}
	ent, info, err := hxpgp.ParsePublicKey(armored)
	if err != nil || info.Revoked {
		return DiscoveredPGP{}, false
	}
	return DiscoveredPGP{Entity: ent, Source: KeySourceLocalUser}, true
}

func discoverPGPViaDNS(ctx context.Context, deps GatewayDeps, rcpt string) (DiscoveredPGP, bool) {
	local, domain, ok := splitEmailParts(rcpt)
	if !ok {
		return DiscoveredPGP{}, false
	}
	resolver := deps.Resolver
	if resolver == nil {
		resolver = systemDNSResolver{}
	}
	fqdn := RecipientHashHex(local) + "._openpgpkey." + domain
	blobs, err := resolver.LookupOPENPGPKEY(ctx, fqdn)
	if err != nil {
		return DiscoveredPGP{}, false
	}
	for _, raw := range blobs {
		if ent, ok := parseBinaryOpenPGP(raw); ok {
			return DiscoveredPGP{Entity: ent, Source: KeySourceDNSOpenPGPKey}, true
		}
	}
	return DiscoveredPGP{}, false
}

func discoverPGPViaWKD(ctx context.Context, deps GatewayDeps, rcpt string) (DiscoveredPGP, bool) {
	local, domain, ok := splitEmailParts(rcpt)
	if !ok {
		return DiscoveredPGP{}, false
	}
	hash := hxpgp.WKDHash(local)
	q := url.QueryEscape(local)
	urls := []string{
		"https://openpgpkey." + domain + "/.well-known/openpgpkey/" + domain + "/hu/" + hash + "?l=" + q,
		"https://" + domain + "/.well-known/openpgpkey/hu/" + hash + "?l=" + q,
	}
	cli := ssrfguard.Client(false)
	if deps.HTTPClient != nil {
		cli = deps.HTTPClient(false)
	}
	for _, u := range urls {
		if err := ssrfguard.ValidateURL(u, false); err != nil {
			continue
		}
		if ent, ok := fetchWKDKey(ctx, cli, u); ok {
			return DiscoveredPGP{Entity: ent, Source: KeySourceWKD}, true
		}
	}
	return DiscoveredPGP{}, false
}

func fetchWKDKey(ctx context.Context, cli *http.Client, targetURL string) (*openpgp.Entity, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, false
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	cerr := resp.Body.Close()
	if rerr != nil || cerr != nil || resp.StatusCode != http.StatusOK || len(raw) == 0 {
		return nil, false
	}
	return parseBinaryOpenPGP(raw)
}

func parseBinaryOpenPGP(raw []byte) (*openpgp.Entity, bool) {
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(raw))
	if err != nil || len(entities) == 0 {
		return nil, false
	}
	info := hxpgp.InspectEntity(entities[0])
	if info.Revoked {
		return nil, false
	}
	return entities[0], true
}
