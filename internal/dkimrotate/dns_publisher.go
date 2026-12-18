package dkimrotate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

// DNSPublisher mutates DKIM selector TXT records via a configured DNS provider.
type DNSPublisher interface {
	PublishTXT(ctx context.Context, provider directory.ACMEDNSProvider, domain, selector, value string) error
	DeleteTXT(ctx context.Context, provider directory.ACMEDNSProvider, domain, selector, value string) error
	RevokeTXT(ctx context.Context, provider directory.ACMEDNSProvider, domain, selector, keyType, oldValue string) error
}

type libdnsPublisher struct{}

// NewLibDNSPublisher constructs a DNSPublisher backed by built-in dns01 libdns providers.
func NewLibDNSPublisher() DNSPublisher {
	return libdnsPublisher{}
}

func buildProvider(cfg directory.ACMEDNSProvider) (dns01.Provider, error) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provider), directory.ACMEDNSProviderAcmeDNS) {
		return nil, errors.New("dkimrotate: acmedns provider only supports _acme-challenge records")
	}
	if !cfg.Enabled {
		return nil, fmt.Errorf("dkimrotate: dns provider %q is disabled", cfg.Name)
	}
	return dns01.Build(cfg)
}

func dkimZoneAndName(domain, selector string) (string, string) {
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")) + "."
	rel := strings.ToLower(strings.TrimSpace(selector)) + "._domainkey"
	return zone, rel
}

func providerTTL(cfg directory.ACMEDNSProvider) time.Duration {
	if cfg.TTLSeconds > 0 {
		return time.Duration(cfg.TTLSeconds) * time.Second
	}
	return 120 * time.Second
}

func (libdnsPublisher) PublishTXT(ctx context.Context, providerCfg directory.ACMEDNSProvider, domain, selector, value string) error {
	prov, err := buildProvider(providerCfg)
	if err != nil {
		return err
	}
	zone, rel := dkimZoneAndName(domain, selector)
	rec := libdns.TXT{Name: rel, TTL: providerTTL(providerCfg), Text: value}
	_, err = prov.AppendRecords(ctx, zone, []libdns.Record{rec})
	return err
}

func (libdnsPublisher) DeleteTXT(ctx context.Context, providerCfg directory.ACMEDNSProvider, domain, selector, value string) error {
	prov, err := buildProvider(providerCfg)
	if err != nil {
		return err
	}
	zone, rel := dkimZoneAndName(domain, selector)
	rec := libdns.TXT{Name: rel, TTL: providerTTL(providerCfg), Text: value}
	_, err = prov.DeleteRecords(ctx, zone, []libdns.Record{rec})
	return err
}

// RevokeTXT replaces the old TXT record with an empty p= DKIM revocation record (RFC 6376 section 3.6.1).
func (p libdnsPublisher) RevokeTXT(ctx context.Context, providerCfg directory.ACMEDNSProvider, domain, selector, keyType, oldValue string) error {
	prov, err := buildProvider(providerCfg)
	if err != nil {
		return err
	}
	zone, rel := dkimZoneAndName(domain, selector)
	ttl := providerTTL(providerCfg)
	if strings.TrimSpace(oldValue) != "" {
		if _, dErr := prov.DeleteRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: rel, TTL: ttl, Text: oldValue}}); dErr != nil {
			return dErr
		}
	}
	alg := "rsa"
	if strings.EqualFold(strings.TrimSpace(keyType), "ed25519") {
		alg = "ed25519"
	}
	revoked := fmt.Sprintf("v=DKIM1; k=%s; p=", alg)
	_, err = prov.AppendRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: rel, TTL: ttl, Text: revoked}})
	return err
}
