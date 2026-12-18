package dns01

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

type powerDNSProvider struct {
	serverURL string
	serverID  string
	apiKey    string
	client    *http.Client
}

type pdnsRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type pdnsRRSet struct {
	Name       string       `json:"name"`
	Type       string       `json:"type"`
	TTL        int          `json:"ttl,omitempty"`
	ChangeType string       `json:"changetype,omitempty"`
	Records    []pdnsRecord `json:"records"`
}

func newPowerDNS(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	key, err := requireCred(cfg, "api_key")
	if err != nil {
		return nil, err
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["server_url"], "")
	if ep == "" {
		return nil, fmt.Errorf("dns01: powerdns requires server_url")
	}
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	sid := strings.TrimSpace(cfg.Config["server_id"])
	if sid == "" {
		sid = "localhost"
	}
	return &powerDNSProvider{serverURL: ep, serverID: sid, apiKey: key, client: httpClient(allowInternal)}, nil
}

func (p *powerDNSProvider) headers() map[string]string {
	return map[string]string{"X-API-Key": p.apiKey}
}

func (p *powerDNSProvider) zoneEndpoint(zone string) string {
	zDot := normalizeZone(zone) + "."
	return fmt.Sprintf("%s/api/v1/servers/%s/zones/%s", p.serverURL, url.PathEscape(p.serverID), url.PathEscape(zDot))
}

func (p *powerDNSProvider) Verify(ctx context.Context) error {
	ep := fmt.Sprintf("%s/api/v1/servers/%s/zones", p.serverURL, url.PathEscape(p.serverID))
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, ep, p.headers(), nil, nil)
	return err
}

func (p *powerDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	current, err := p.loadZoneTXTs(ctx, zone)
	if err != nil {
		return nil, err
	}
	grouped := groupTXTByFQDN(txts, zone)
	sets := make([]pdnsRRSet, 0, len(grouped))
	var created []libdns.Record
	for fqdn, group := range grouped {
		merged := mergeTXTValues(current[fqdn], extractTXTTexts(group))
		ttl := recordTTLSeconds(group[0].RR(), defaultHTTPTTL)
		sets = append(sets, buildPowerDNSReplaceSet(fqdn, ttl, merged))
		for _, r := range group {
			created = append(created, libdns.TXT{Name: relName(fqdn, zone), TTL: time.Duration(ttl) * time.Second, Text: r.Text})
		}
	}
	if err := p.patchRRSets(ctx, zone, sets); err != nil {
		return nil, err
	}
	return created, nil
}

func (p *powerDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	current, err := p.loadZoneTXTs(ctx, zone)
	if err != nil {
		return nil, err
	}
	grouped := groupTXTByFQDN(txts, zone)
	var sets []pdnsRRSet
	var deleted []libdns.Record
	for fqdn, group := range grouped {
		kept, removed := subtractTXTValues(current[fqdn], extractTXTTexts(group))
		if len(removed) == 0 {
			continue
		}
		if len(kept) == 0 {
			sets = append(sets, pdnsRRSet{Name: fqdn + ".", Type: "TXT", ChangeType: "DELETE"})
		} else {
			ttl := recordTTLSeconds(group[0].RR(), defaultHTTPTTL)
			sets = append(sets, buildPowerDNSReplaceSet(fqdn, ttl, kept))
		}
		for _, v := range removed {
			deleted = append(deleted, libdns.TXT{Name: relName(fqdn, zone), Text: v})
		}
	}
	if len(sets) == 0 {
		return nil, nil
	}
	if err := p.patchRRSets(ctx, zone, sets); err != nil {
		return nil, err
	}
	return deleted, nil
}

func (p *powerDNSProvider) loadZoneTXTs(ctx context.Context, zone string) (map[string][]string, error) {
	var resp struct {
		RRSets []pdnsRRSet `json:"rrsets"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.zoneEndpoint(zone), p.headers(), nil, &resp); err != nil {
		return nil, err
	}
	out := make(map[string][]string)
	for _, s := range resp.RRSets {
		if !strings.EqualFold(s.Type, "TXT") {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(s.Name, "."))
		for _, r := range s.Records {
			if !r.Disabled {
				out[key] = append(out[key], unquoteTXTValue(r.Content))
			}
		}
	}
	return out, nil
}

func (p *powerDNSProvider) patchRRSets(ctx context.Context, zone string, sets []pdnsRRSet) error {
	if len(sets) == 0 {
		return nil
	}
	payload := map[string]any{"rrsets": sets}
	_, _, err := doJSONRequest(ctx, p.client, http.MethodPatch, p.zoneEndpoint(zone), p.headers(), payload, nil)
	return err
}

func buildPowerDNSReplaceSet(fqdn string, ttl int, vals []string) pdnsRRSet {
	recs := make([]pdnsRecord, 0, len(vals))
	for _, v := range vals {
		recs = append(recs, pdnsRecord{Content: quoteTXTValue(v)})
	}
	return pdnsRRSet{Name: fqdn + ".", Type: "TXT", TTL: ttl, ChangeType: "REPLACE", Records: recs}
}

func groupTXTByFQDN(txts []libdns.TXT, zone string) map[string][]libdns.TXT {
	grouped := make(map[string][]libdns.TXT)
	for _, t := range txts {
		key := absFQDN(t.Name, zone)
		grouped[key] = append(grouped[key], t)
	}
	return grouped
}
