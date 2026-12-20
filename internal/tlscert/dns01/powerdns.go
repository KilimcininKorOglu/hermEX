package dns01

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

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

func (p *powerDNSProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	sets, err := p.loadZoneRRSets(ctx, zone)
	if err != nil {
		return nil, err
	}
	var out []libdns.Record
	for i := range sets {
		s := sets[i]
		name := strings.TrimSuffix(s.Name, ".")
		for _, r := range s.Records {
			if r.Disabled {
				continue
			}
			lr, cErr := toConcreteLibdnsRecord(zone, name, s.Type, s.TTL, r.Content, nil)
			if cErr == nil {
				out = append(out, lr)
			}
		}
	}
	return out, nil
}

func (p *powerDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	return p.mutateRRSets(ctx, zone, norm, false)
}

func (p *powerDNSProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	return p.mutateRRSets(ctx, zone, norm, true)
}

func (p *powerDNSProvider) mutateRRSets(ctx context.Context, zone string, norm []normalizedRR, replace bool) ([]libdns.Record, error) {
	var curMap map[rrsetKey][]string
	if !replace {
		var err error
		curMap, err = p.loadZoneRRMap(ctx, zone)
		if err != nil {
			return nil, err
		}
	}
	grouped := groupNormalizedByKey(norm)
	sets := make([]pdnsRRSet, 0, len(grouped))
	out := make([]libdns.Record, 0, len(norm))
	for key, group := range grouped {
		vals := extractNormalizedValues(group, true, true)
		if !replace {
			vals = mergeStringSet(curMap[key], vals)
		}
		sets = append(sets, buildPowerDNSReplaceSet(key.FQDN, key.Type, group[0].TTL, vals))
		for i := range group {
			lr, cErr := toConcreteLibdnsRecord(zone, key.FQDN, key.Type, group[0].TTL, group[i].Data, nil)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, lr)
		}
	}
	if err := p.patchRRSets(ctx, zone, sets); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *powerDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	curMap, err := p.loadZoneRRMap(ctx, zone)
	if err != nil {
		return nil, err
	}
	grouped := groupNormalizedByKey(norm)
	var sets []pdnsRRSet
	var deleted []libdns.Record
	for key, group := range grouped {
		kept, removed := subtractNormalizedValues(curMap[key], extractNormalizedValues(group, true, true))
		if len(removed) == 0 {
			continue
		}
		if len(kept) == 0 {
			sets = append(sets, pdnsRRSet{Name: key.FQDN + ".", Type: key.Type, ChangeType: "DELETE"})
		} else {
			sets = append(sets, buildPowerDNSReplaceSet(key.FQDN, key.Type, group[0].TTL, kept))
		}
		for _, v := range removed {
			lr, cErr := toConcreteLibdnsRecord(zone, key.FQDN, key.Type, group[0].TTL, v, nil)
			if cErr != nil {
				return nil, cErr
			}
			deleted = append(deleted, lr)
		}
	}
	if err := p.patchRRSets(ctx, zone, sets); err != nil {
		return nil, err
	}
	return deleted, nil
}

func (p *powerDNSProvider) loadZoneRRSets(ctx context.Context, zone string) ([]pdnsRRSet, error) {
	var resp struct {
		RRSets []pdnsRRSet `json:"rrsets"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.zoneEndpoint(zone), p.headers(), nil, &resp); err != nil {
		return nil, err
	}
	return resp.RRSets, nil
}

func (p *powerDNSProvider) loadZoneRRMap(ctx context.Context, zone string) (map[rrsetKey][]string, error) {
	sets, err := p.loadZoneRRSets(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make(map[rrsetKey][]string)
	for i := range sets {
		s := sets[i]
		key := rrsetKey{FQDN: strings.ToLower(strings.TrimSuffix(s.Name, ".")), Type: strings.ToUpper(s.Type)}
		for _, r := range s.Records {
			if !r.Disabled {
				out[key] = append(out[key], r.Content)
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

func buildPowerDNSReplaceSet(fqdn, rrType string, ttl int, vals []string) pdnsRRSet {
	recs := make([]pdnsRecord, 0, len(vals))
	for _, v := range vals {
		recs = append(recs, pdnsRecord{Content: v})
	}
	return pdnsRRSet{Name: fqdn + ".", Type: rrType, TTL: ttl, ChangeType: "REPLACE", Records: recs}
}
