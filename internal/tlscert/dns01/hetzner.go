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

const (
	hetznerCloudEndpoint  = "https://api.hetzner.cloud/v1"
	hetznerLegacyEndpoint = "https://dns.hetzner.com/api/v1"
)

type hetznerProvider struct {
	mode     string // "cloud" or "legacy"
	endpoint string
	token    string
	client   *http.Client
}

type hetznerCloudRecord struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type hetznerCloudRRSet struct {
	Name    string               `json:"name"`
	Type    string               `json:"type"`
	TTL     int                  `json:"ttl,omitempty"`
	Records []hetznerCloudRecord `json:"records"`
}

type hetznerLegacyRecord struct {
	ID     string `json:"id,omitempty"`
	ZoneID string `json:"zone_id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	TTL    int    `json:"ttl"`
}

func newHetzner(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	tok, err := requireCred(cfg, "api_token")
	if err != nil {
		return nil, err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Config["mode"]))
	if mode == "" {
		mode = "cloud"
	}
	defEP := hetznerCloudEndpoint
	if mode == "legacy" {
		defEP = hetznerLegacyEndpoint
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["endpoint"], defEP)
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	return &hetznerProvider{mode: mode, endpoint: ep, token: tok, client: httpClient(allowInternal)}, nil
}

func (p *hetznerProvider) headers() map[string]string {
	if p.mode == "legacy" {
		return map[string]string{"Auth-API-Token": p.token}
	}
	return map[string]string{"Authorization": "Bearer " + p.token}
}

func (p *hetznerProvider) Verify(ctx context.Context) error {
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/zones", p.headers(), nil, nil)
	return err
}

func (p *hetznerProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	if p.mode == "legacy" {
		return p.appendLegacy(ctx, zone, txts)
	}
	return p.appendCloud(ctx, zone, txts)
}

func (p *hetznerProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	if p.mode == "legacy" {
		return p.deleteLegacy(ctx, zone, txts)
	}
	return p.deleteCloud(ctx, zone, txts)
}

func (p *hetznerProvider) appendCloud(ctx context.Context, zone string, txts []libdns.TXT) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	byName := groupTXTByRelName(txts, z)
	out := make([]libdns.Record, 0, len(txts))
	for name, group := range byName {
		cur, err := p.getCloudTXTValues(ctx, z, name)
		if err != nil {
			return nil, err
		}
		vals := mergeTXTValues(cur, extractTXTTexts(group))
		ttl := recordTTLSeconds(group[0].RR(), defaultHTTPTTL)
		if err := p.setCloudTXTRRSet(ctx, z, name, ttl, vals); err != nil {
			return nil, err
		}
		for _, r := range group {
			out = append(out, libdns.TXT{Name: name, TTL: time.Duration(ttl) * time.Second, Text: r.Text})
		}
	}
	return out, nil
}

func (p *hetznerProvider) deleteCloud(ctx context.Context, zone string, txts []libdns.TXT) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	byName := groupTXTByRelName(txts, z)
	var out []libdns.Record
	for name, group := range byName {
		cur, err := p.getCloudTXTValues(ctx, z, name)
		if err != nil {
			return nil, err
		}
		kept, deleted := subtractTXTValues(cur, extractTXTTexts(group))
		if len(deleted) == 0 {
			continue
		}
		if err := p.setCloudTXTRRSet(ctx, z, name, recordTTLSeconds(group[0].RR(), defaultHTTPTTL), kept); err != nil {
			return nil, err
		}
		for _, v := range deleted {
			out = append(out, libdns.TXT{Name: name, Text: v})
		}
	}
	return out, nil
}

func (p *hetznerProvider) getCloudTXTValues(ctx context.Context, z, name string) ([]string, error) {
	ep := fmt.Sprintf("%s/zones/%s/rrsets/%s/TXT", p.endpoint, url.PathEscape(z), url.PathEscape(name))
	var resp struct {
		RRSet hetznerCloudRRSet `json:"rrset"`
	}
	status, _, err := doJSONRequest(ctx, p.client, http.MethodGet, ep, p.headers(), nil, &resp)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	vals := make([]string, 0, len(resp.RRSet.Records))
	for _, rec := range resp.RRSet.Records {
		vals = append(vals, unquoteTXTValue(rec.Value))
	}
	return vals, nil
}

func (p *hetznerProvider) setCloudTXTRRSet(ctx context.Context, z, name string, ttl int, vals []string) error {
	base := fmt.Sprintf("%s/zones/%s/rrsets/%s/TXT", p.endpoint, url.PathEscape(z), url.PathEscape(name))
	if len(vals) == 0 {
		status, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, base, p.headers(), nil, nil)
		if err != nil && status != http.StatusNotFound {
			return err
		}
		return nil
	}
	recs := make([]hetznerCloudRecord, 0, len(vals))
	for _, v := range vals {
		recs = append(recs, hetznerCloudRecord{Value: quoteTXTValue(v)})
	}
	payload := map[string]any{"records": recs}
	_, _, err := doJSONRequest(ctx, p.client, http.MethodPost, base+"/actions/set_records", p.headers(), payload, nil)
	if err == nil {
		return nil
	}
	createPayload := hetznerCloudRRSet{Name: name, Type: "TXT", TTL: ttl, Records: recs}
	_, _, cErr := doJSONRequest(ctx, p.client, http.MethodPost, fmt.Sprintf("%s/zones/%s/rrsets", p.endpoint, url.PathEscape(z)), p.headers(), createPayload, nil)
	return cErr
}

func (p *hetznerProvider) legacyZoneID(ctx context.Context, zone string) (string, error) {
	var out struct {
		Zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"zones"`
	}
	u := p.endpoint + "/zones?name=" + url.QueryEscape(normalizeZone(zone))
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, u, p.headers(), nil, &out); err != nil {
		return "", err
	}
	for _, z := range out.Zones {
		if strings.EqualFold(z.Name, normalizeZone(zone)) {
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("hetzner legacy: zone %q not found", zone)
}

func (p *hetznerProvider) appendLegacy(ctx context.Context, zone string, txts []libdns.TXT) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		payload := hetznerLegacyRecord{
			ZoneID: zid,
			Type:   "TXT",
			Name:   relName(r.Name, zone),
			Value:  r.Text,
			TTL:    recordTTLSeconds(r.RR(), defaultHTTPTTL),
		}
		var resp struct {
			Record hetznerLegacyRecord `json:"record"`
		}
		if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/records", p.headers(), payload, &resp); err != nil {
			return nil, err
		}
		out = append(out, libdns.TXT{Name: resp.Record.Name, TTL: time.Duration(resp.Record.TTL) * time.Second, Text: resp.Record.Value, ProviderData: resp.Record.ID})
	}
	return out, nil
}

func (p *hetznerProvider) deleteLegacy(ctx context.Context, zone string, txts []libdns.TXT) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var all struct {
		Records []hetznerLegacyRecord `json:"records"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/records?zone_id="+url.QueryEscape(zid), p.headers(), nil, &all); err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for _, r := range txts {
		ids := legacyMatchingIDs(all.Records, zone, r)
		for _, id := range ids {
			if _, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, p.endpoint+"/records/"+url.PathEscape(id), p.headers(), nil, nil); err != nil {
				return nil, err
			}
			deleted = append(deleted, libdns.TXT{Name: relName(r.Name, zone), Text: r.Text, ProviderData: id})
		}
	}
	return deleted, nil
}

func legacyMatchingIDs(existing []hetznerLegacyRecord, zone string, target libdns.TXT) []string {
	if id, ok := target.ProviderData.(string); ok && strings.TrimSpace(id) != "" {
		return []string{strings.TrimSpace(id)}
	}
	wantRel := relName(target.Name, zone)
	var ids []string
	for _, rec := range existing {
		if strings.EqualFold(rec.Type, "TXT") && strings.EqualFold(rec.Name, wantRel) && (target.Text == "" || rec.Value == target.Text) {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}

func groupTXTByRelName(txts []libdns.TXT, zone string) map[string][]libdns.TXT {
	grouped := make(map[string][]libdns.TXT)
	for _, t := range txts {
		n := relName(t.Name, zone)
		grouped[n] = append(grouped[n], t)
	}
	return grouped
}

func extractTXTTexts(txts []libdns.TXT) []string {
	out := make([]string, 0, len(txts))
	for _, t := range txts {
		out = append(out, t.Text)
	}
	return out
}
