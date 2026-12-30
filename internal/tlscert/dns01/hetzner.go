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
	ID       string  `json:"id,omitempty"`
	ZoneID   string  `json:"zone_id"`
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	TTL      int     `json:"ttl"`
	Priority *uint16 `json:"priority,omitempty"`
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

func (p *hetznerProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	if p.mode == "legacy" {
		return p.getLegacyRecords(ctx, zone)
	}
	return p.getCloudRecords(ctx, zone)
}

func (p *hetznerProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	if p.mode == "legacy" {
		return p.appendLegacy(ctx, zone, norm)
	}
	return p.mutateCloud(ctx, zone, norm, false)
}

func (p *hetznerProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	if p.mode == "legacy" {
		return p.setLegacy(ctx, zone, norm)
	}
	return p.mutateCloud(ctx, zone, norm, true)
}

func (p *hetznerProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	if p.mode == "legacy" {
		return p.deleteLegacy(ctx, zone, norm)
	}
	return p.deleteCloud(ctx, zone, norm)
}

func (p *hetznerProvider) getCloudRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	ep := fmt.Sprintf("%s/zones/%s/rrsets", p.endpoint, url.PathEscape(z))
	var resp struct {
		RRSets []hetznerCloudRRSet `json:"rrsets"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, ep, p.headers(), nil, &resp); err != nil {
		return nil, err
	}
	var out []libdns.Record
	for i := range resp.RRSets {
		s := resp.RRSets[i]
		for _, rec := range s.Records {
			lr, err := toConcreteLibdnsRecord(z, s.Name, s.Type, s.TTL, rec.Value, nil)
			if err == nil {
				out = append(out, lr)
			}
		}
	}
	return out, nil
}

func (p *hetznerProvider) mutateCloud(ctx context.Context, zone string, norm []normalizedRR, replace bool) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	grouped := groupNormalizedByKey(norm)
	out := make([]libdns.Record, 0, len(norm))
	for key, group := range grouped {
		name := relName(key.FQDN, z)
		vals := extractNormalizedValues(group, true, true)
		if !replace {
			cur, err := p.getCloudRRSetValues(ctx, z, name, key.Type)
			if err != nil {
				return nil, err
			}
			vals = mergeStringSet(cur, vals)
		}
		if err := p.setCloudRRSet(ctx, z, name, key.Type, group[0].TTL, vals); err != nil {
			return nil, err
		}
		for i := range group {
			lr, cErr := toConcreteLibdnsRecord(z, name, key.Type, group[0].TTL, group[i].Data, nil)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *hetznerProvider) deleteCloud(ctx context.Context, zone string, norm []normalizedRR) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	grouped := groupNormalizedByKey(norm)
	var out []libdns.Record
	for key, group := range grouped {
		name := relName(key.FQDN, z)
		cur, err := p.getCloudRRSetValues(ctx, z, name, key.Type)
		if err != nil {
			return nil, err
		}
		kept, deleted := subtractNormalizedValues(cur, extractNormalizedValues(group, true, true))
		if len(deleted) == 0 {
			continue
		}
		if err := p.setCloudRRSet(ctx, z, name, key.Type, group[0].TTL, kept); err != nil {
			return nil, err
		}
		for _, v := range deleted {
			lr, cErr := toConcreteLibdnsRecord(z, name, key.Type, group[0].TTL, v, nil)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *hetznerProvider) getCloudRRSetValues(ctx context.Context, z, name, rrType string) ([]string, error) {
	ep := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s", p.endpoint, url.PathEscape(z), url.PathEscape(name), url.PathEscape(rrType))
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
		vals = append(vals, rec.Value)
	}
	return vals, nil
}

func (p *hetznerProvider) setCloudRRSet(ctx context.Context, z, name, rrType string, ttl int, vals []string) error {
	base := fmt.Sprintf("%s/zones/%s/rrsets/%s/%s", p.endpoint, url.PathEscape(z), url.PathEscape(name), url.PathEscape(rrType))
	if len(vals) == 0 {
		status, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, base, p.headers(), nil, nil)
		if err != nil && status != http.StatusNotFound {
			return err
		}
		return nil
	}
	recs := make([]hetznerCloudRecord, 0, len(vals))
	for _, v := range vals {
		recs = append(recs, hetznerCloudRecord{Value: v})
	}
	payload := map[string]any{"records": recs}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, base+"/actions/set_records", p.headers(), payload, nil); err == nil {
		return nil
	}
	createPayload := hetznerCloudRRSet{Name: name, Type: rrType, TTL: ttl, Records: recs}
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

func (p *hetznerProvider) listLegacyRecords(ctx context.Context, zid string) ([]hetznerLegacyRecord, error) {
	var all struct {
		Records []hetznerLegacyRecord `json:"records"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/records?zone_id="+url.QueryEscape(zid), p.headers(), nil, &all); err != nil {
		return nil, err
	}
	return all.Records, nil
}

func (p *hetznerProvider) getLegacyRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	items, err := p.listLegacyRecords(ctx, zid)
	if err != nil {
		return nil, err
	}
	var out []libdns.Record
	for i := range items {
		lr, cErr := toConcreteLibdnsRecord(zone, items[i].Name, items[i].Type, items[i].TTL, items[i].Value, items[i].ID)
		if cErr == nil {
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *hetznerProvider) appendLegacy(ctx context.Context, zone string, norm []normalizedRR) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		lr, cErr := p.createLegacyRecord(ctx, zid, zone, norm[i])
		if cErr != nil {
			return nil, cErr
		}
		out = append(out, lr)
	}
	return out, nil
}

func (p *hetznerProvider) setLegacy(ctx context.Context, zone string, norm []normalizedRR) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	existing, err := p.listLegacyRecords(ctx, zid)
	if err != nil {
		return nil, err
	}
	grouped := groupNormalizedByKey(norm)
	out := make([]libdns.Record, 0, len(norm))
	for key, group := range grouped {
		if dErr := p.deleteLegacyMatchingKey(ctx, zone, existing, key); dErr != nil {
			return nil, dErr
		}
		for i := range group {
			lr, cErr := p.createLegacyRecord(ctx, zid, zone, group[i])
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *hetznerProvider) deleteLegacyMatchingKey(ctx context.Context, zone string, existing []hetznerLegacyRecord, key rrsetKey) error {
	wantRel := relName(key.FQDN, zone)
	for i := range existing {
		if strings.EqualFold(existing[i].Type, key.Type) && strings.EqualFold(existing[i].Name, wantRel) {
			if _, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, p.endpoint+"/records/"+url.PathEscape(existing[i].ID), p.headers(), nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *hetznerProvider) createLegacyRecord(ctx context.Context, zid, zone string, n normalizedRR) (libdns.Record, error) {
	if n.Type == "HTTPS" {
		return nil, fmt.Errorf("dns01: hetzner legacy API does not support HTTPS records")
	}
	payload := hetznerLegacyRecord{
		ZoneID: zid,
		Type:   n.Type,
		Name:   n.RelName,
		Value:  formatProviderRecordValue(n, false, n.Type == "CNAME" || n.Type == "MX" || n.Type == "SRV"),
		TTL:    n.TTL,
	}
	var resp struct {
		Record hetznerLegacyRecord `json:"record"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/records", p.headers(), payload, &resp); err != nil {
		return nil, err
	}
	return toConcreteLibdnsRecord(zone, resp.Record.Name, resp.Record.Type, resp.Record.TTL, resp.Record.Value, resp.Record.ID)
}

func (p *hetznerProvider) deleteLegacy(ctx context.Context, zone string, norm []normalizedRR) ([]libdns.Record, error) {
	zid, err := p.legacyZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	existing, err := p.listLegacyRecords(ctx, zid)
	if err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for i := range norm {
		ids := legacyMatchingIDs(existing, zone, norm[i])
		for _, id := range ids {
			if _, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, p.endpoint+"/records/"+url.PathEscape(id), p.headers(), nil, nil); err != nil {
				return nil, err
			}
			lr, cErr := toConcreteLibdnsRecord(zone, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, id)
			if cErr != nil {
				return nil, cErr
			}
			deleted = append(deleted, lr)
		}
	}
	return deleted, nil
}

func legacyMatchingIDs(existing []hetznerLegacyRecord, zone string, target normalizedRR) []string {
	if id, ok := cfProviderDataID(target.Raw); ok {
		return []string{id}
	}
	wantRel := relName(target.FQDN, zone)
	wantVal := formatProviderRecordValue(target, false, false)
	var ids []string
	for i := range existing {
		rec := existing[i]
		if !strings.EqualFold(rec.Type, target.Type) || !strings.EqualFold(rec.Name, wantRel) {
			continue
		}
		if target.Data == "" || strings.EqualFold(normalizeLegacyValue(rec.Type, rec.Value), wantVal) {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}

func normalizeLegacyValue(rrType, val string) string {
	switch strings.ToUpper(rrType) {
	case "TXT":
		return unquoteJoinedTXT(val)
	case "CNAME":
		return normalizeTargetHost(val)
	case "MX":
		pref, target, err := parseMXData(val)
		if err == nil {
			return fmt.Sprintf("%d %s", pref, target)
		}
	case "SRV":
		prio, w, port, target, err := parseSRVData(val)
		if err == nil {
			return fmt.Sprintf("%d %d %d %s", prio, w, port, target)
		}
	}
	return strings.TrimSpace(val)
}
