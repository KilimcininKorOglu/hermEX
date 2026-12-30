package dns01

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

const cloudflareDefaultEndpoint = "https://api.cloudflare.com/client/v4"

type cloudflareProvider struct {
	endpoint string
	token    string
	zoneID   string
	client   *http.Client
}

type cfEnvelope[T any] struct {
	Success    bool          `json:"success"`
	Errors     []cfError     `json:"errors"`
	Result     T             `json:"result"`
	ResultInfo *cfResultInfo `json:"result_info,omitempty"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfRecord struct {
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content,omitempty"`
	TTL      int            `json:"ttl"`
	Priority *uint16        `json:"priority,omitempty"`
	Proxied  *bool          `json:"proxied,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

func newCloudflare(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	tok, err := requireCred(cfg, "api_token")
	if err != nil {
		return nil, err
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["endpoint"], cloudflareDefaultEndpoint)
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	return &cloudflareProvider{
		endpoint: ep,
		token:    tok,
		zoneID:   strings.TrimSpace(cfg.Config["zone_id"]),
		client:   httpClient(allowInternal),
	}, nil
}

func (p *cloudflareProvider) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + p.token}
}

func (p *cloudflareProvider) Verify(ctx context.Context) error {
	var out cfEnvelope[map[string]any]
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/user/tokens/verify", p.headers(), nil, &out); err != nil {
		return err
	}
	if !out.Success {
		return fmt.Errorf("cloudflare verify failed: %+v", out.Errors)
	}
	return nil
}

func (p *cloudflareProvider) resolveZoneID(ctx context.Context, zone string) (string, error) {
	if p.zoneID != "" {
		return p.zoneID, nil
	}
	u := p.endpoint + "/zones?name=" + url.QueryEscape(normalizeZone(zone))
	var out cfEnvelope[[]cfZone]
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, u, p.headers(), nil, &out); err != nil {
		return "", err
	}
	if !out.Success || len(out.Result) == 0 {
		return "", fmt.Errorf("cloudflare: zone %q not found", zone)
	}
	return out.Result[0].ID, nil
}

func (p *cloudflareProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	raw, err := p.listCFRecords(ctx, zid, url.Values{})
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(raw))
	for i := range raw {
		rec, cErr := cfRecordToLibdns(zone, raw[i])
		if cErr != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func (p *cloudflareProvider) listCFRecords(ctx context.Context, zid string, filter url.Values) ([]cfRecord, error) {
	var all []cfRecord
	for page := 1; page <= 50; page++ {
		q := cloneURLValues(filter)
		q.Set("per_page", "100")
		q.Set("page", strconv.Itoa(page))
		var out cfEnvelope[[]cfRecord]
		if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/zones/"+zid+"/dns_records?"+q.Encode(), p.headers(), nil, &out); err != nil {
			return nil, err
		}
		if !out.Success {
			return nil, fmt.Errorf("cloudflare list records failed: %+v", out.Errors)
		}
		all = append(all, out.Result...)
		if out.ResultInfo == nil || page >= out.ResultInfo.TotalPages || len(out.Result) == 0 {
			break
		}
	}
	return all, nil
}

func cloneURLValues(in url.Values) url.Values {
	out := url.Values{}
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func (p *cloudflareProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	created := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		rec, cErr := p.createCFRecord(ctx, zid, zone, norm[i])
		if cErr != nil {
			return nil, cErr
		}
		created = append(created, rec)
	}
	return created, nil
}

func (p *cloudflareProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	grouped := groupNormalizedByKey(norm)
	out := make([]libdns.Record, 0, len(norm))
	for key, desired := range grouped {
		setRecs, sErr := p.replaceCFRecordSet(ctx, zid, zone, key, desired)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, setRecs...)
	}
	return out, nil
}

func (p *cloudflareProvider) replaceCFRecordSet(ctx context.Context, zid, zone string, key rrsetKey, desired []normalizedRR) ([]libdns.Record, error) {
	q := url.Values{}
	q.Set("type", key.Type)
	q.Set("name", key.FQDN)
	existing, err := p.listCFRecords(ctx, zid, q)
	if err != nil {
		return nil, err
	}
	for i := range existing {
		if dErr := p.deleteCFRecordByID(ctx, zid, existing[i].ID); dErr != nil {
			return nil, dErr
		}
	}
	out := make([]libdns.Record, 0, len(desired))
	for i := range desired {
		rec, cErr := p.createCFRecord(ctx, zid, zone, desired[i])
		if cErr != nil {
			return nil, cErr
		}
		out = append(out, rec)
	}
	return out, nil
}

func (p *cloudflareProvider) createCFRecord(ctx context.Context, zid, zone string, n normalizedRR) (libdns.Record, error) {
	payload := buildCFPayload(n)
	var out cfEnvelope[cfRecord]
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/zones/"+zid+"/dns_records", p.headers(), payload, &out); err != nil {
		return nil, err
	}
	if !out.Success {
		return nil, fmt.Errorf("cloudflare create record failed: %+v", out.Errors)
	}
	return cfRecordToLibdns(zone, out.Result)
}

func (p *cloudflareProvider) deleteCFRecordByID(ctx context.Context, zid, id string) error {
	var out cfEnvelope[cfRecord]
	_, _, err := doJSONRequest(ctx, p.client, http.MethodDelete, p.endpoint+"/zones/"+zid+"/dns_records/"+url.PathEscape(id), p.headers(), nil, &out)
	return err
}

func (p *cloudflareProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for i := range norm {
		ids, listErr := p.matchingRecordIDs(ctx, zid, norm[i])
		if listErr != nil {
			return nil, listErr
		}
		for _, id := range ids {
			if dErr := p.deleteCFRecordByID(ctx, zid, id); dErr != nil {
				return nil, dErr
			}
			rec, cErr := toConcreteLibdnsRecord(zone, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, id)
			if cErr != nil {
				return nil, cErr
			}
			deleted = append(deleted, rec)
		}
	}
	return deleted, nil
}

func (p *cloudflareProvider) matchingRecordIDs(ctx context.Context, zid string, n normalizedRR) ([]string, error) {
	if id, ok := cfProviderDataID(n.Raw); ok {
		return []string{id}, nil
	}
	q := url.Values{}
	q.Set("type", n.Type)
	q.Set("name", n.FQDN)
	items, err := p.listCFRecords(ctx, zid, q)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(items))
	for i := range items {
		if cfRecordMatchesTarget(items[i], n) {
			ids = append(ids, items[i].ID)
		}
	}
	return ids, nil
}

func cfProviderDataID(r libdns.Record) (string, bool) {
	var raw any
	switch v := r.(type) {
	case libdns.TXT:
		raw = v.ProviderData
	case libdns.MX:
		raw = v.ProviderData
	case libdns.CNAME:
		raw = v.ProviderData
	case libdns.SRV:
		raw = v.ProviderData
	case libdns.Address:
		raw = v.ProviderData
	}
	if id, ok := raw.(string); ok && strings.TrimSpace(id) != "" {
		return strings.TrimSpace(id), true
	}
	return "", false
}

func cfRecordMatchesTarget(item cfRecord, target normalizedRR) bool {
	if target.Data == "" {
		return true
	}
	want := formatProviderRecordValue(target, false, false)
	got := cfCanonicalData(item)
	if target.Type == "HTTPS" {
		if canon, err := CanonicalHTTPSData(got); err == nil {
			got = canon
		}
		return got == want
	}
	return strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(want))
}

func buildCFPayload(n normalizedRR) cfRecord {
	unproxied := false
	rec := cfRecord{Type: n.Type, Name: n.FQDN, TTL: n.TTL}
	switch n.Type {
	case "TXT":
		rec.Content = n.Text
	case "MX":
		pref := n.Priority
		rec.Priority = &pref
		rec.Content = n.Target
	case "CNAME", "A", "AAAA":
		rec.Content = n.Data
		rec.Proxied = &unproxied
	case "SRV":
		rec.Data = map[string]any{
			"priority": n.Priority,
			"weight":   n.Weight,
			"port":     n.Port,
			"target":   n.Target,
		}
	case "TLSA":
		rec.Data = map[string]any{
			"usage":         n.Usage,
			"selector":      n.Selector,
			"matching_type": n.Matching,
			"certificate":   n.CertHex,
		}
	case "HTTPS":
		rec.Data = map[string]any{
			"priority": n.Priority,
			"target":   n.Target,
			"value":    n.HTTPSValue,
		}
	}
	return rec
}

func cfRecordToLibdns(zone string, item cfRecord) (libdns.Record, error) {
	data := cfCanonicalData(item)
	return toConcreteLibdnsRecord(zone, item.Name, item.Type, item.TTL, data, item.ID)
}

func cfCanonicalData(item cfRecord) string {
	switch strings.ToUpper(item.Type) {
	case "MX":
		pref := uint16(0)
		if item.Priority != nil {
			pref = *item.Priority
		}
		return fmt.Sprintf("%d %s", pref, normalizeTargetHost(item.Content))
	case "SRV":
		return cfSRVDataString(item)
	case "TLSA":
		return cfTLSADataString(item)
	case "HTTPS":
		return cfHTTPSDataString(item)
	case "TXT":
		return unquoteJoinedTXT(item.Content)
	default:
		return strings.TrimSpace(item.Content)
	}
}

func cfSRVDataString(item cfRecord) string {
	if len(item.Data) == 0 {
		return strings.TrimSpace(item.Content)
	}
	return fmt.Sprintf("%s %s %s %s",
		cfDataString(item.Data["priority"]),
		cfDataString(item.Data["weight"]),
		cfDataString(item.Data["port"]),
		normalizeTargetHost(cfDataString(item.Data["target"])),
	)
}

func cfTLSADataString(item cfRecord) string {
	if len(item.Data) == 0 {
		return strings.TrimSpace(item.Content)
	}
	return fmt.Sprintf("%s %s %s %s",
		cfDataString(item.Data["usage"]),
		cfDataString(item.Data["selector"]),
		cfDataString(item.Data["matching_type"]),
		strings.ToLower(strings.TrimSpace(cfDataString(item.Data["certificate"]))),
	)
}

func cfHTTPSDataString(item cfRecord) string {
	if len(item.Data) == 0 {
		return strings.TrimSpace(item.Content)
	}
	raw := fmt.Sprintf("%s %s", cfDataString(item.Data["priority"]), normalizeHTTPSTarget(cfDataString(item.Data["target"])))
	if val := strings.TrimSpace(cfDataString(item.Data["value"])); val != "" {
		raw += " " + val
	}
	return raw
}

func cfDataString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	case uint16:
		return strconv.FormatUint(uint64(t), 10)
	case uint8:
		return strconv.FormatUint(uint64(t), 10)
	default:
		return ""
	}
}
