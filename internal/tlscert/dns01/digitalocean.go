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

const doDefaultEndpoint = "https://api.digitalocean.com/v2"

type digitalOceanProvider struct {
	endpoint string
	token    string
	client   *http.Client
}

type doRecord struct {
	ID       int64   `json:"id,omitempty"`
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Data     string  `json:"data"`
	TTL      int     `json:"ttl"`
	Priority *uint16 `json:"priority,omitempty"`
	Port     *uint16 `json:"port,omitempty"`
	Weight   *uint16 `json:"weight,omitempty"`
}

func newDigitalOcean(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	tok, err := requireCred(cfg, "api_token")
	if err != nil {
		return nil, err
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["endpoint"], doDefaultEndpoint)
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	return &digitalOceanProvider{endpoint: ep, token: tok, client: httpClient(allowInternal)}, nil
}

func (p *digitalOceanProvider) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + p.token}
}

func (p *digitalOceanProvider) Verify(ctx context.Context) error {
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/account", p.headers(), nil, nil)
	return err
}

func (p *digitalOceanProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	items, err := p.listDORecords(ctx, z, url.Values{})
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(items))
	for i := range items {
		lr, cErr := doRecordToLibdns(z, items[i])
		if cErr == nil {
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *digitalOceanProvider) listDORecords(ctx context.Context, z string, filter url.Values) ([]doRecord, error) {
	var all []doRecord
	for page := 1; page <= 50; page++ {
		q := cloneURLValues(filter)
		q.Set("per_page", "200")
		q.Set("page", strconv.Itoa(page))
		var out struct {
			DomainRecords []doRecord `json:"domain_records"`
			Links         struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		ep := p.endpoint + "/domains/" + url.PathEscape(z) + "/records?" + q.Encode()
		if _, _, err := doJSONRequest(ctx, p.client, http.MethodGet, ep, p.headers(), nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.DomainRecords...)
		if strings.TrimSpace(out.Links.Pages.Next) == "" || len(out.DomainRecords) == 0 {
			break
		}
	}
	return all, nil
}

func (p *digitalOceanProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	created := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		lr, cErr := p.createDORecord(ctx, z, norm[i])
		if cErr != nil {
			return nil, cErr
		}
		created = append(created, lr)
	}
	return created, nil
}

func (p *digitalOceanProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	grouped := groupNormalizedByKey(norm)
	out := make([]libdns.Record, 0, len(norm))
	for key, group := range grouped {
		if dErr := p.deleteDOByKey(ctx, z, key); dErr != nil {
			return nil, dErr
		}
		for i := range group {
			lr, cErr := p.createDORecord(ctx, z, group[i])
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *digitalOceanProvider) deleteDOByKey(ctx context.Context, z string, key rrsetKey) error {
	q := url.Values{}
	q.Set("type", key.Type)
	q.Set("name", key.FQDN)
	items, err := p.listDORecords(ctx, z, q)
	if err != nil {
		return err
	}
	wantRel := relName(key.FQDN, z)
	for i := range items {
		if strings.EqualFold(items[i].Type, key.Type) && strings.EqualFold(items[i].Name, wantRel) {
			ep := fmt.Sprintf("%s/domains/%s/records/%d", p.endpoint, url.PathEscape(z), items[i].ID)
			if _, _, dErr := doJSONRequest(ctx, p.client, http.MethodDelete, ep, p.headers(), nil, nil); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func (p *digitalOceanProvider) createDORecord(ctx context.Context, z string, n normalizedRR) (libdns.Record, error) {
	payload, err := buildDOPayload(n)
	if err != nil {
		return nil, err
	}
	var out struct {
		DomainRecord doRecord `json:"domain_record"`
	}
	if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/domains/"+url.PathEscape(z)+"/records", p.headers(), payload, &out); err != nil {
		return nil, err
	}
	return doRecordToLibdns(z, out.DomainRecord)
}

func (p *digitalOceanProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	var deleted []libdns.Record
	for i := range norm {
		ids, listErr := p.matchingIDs(ctx, z, norm[i])
		if listErr != nil {
			return nil, listErr
		}
		for _, id := range ids {
			ep := fmt.Sprintf("%s/domains/%s/records/%d", p.endpoint, url.PathEscape(z), id)
			if _, _, dErr := doJSONRequest(ctx, p.client, http.MethodDelete, ep, p.headers(), nil, nil); dErr != nil {
				return nil, dErr
			}
			lr, cErr := toConcreteLibdnsRecord(z, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, id)
			if cErr != nil {
				return nil, cErr
			}
			deleted = append(deleted, lr)
		}
	}
	return deleted, nil
}

func (p *digitalOceanProvider) matchingIDs(ctx context.Context, z string, n normalizedRR) ([]int64, error) {
	if id, ok := doProviderDataID(n.Raw); ok {
		return []int64{id}, nil
	}
	q := url.Values{}
	q.Set("type", n.Type)
	q.Set("name", n.FQDN)
	items, err := p.listDORecords(ctx, z, q)
	if err != nil {
		return nil, err
	}
	wantVal := formatProviderRecordValue(n, false, false)
	var ids []int64
	for i := range items {
		if !strings.EqualFold(items[i].Name, n.RelName) {
			continue
		}
		if n.Data == "" || strings.EqualFold(doCanonicalData(items[i]), wantVal) {
			ids = append(ids, items[i].ID)
		}
	}
	return ids, nil
}

func doProviderDataID(r libdns.Record) (int64, bool) {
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
	if id, ok := raw.(int64); ok && id > 0 {
		return id, true
	}
	return 0, false
}

func buildDOPayload(n normalizedRR) (doRecord, error) {
	if n.Type == "TLSA" || n.Type == "HTTPS" {
		return doRecord{}, fmt.Errorf("dns01: digitalocean API does not support %s records", n.Type)
	}
	rec := doRecord{Type: n.Type, Name: n.RelName, TTL: n.TTL}
	switch n.Type {
	case "TXT":
		rec.Data = n.Text
	case "MX":
		pref := n.Priority
		rec.Priority = &pref
		rec.Data = maybeDot(n.Target, true)
	case "CNAME":
		rec.Data = maybeDot(n.Target, true)
	case "SRV":
		prio, weight, port := n.Priority, n.Weight, n.Port
		rec.Priority = &prio
		rec.Weight = &weight
		rec.Port = &port
		rec.Data = maybeDot(n.Target, true)
	default:
		rec.Data = n.Data
	}
	return rec, nil
}

func doRecordToLibdns(zone string, item doRecord) (libdns.Record, error) {
	return toConcreteLibdnsRecord(zone, item.Name, item.Type, item.TTL, doCanonicalData(item), item.ID)
}

func doCanonicalData(item doRecord) string {
	switch strings.ToUpper(item.Type) {
	case "MX":
		return fmt.Sprintf("%d %s", uint16PtrVal(item.Priority), normalizeTargetHost(item.Data))
	case "SRV":
		return fmt.Sprintf("%d %d %d %s",
			uint16PtrVal(item.Priority), uint16PtrVal(item.Weight), uint16PtrVal(item.Port),
			normalizeTargetHost(item.Data))
	case "CNAME":
		return normalizeTargetHost(item.Data)
	case "TXT":
		return unquoteJoinedTXT(item.Data)
	default:
		return strings.TrimSpace(item.Data)
	}
}

func uint16PtrVal(p *uint16) uint16 {
	if p == nil {
		return 0
	}
	return *p
}
