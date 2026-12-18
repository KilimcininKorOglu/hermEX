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

const doDefaultEndpoint = "https://api.digitalocean.com/v2"

type digitalOceanProvider struct {
	endpoint string
	token    string
	client   *http.Client
}

type doRecord struct {
	ID   int64  `json:"id,omitempty"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
	TTL  int    `json:"ttl"`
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

func (p *digitalOceanProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	created := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		payload := doRecord{
			Type: "TXT",
			Name: relName(r.Name, z),
			Data: r.Text,
			TTL:  recordTTLSeconds(r.RR(), defaultHTTPTTL),
		}
		var out struct {
			DomainRecord doRecord `json:"domain_record"`
		}
		_, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/domains/"+url.PathEscape(z)+"/records", p.headers(), payload, &out)
		if err != nil {
			return nil, err
		}
		created = append(created, libdns.TXT{
			Name:         out.DomainRecord.Name,
			TTL:          time.Duration(out.DomainRecord.TTL) * time.Second,
			Text:         out.DomainRecord.Data,
			ProviderData: out.DomainRecord.ID,
		})
	}
	return created, nil
}

func (p *digitalOceanProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	var deleted []libdns.Record
	for _, r := range txts {
		ids, listErr := p.matchingIDs(ctx, z, r)
		if listErr != nil {
			return nil, listErr
		}
		for _, id := range ids {
			ep := fmt.Sprintf("%s/domains/%s/records/%d", p.endpoint, url.PathEscape(z), id)
			if _, _, dErr := doJSONRequest(ctx, p.client, http.MethodDelete, ep, p.headers(), nil, nil); dErr != nil {
				return nil, dErr
			}
			deleted = append(deleted, libdns.TXT{Name: relName(r.Name, z), TTL: r.TTL, Text: r.Text, ProviderData: id})
		}
	}
	return deleted, nil
}

func (p *digitalOceanProvider) matchingIDs(ctx context.Context, z string, r libdns.TXT) ([]int64, error) {
	if id, ok := r.ProviderData.(int64); ok && id > 0 {
		return []int64{id}, nil
	}
	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", absFQDN(r.Name, z))
	var out struct {
		DomainRecords []doRecord `json:"domain_records"`
	}
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/domains/"+url.PathEscape(z)+"/records?"+q.Encode(), p.headers(), nil, &out)
	if err != nil {
		return nil, err
	}
	targetRel := relName(r.Name, z)
	var ids []int64
	for _, item := range out.DomainRecords {
		if strings.EqualFold(item.Name, targetRel) && (r.Text == "" || item.Data == r.Text) {
			ids = append(ids, item.ID)
		}
	}
	return ids, nil
}
