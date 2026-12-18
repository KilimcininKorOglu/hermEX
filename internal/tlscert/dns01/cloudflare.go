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

const cloudflareDefaultEndpoint = "https://api.cloudflare.com/client/v4"

type cloudflareProvider struct {
	endpoint string
	token    string
	zoneID   string
	client   *http.Client
}

type cfEnvelope[T any] struct {
	Success bool      `json:"success"`
	Errors  []cfError `json:"errors"`
	Result  T         `json:"result"`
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
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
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
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/user/tokens/verify", p.headers(), nil, &out)
	if err != nil {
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
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, u, p.headers(), nil, &out)
	if err != nil {
		return "", err
	}
	if !out.Success || len(out.Result) == 0 {
		return "", fmt.Errorf("cloudflare: zone %q not found", zone)
	}
	return out.Result[0].ID, nil
}

func (p *cloudflareProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	created := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		payload := cfRecord{
			Type:    "TXT",
			Name:    absFQDN(r.Name, zone),
			Content: r.Text,
			TTL:     recordTTLSeconds(r.RR(), defaultHTTPTTL),
		}
		var out cfEnvelope[cfRecord]
		_, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.endpoint+"/zones/"+zid+"/dns_records", p.headers(), payload, &out)
		if err != nil {
			return nil, err
		}
		if !out.Success {
			return nil, fmt.Errorf("cloudflare create record failed: %+v", out.Errors)
		}
		created = append(created, libdns.TXT{
			Name:         relName(out.Result.Name, zone),
			TTL:          time.Duration(out.Result.TTL) * time.Second,
			Text:         out.Result.Content,
			ProviderData: out.Result.ID,
		})
	}
	return created, nil
}

func (p *cloudflareProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	zid, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for _, r := range txts {
		ids, listErr := p.matchingRecordIDs(ctx, zid, zone, r)
		if listErr != nil {
			return nil, listErr
		}
		for _, id := range ids {
			var out cfEnvelope[cfRecord]
			_, _, dErr := doJSONRequest(ctx, p.client, http.MethodDelete, p.endpoint+"/zones/"+zid+"/dns_records/"+url.PathEscape(id), p.headers(), nil, &out)
			if dErr != nil {
				return nil, dErr
			}
			deleted = append(deleted, libdns.TXT{Name: relName(r.Name, zone), TTL: r.TTL, Text: r.Text, ProviderData: id})
		}
	}
	return deleted, nil
}

func (p *cloudflareProvider) matchingRecordIDs(ctx context.Context, zid, zone string, r libdns.TXT) ([]string, error) {
	if id, ok := r.ProviderData.(string); ok && strings.TrimSpace(id) != "" {
		return []string{strings.TrimSpace(id)}, nil
	}
	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", absFQDN(r.Name, zone))
	if r.Text != "" {
		q.Set("content", r.Text)
	}
	var out cfEnvelope[[]cfRecord]
	_, _, err := doJSONRequest(ctx, p.client, http.MethodGet, p.endpoint+"/zones/"+zid+"/dns_records?"+q.Encode(), p.headers(), nil, &out)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out.Result))
	for _, item := range out.Result {
		if r.Text == "" || item.Content == r.Text {
			ids = append(ids, item.ID)
		}
	}
	return ids, nil
}
