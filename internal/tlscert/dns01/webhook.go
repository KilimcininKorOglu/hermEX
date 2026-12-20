package dns01

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

type webhookProvider struct {
	endpoint string
	bearer   string
	secret   string
	client   *http.Client
}

type webhookRecordItem struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	FQDN  string `json:"fqdn,omitempty"`
	Value string `json:"value"`
	TTL   int    `json:"ttl,omitempty"`
}

type webhookPayload struct {
	Action  string              `json:"action"`
	Zone    string              `json:"zone,omitempty"`
	Type    string              `json:"type,omitempty"`
	FQDN    string              `json:"fqdn,omitempty"`
	Name    string              `json:"name,omitempty"`
	Value   string              `json:"value,omitempty"`
	TTL     int                 `json:"ttl,omitempty"`
	Records []webhookRecordItem `json:"records,omitempty"`
}

func newWebhook(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	ep := ensureNonEmptyEndpoint(cfg.Config["endpoint"], "")
	if ep == "" {
		return nil, fmt.Errorf("dns01: webhook requires endpoint")
	}
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	return &webhookProvider{
		endpoint: ep,
		bearer:   strings.TrimSpace(cfg.Credentials["bearer_token"]),
		secret:   strings.TrimSpace(cfg.Credentials["hmac_secret"]),
		client:   httpClient(allowInternal),
	}, nil
}

func (p *webhookProvider) Verify(ctx context.Context) error {
	_, err := p.post(ctx, webhookPayload{Action: "verify"})
	return err
}

func (p *webhookProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	z := normalizeZone(zone)
	body, err := p.post(ctx, webhookPayload{Action: "list", Zone: z})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []webhookRecordItem `json:"records"`
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	if uErr := json.Unmarshal(body, &resp); uErr != nil {
		return nil, fmt.Errorf("dns01: webhook decode list response: %w", uErr)
	}
	out := make([]libdns.Record, 0, len(resp.Records))
	for i := range resp.Records {
		item := resp.Records[i]
		name := item.Name
		if name == "" {
			name = item.FQDN
		}
		lr, cErr := toConcreteLibdnsRecord(z, name, item.Type, item.TTL, item.Value, nil)
		if cErr == nil {
			out = append(out, lr)
		}
	}
	return out, nil
}

func (p *webhookProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	out := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		pl := webhookPayload{
			Action: "present",
			Zone:   z,
			Type:   norm[i].Type,
			FQDN:   norm[i].FQDN,
			Name:   norm[i].RelName,
			Value:  formatProviderRecordValue(norm[i], false, false),
			TTL:    norm[i].TTL,
		}
		if _, err := p.post(ctx, pl); err != nil {
			return nil, err
		}
		lr, cErr := toConcreteLibdnsRecord(z, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, nil)
		if cErr != nil {
			return nil, cErr
		}
		out = append(out, lr)
	}
	return out, nil
}

func (p *webhookProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil || len(norm) == 0 {
		return nil, err
	}
	z := normalizeZone(zone)
	items := make([]webhookRecordItem, 0, len(norm))
	out := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		items = append(items, webhookRecordItem{
			Type:  norm[i].Type,
			Name:  norm[i].RelName,
			FQDN:  norm[i].FQDN,
			Value: formatProviderRecordValue(norm[i], false, false),
			TTL:   norm[i].TTL,
		})
		lr, cErr := toConcreteLibdnsRecord(z, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, nil)
		if cErr != nil {
			return nil, cErr
		}
		out = append(out, lr)
	}
	if _, err := p.post(ctx, webhookPayload{Action: "set", Zone: z, Records: items}); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *webhookProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	out := make([]libdns.Record, 0, len(norm))
	for i := range norm {
		pl := webhookPayload{
			Action: "cleanup",
			Zone:   z,
			Type:   norm[i].Type,
			FQDN:   norm[i].FQDN,
			Name:   norm[i].RelName,
			Value:  formatProviderRecordValue(norm[i], false, false),
		}
		if _, err := p.post(ctx, pl); err != nil {
			return nil, err
		}
		lr, cErr := toConcreteLibdnsRecord(z, norm[i].FQDN, norm[i].Type, norm[i].TTL, norm[i].Data, nil)
		if cErr != nil {
			return nil, cErr
		}
		out = append(out, lr)
	}
	return out, nil
}

func (p *webhookProvider) post(ctx context.Context, payload webhookPayload) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := p.buildWebhookRequest(ctx, raw)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	status, respBody, rErr := readHTTPResponse(resp)
	if rErr != nil {
		return nil, rErr
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("dns01: webhook HTTP %d: %s", status, truncateText(string(respBody), 240))
	}
	return respBody, nil
}

func (p *webhookProvider) buildWebhookRequest(ctx context.Context, raw []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+p.bearer)
	}
	if p.secret != "" {
		mac := hmac.New(sha256.New, []byte(p.secret))
		if _, err := mac.Write(raw); err != nil {
			return nil, err
		}
		req.Header.Set("X-Hermex-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return req, nil
}
