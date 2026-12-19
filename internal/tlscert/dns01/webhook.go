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
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

type webhookProvider struct {
	endpoint string
	bearer   string
	secret   string
	client   *http.Client
}

type webhookPayload struct {
	Action string `json:"action"`
	Zone   string `json:"zone,omitempty"`
	FQDN   string `json:"fqdn,omitempty"`
	Name   string `json:"name,omitempty"`
	Value  string `json:"value,omitempty"`
	TTL    int    `json:"ttl,omitempty"`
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
	return p.post(ctx, webhookPayload{Action: "verify"})
}

func (p *webhookProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	out := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		ttl := recordTTLSeconds(r.RR(), defaultHTTPTTL)
		pl := webhookPayload{
			Action: "present",
			Zone:   z,
			FQDN:   absFQDN(r.Name, z),
			Name:   relName(r.Name, z),
			Value:  r.Text,
			TTL:    ttl,
		}
		if err := p.post(ctx, pl); err != nil {
			return nil, err
		}
		out = append(out, libdns.TXT{Name: pl.Name, TTL: time.Duration(ttl) * time.Second, Text: r.Text})
	}
	return out, nil
}

func (p *webhookProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	z := normalizeZone(zone)
	out := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		pl := webhookPayload{
			Action: "cleanup",
			Zone:   z,
			FQDN:   absFQDN(r.Name, z),
			Name:   relName(r.Name, z),
			Value:  r.Text,
		}
		if err := p.post(ctx, pl); err != nil {
			return nil, err
		}
		out = append(out, libdns.TXT{Name: pl.Name, TTL: r.TTL, Text: r.Text})
	}
	return out, nil
}

func (p *webhookProvider) post(ctx context.Context, payload webhookPayload) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := p.buildWebhookRequest(ctx, raw)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	status, respBody, rErr := readHTTPResponse(resp)
	if rErr != nil {
		return rErr
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("dns01: webhook HTTP %d: %s", status, truncateText(string(respBody), 240))
	}
	return nil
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
