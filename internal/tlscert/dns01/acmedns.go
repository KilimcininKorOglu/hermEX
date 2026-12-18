package dns01

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

type acmeDNSProvider struct {
	serverURL string
	username  string
	password  string
	subdomain string
	client    *http.Client
}

func newAcmeDNS(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	user, err := requireCred(cfg, "username")
	if err != nil {
		return nil, err
	}
	pass, err := requireCred(cfg, "password")
	if err != nil {
		return nil, err
	}
	sub, err := requireCred(cfg, "subdomain")
	if err != nil {
		return nil, err
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["server_url"], "")
	if ep == "" {
		return nil, fmt.Errorf("dns01: acmedns requires server_url")
	}
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	return &acmeDNSProvider{
		serverURL: ep,
		username:  user,
		password:  pass,
		subdomain: sub,
		client:    httpClient(allowInternal),
	}, nil
}

func (p *acmeDNSProvider) headers() map[string]string {
	return map[string]string{
		"X-Api-User": p.username,
		"X-Api-Key":  p.password,
	}
}

func (p *acmeDNSProvider) Verify(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.serverURL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("dns01: acmedns health returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (p *acmeDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	txts, err := txtRecordsOnly(recs)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(txts))
	for _, r := range txts {
		if len(strings.TrimSpace(r.Text)) == 0 {
			return nil, fmt.Errorf("dns01: acmedns TXT value cannot be empty")
		}
		payload := map[string]string{
			"subdomain": p.subdomain,
			"txt":       r.Text,
		}
		if _, _, err := doJSONRequest(ctx, p.client, http.MethodPost, p.serverURL+"/update", p.headers(), payload, nil); err != nil {
			return nil, err
		}
		out = append(out, libdns.TXT{Name: relName(r.Name, zone), TTL: 60 * time.Second, Text: r.Text})
	}
	return out, nil
}

// DeleteRecords is a documented no-op for acme-dns because /update replaces a fixed ring buffer.
func (p *acmeDNSProvider) DeleteRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, nil
}
