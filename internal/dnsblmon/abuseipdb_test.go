package dnsblmon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
)

func TestDQSProviderHealthAndQueryRedactKey(t *testing.T) {
	const key = "myDQSsecret99"
	p := directory.DNSBLProvider{
		Zone:          "zen.dq.spamhaus.net",
		Name:          "Spamhaus DQS",
		Enabled:       true,
		Weight:        100,
		IPv6Supported: true,
		QueryKey:      key,
	}
	lowKey := strings.ToLower(key)
	res := stubResolver{
		hosts: map[string][]string{
			"2.0.0.127." + lowKey + ".zen.dq.spamhaus.net":     {"127.0.0.2"},
			"10.100.51.198." + lowKey + ".zen.dq.spamhaus.net": {"127.0.0.2"},
		},
		txts: map[string][]string{
			"10.100.51.198." + lowKey + ".zen.dq.spamhaus.net": {"See " + key + ".zen.dq.spamhaus.net"},
		},
	}
	h := CheckProviderHealth(context.Background(), res, p, time.Second)
	if h.Health != directory.DNSBLHealthHealthy || h.Zone != "zen.dq.spamhaus.net" || strings.Contains(h.Detail, key) {
		t.Fatalf("unexpected health: %+v", h)
	}
	out := CheckIPAgainstProviders(context.Background(), res, Target{IP: "198.51.100.10"}, []directory.DNSBLProvider{p}, map[string]ProviderHealth{p.Zone: h}, time.Second)
	if out.Status != directory.DNSBLIPStatusListed || len(out.Hits) != 1 {
		t.Fatalf("expected listed hit, got %+v", out)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) {
		t.Fatalf("DQS key leaked in IPCheckResult: %s", string(raw))
	}

	errRes := stubResolver{errs: map[string]error{
		"2.0.0.127." + lowKey + ".zen.dq.spamhaus.net": errors.New("servfail for " + lowKey + ".zen.dq.spamhaus.net"),
	}}
	eh := CheckProviderHealth(context.Background(), errRes, p, time.Second)
	if strings.Contains(strings.ToLower(eh.Detail), lowKey) {
		t.Fatalf("DQS key leaked in health error detail: %q", eh.Detail)
	}
}

func TestCheckIPAbuseIPDBHitAndFailOpen(t *testing.T) {
	const key = "abuseMonSecret77"
	var failMode bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode {
			http.Error(w, "bad "+key, http.StatusInternalServerError)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"abuseConfidenceScore": 88, "isWhitelisted": false},
		}); err != nil {
			t.Errorf("encode: %v", err)
		}
	}))
	defer ts.Close()

	cli := antispam.NewAbuseIPDBClient(ts.URL, ts.Client())
	hit, errMsg := CheckIPAbuseIPDB(context.Background(), cli, "1.1.1.1", key, 75, time.Second)
	if errMsg != "" || hit == nil || hit.Zone != "api.abuseipdb.com" {
		t.Fatalf("expected AbuseIPDB hit, got hit=%+v err=%q", hit, errMsg)
	}
	failMode = true
	hit2, errMsg2 := CheckIPAbuseIPDB(context.Background(), cli, "8.8.8.8", key, 75, time.Second)
	if hit2 != nil || errMsg2 == "" || strings.Contains(errMsg2, key) {
		t.Fatalf("expected redacted fail-open error, got hit=%+v err=%q", hit2, errMsg2)
	}
}
