package dns01

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
	"github.com/miekg/dns"

	"hermex/internal/directory"
)

func mustWriteJSONTest(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("json encode response failed: %v", err)
	}
}

func mustDecodeJSONTest(t *testing.T, r io.Reader, v any) {
	t.Helper()
	if err := json.NewDecoder(r).Decode(v); err != nil {
		t.Errorf("json decode request failed: %v", err)
	}
}

func mustWriteBytesTest(t *testing.T, w io.Writer, raw []byte) {
	t.Helper()
	if _, err := w.Write(raw); err != nil {
		t.Errorf("write bytes failed: %v", err)
	}
}

func assertConcurrentTXTAppendAndDelete(t *testing.T, p Provider, zone string) {
	t.Helper()
	ctx := context.Background()
	r1 := libdns.TXT{Name: "_acme-challenge", Text: "token-one", TTL: 60 * time.Second}
	r2 := libdns.TXT{Name: "_acme-challenge", Text: "token-two", TTL: 60 * time.Second}

	res1, err := p.AppendRecords(ctx, zone, []libdns.Record{r1})
	if err != nil {
		t.Fatalf("append r1 failed: %v", err)
	}
	res2, err := p.AppendRecords(ctx, zone, []libdns.Record{r2})
	if err != nil {
		t.Fatalf("append r2 failed: %v", err)
	}
	if _, err := p.DeleteRecords(ctx, zone, res1); err != nil {
		t.Fatalf("delete res1 failed: %v", err)
	}
	if _, err := p.DeleteRecords(ctx, zone, res2); err != nil {
		t.Fatalf("delete res2 failed: %v", err)
	}
}

func TestCloudflareProviderLifecycle(t *testing.T) {
	mu := &sync.Mutex{}
	records := map[string]cfRecord{}
	nextID := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockCloudflare(t, w, r, mu, records, &nextID)
	}))
	defer srv.Close()

	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderCloudflare,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "cf-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
	if len(records) != 0 {
		t.Fatalf("expected all CF TXT records cleaned up, remaining=%v", records)
	}
}

func handleMockCloudflare(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, records map[string]cfRecord, nextID *int) {
	t.Helper()
	if r.Header.Get("Authorization") != "Bearer cf-tok" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
		mustWriteJSONTest(t, w, cfEnvelope[map[string]any]{Success: true, Result: map[string]any{"status": "active"}})
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		mustWriteJSONTest(t, w, cfEnvelope[[]cfZone]{Success: true, Result: []cfZone{{ID: "z1", Name: "example.com"}}})
	case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
		var in cfRecord
		mustDecodeJSONTest(t, r.Body, &in)
		in.ID = fmt.Sprintf("rec-%d", *nextID)
		*nextID++
		records[in.ID] = in
		mustWriteJSONTest(t, w, cfEnvelope[cfRecord]{Success: true, Result: in})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/")
		rec := records[id]
		delete(records, id)
		mustWriteJSONTest(t, w, cfEnvelope[cfRecord]{Success: true, Result: rec})
	default:
		http.NotFound(w, r)
	}
}

func TestRoute53ProviderLifecycleAndSigV4(t *testing.T) {
	mu := &sync.Mutex{}
	var txtValues []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockRoute53(t, w, r, mu, &txtValues)
	}))
	defer srv.Close()

	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderRoute53,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "secret-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatalf("route53 verify failed: %v", err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
	if len(txtValues) != 0 {
		t.Fatalf("expected all Route53 TXT records deleted, remaining=%v", txtValues)
	}
}

func handleMockRoute53(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, txtValues *[]string) {
	t.Helper()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") || r.Header.Get("X-Amz-Date") == "" {
		http.Error(w, "missing sigv4", http.StatusForbidden)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	switch {
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/hostedzones"):
		mustWriteBytesTest(t, w, []byte(`<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`))
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/rrset"):
		writeMockRoute53RRSet(t, w, *txtValues)
	case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/rrset"):
		applyMockRoute53Batch(t, w, r.Body, txtValues)
	default:
		http.NotFound(w, r)
	}
}

func writeMockRoute53RRSet(t *testing.T, w http.ResponseWriter, txtValues []string) {
	t.Helper()
	var items []byte
	for _, v := range txtValues {
		items = append(items, `<ResourceRecord><Value>`+quoteTXTValue(v)+`</Value></ResourceRecord>`...)
	}
	body := fmt.Sprintf(`<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>%s</ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`, string(items))
	mustWriteBytesTest(t, w, []byte(body))
}

func applyMockRoute53Batch(t *testing.T, w http.ResponseWriter, r io.Reader, txtValues *[]string) {
	t.Helper()
	body, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read route53 body: %v", err)
	}
	var req r53ChangeBatchReq
	if uErr := xml.Unmarshal(body, &req); uErr != nil {
		t.Fatalf("route53 mock unmarshal err: %v", uErr)
	}
	for _, ch := range req.ChangeBatch.Changes {
		if ch.Action == "DELETE" {
			*txtValues = nil
			continue
		}
		next := make([]string, 0, len(ch.ResourceRecordSet.ResourceRecords.Items))
		for _, item := range ch.ResourceRecordSet.ResourceRecords.Items {
			next = append(next, unquoteTXTValue(item.Value))
		}
		*txtValues = next
	}
	w.WriteHeader(http.StatusOK)
}

func TestHetznerCloudAndDigitalOceanAndPowerDNSAndAcmeDNSAndWebhook(t *testing.T) {
	t.Run("hetzner-cloud", runHetznerCloudSubtest)
	t.Run("digitalocean", runDigitalOceanSubtest)
	t.Run("powerdns", runPowerDNSSubtest)
	t.Run("acmedns", runAcmeDNSSubtest)
	t.Run("webhook", runWebhookSubtest)
}

func runHetznerCloudSubtest(t *testing.T) {
	var current []hetznerCloudRecord
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockHetznerCloud(t, w, r, &current)
	}))
	defer srv.Close()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderHetzner,
		Config:      map[string]string{"mode": "cloud", "endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "hz-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
}

func handleMockHetznerCloud(t *testing.T, w http.ResponseWriter, r *http.Request, current *[]hetznerCloudRecord) {
	t.Helper()
	if r.Method == http.MethodGet {
		handleMockHetznerGet(t, w, r, *current)
		return
	}
	if r.Method == http.MethodPost {
		handleMockHetznerPost(t, w, r, current)
		return
	}
	if r.Method == http.MethodDelete {
		*current = nil
		w.WriteHeader(http.StatusOK)
	}
}

func handleMockHetznerGet(t *testing.T, w http.ResponseWriter, r *http.Request, current []hetznerCloudRecord) {
	t.Helper()
	if r.URL.Path == "/zones" {
		mustWriteBytesTest(t, w, []byte(`{"zones":[]}`))
		return
	}
	if len(current) == 0 {
		http.NotFound(w, r)
		return
	}
	mustWriteJSONTest(t, w, map[string]any{"rrset": hetznerCloudRRSet{Name: "_acme-challenge", Type: "TXT", Records: current}})
}

func handleMockHetznerPost(t *testing.T, w http.ResponseWriter, r *http.Request, current *[]hetznerCloudRecord) {
	t.Helper()
	if strings.HasSuffix(r.URL.Path, "/actions/set_records") {
		if len(*current) == 0 {
			http.NotFound(w, r)
			return
		}
		var in struct{ Records []hetznerCloudRecord }
		mustDecodeJSONTest(t, r.Body, &in)
		*current = in.Records
		w.WriteHeader(http.StatusCreated)
		return
	}
	var in hetznerCloudRRSet
	mustDecodeJSONTest(t, r.Body, &in)
	*current = in.Records
	w.WriteHeader(http.StatusCreated)
}

func runDigitalOceanSubtest(t *testing.T) {
	records := map[int64]doRecord{}
	nextID := int64(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockDigitalOcean(t, w, r, records, &nextID)
	}))
	defer srv.Close()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderDigitalOcean,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "do-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
}

func handleMockDigitalOcean(t *testing.T, w http.ResponseWriter, r *http.Request, records map[int64]doRecord, nextID *int64) {
	t.Helper()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/account":
		mustWriteBytesTest(t, w, []byte(`{"account":{"email":"ops@example.com"}}`))
	case r.Method == http.MethodPost:
		var in doRecord
		mustDecodeJSONTest(t, r.Body, &in)
		in.ID = *nextID
		*nextID++
		records[in.ID] = in
		mustWriteJSONTest(t, w, map[string]any{"domain_record": in})
	case r.Method == http.MethodDelete:
		parts := strings.Split(r.URL.Path, "/")
		var id int64
		if _, err := fmt.Sscanf(parts[len(parts)-1], "%d", &id); err != nil {
			t.Errorf("parse delete id: %v", err)
		}
		delete(records, id)
		w.WriteHeader(http.StatusNoContent)
	}
}

func runPowerDNSSubtest(t *testing.T) {
	var rrsets []pdnsRRSet
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "pdns-key" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet:
			mustWriteJSONTest(t, w, map[string]any{"rrsets": rrsets})
		case http.MethodPatch:
			var in struct {
				RRSets []pdnsRRSet `json:"rrsets"`
			}
			mustDecodeJSONTest(t, r.Body, &in)
			for _, s := range in.RRSets {
				if s.ChangeType == "DELETE" {
					rrsets = nil
				} else {
					rrsets = []pdnsRRSet{s}
				}
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderPowerDNS,
		Config:      map[string]string{"server_url": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_key": "pdns-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
	if len(rrsets) != 0 {
		t.Fatalf("expected powerdns rrsets deleted, remaining=%v", rrsets)
	}
}

func runAcmeDNSSubtest(t *testing.T) {
	updates := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/update" && r.Header.Get("X-Api-User") == "u" && r.Header.Get("X-Api-Key") == "k" {
			updates++
			mustWriteJSONTest(t, w, map[string]string{"txt": "ok"})
			return
		}
		http.Error(w, "bad", http.StatusBadRequest)
	}))
	defer srv.Close()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderAcmeDNS,
		Config:      map[string]string{"server_url": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"username": "u", "password": "k", "subdomain": "sub-123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
	if updates != 2 {
		t.Fatalf("expected 2 /update calls, got %d", updates)
	}
}

func runWebhookSubtest(t *testing.T) {
	var actions []string
	secret := "hook-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		mac := hmac.New(sha256.New, []byte(secret))
		if _, wErr := mac.Write(raw); wErr != nil {
			t.Errorf("hmac write: %v", wErr)
			return
		}
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-Hermex-Signature-256") != wantSig || r.Header.Get("Authorization") != "Bearer tok-wh" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		var pl webhookPayload
		if uErr := json.Unmarshal(raw, &pl); uErr != nil {
			t.Errorf("unmarshal webhook payload: %v", uErr)
			return
		}
		actions = append(actions, pl.Action)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderWebhook,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"bearer_token": "tok-wh", "hmac_secret": secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertConcurrentTXTAppendAndDelete(t, p, "example.com")
	if strings.Join(actions, ",") != "verify,present,present,cleanup,cleanup" {
		t.Fatalf("unexpected webhook action sequence: %v", actions)
	}
}

func startMockTSIGDNSServer(t *testing.T, tsigName, secret string, pc chan<- string) *dns.Server {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		handleMockTSIGMsg(t, w, r, tsigName, pc)
	})
	server := &dns.Server{
		Addr:       "127.0.0.1:0",
		Net:        "tcp",
		Handler:    mux,
		TsigSecret: map[string]string{tsigName: secret},
		MsgAcceptFunc: func(dh dns.Header) dns.MsgAcceptAction {
			if int(dh.Bits>>11)&0xF == dns.OpcodeUpdate {
				return dns.MsgAccept
			}
			return dns.DefaultMsgAcceptFunc(dh)
		},
	}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() {
		if lErr := server.ListenAndServe(); lErr != nil && !strings.Contains(lErr.Error(), "closed") {
			t.Logf("dns server stopped: %v", lErr)
		}
	}()
	<-started
	return server
}

func handleMockTSIGMsg(t *testing.T, w dns.ResponseWriter, r *dns.Msg, tsigName string, pc chan<- string) {
	t.Helper()
	resp := new(dns.Msg)
	resp.SetReply(r)
	if r.IsTsig() != nil {
		resp.SetTsig(tsigName, dns.HmacSHA256, 300, time.Now().Unix())
	}
	if r.Opcode == dns.OpcodeUpdate {
		for _, rr := range r.Ns {
			if txt, ok := rr.(*dns.TXT); ok {
				pc <- txt.Header().Name + ":" + strings.Join(txt.Txt, ",")
			}
		}
	}
	if wErr := w.WriteMsg(resp); wErr != nil {
		t.Errorf("write dns reply failed: %v", wErr)
	}
}

func TestRFC2136ProviderTSIGUpdate(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("rfc2136-shared-tsig-secret-key"))
	tsigName := "hermex-acme."
	pc := make(chan string, 1)
	server := startMockTSIGDNSServer(t, tsigName, secret, pc)
	defer func() {
		if sErr := server.Shutdown(); sErr != nil {
			t.Errorf("shutdown dns server failed: %v", sErr)
		}
	}()

	addr := server.Listener.Addr().String()
	p, err := Build(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderRFC2136,
		Config:      map[string]string{"server": addr, "protocol": "tcp", "tsig_key_name": "hermex-acme", "tsig_algorithm": "hmac-sha256"},
		Credentials: map[string]string{"tsig_secret": secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(context.Background()); err != nil {
		t.Fatalf("rfc2136 verify failed: %v", err)
	}
	if _, err := p.AppendRecords(context.Background(), "example.com", []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "abc123"}}); err != nil {
		t.Fatalf("rfc2136 append failed: %v", err)
	}
	got := <-pc
	if got != "_acme-challenge.example.com.:abc123" {
		t.Fatalf("unexpected DNS update payload: %q", got)
	}
}

type fakeResolver struct {
	provider directory.ACMEDNSProvider
	found    bool
}

func (f fakeResolver) ResolveACMEDNSProviderForName(string) (directory.ACMEDNSProvider, bool, error) {
	return f.provider, f.found, nil
}

func TestRouterSolverRejectsMissingProviderAndAppliesOverride(t *testing.T) {
	missing := NewRouterSolver(fakeResolver{found: false})
	err := missing.Present(context.Background(), acme.Challenge{
		Type:       acme.ChallengeTypeDNS01,
		Identifier: acme.Identifier{Type: "dns", Value: "*.example.com"},
		Token:      "tok",
	})
	if err == nil {
		t.Fatal("expected error when no DNS-01 provider matches")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	solver := NewRouterSolver(fakeResolver{
		found: true,
		provider: directory.ACMEDNSProvider{
			Provider:       directory.ACMEDNSProviderWebhook,
			Enabled:        true,
			OverrideDomain: "_acme-auth.delegate.example",
			Config:         map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		},
	})
	built, bErr := Build(directory.ACMEDNSProvider{
		Provider: directory.ACMEDNSProviderWebhook,
		Enabled:  true,
		Config:   map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
	})
	if bErr != nil {
		t.Fatal(bErr)
	}
	if err := built.Verify(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected webhook boom error, got %v", err)
	}
	if err := solver.CleanUp(context.Background(), acme.Challenge{
		Type:       acme.ChallengeTypeDNS01,
		Identifier: acme.Identifier{Type: "dns", Value: "*.example.com"},
		Token:      "tok",
	}); err != nil {
		t.Fatalf("unexpected cleanup error: %v", err)
	}
}
