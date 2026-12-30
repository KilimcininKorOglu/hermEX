package dns01

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"

	"hermex/internal/directory"
)

func TestBuildFullRejectsAcmeDNS(t *testing.T) {
	_, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderAcmeDNS,
		Config:      map[string]string{"server_url": "https://auth.example.com"},
		Credentials: map[string]string{"username": "u", "password": "p", "subdomain": "sub"},
	})
	if err == nil || !strings.Contains(err.Error(), "acmedns") {
		t.Fatalf("expected acmedns rejection from BuildFull, got %v", err)
	}
}

func TestSplitAndUnquoteLongTXT255(t *testing.T) {
	longVal := "v=DKIM1; k=rsa; p=" + strings.Repeat("AB12", 100)
	formatted := formatQuotedTXT(longVal)
	chunks := splitTXT255(longVal)
	if len(chunks) < 2 {
		t.Fatalf("expected at least 2 chunks for %d-byte TXT", len(longVal))
	}
	for i := range chunks {
		if len(chunks[i]) > 255 {
			t.Fatalf("chunk %d exceeds 255 bytes: %d", i, len(chunks[i]))
		}
	}
	roundTrip := unquoteJoinedTXT(formatted)
	if roundTrip != longVal {
		t.Fatalf("TXT round-trip mismatch: got len=%d want len=%d", len(roundTrip), len(longVal))
	}
}

func TestCloudflareFullRecordRoundTripAndUnproxied(t *testing.T) {
	mu := &sync.Mutex{}
	records := map[string]cfRecord{}
	nextID := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleFullMockCloudflare(t, w, r, mu, records, &nextID)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderCloudflare,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "cf-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	sample := []libdns.Record{
		libdns.MX{Name: "@", TTL: 300 * time.Second, Preference: 10, Target: "mail.example.com"},
		libdns.CNAME{Name: "autodiscover", TTL: 300 * time.Second, Target: "mail.example.com"},
		libdns.SRV{Service: "imaps", Transport: "tcp", Name: "@", TTL: 300 * time.Second, Priority: 0, Weight: 1, Port: 993, Target: "mail.example.com"},
		libdns.RR{Name: "_25._tcp.mail", TTL: 300 * time.Second, Type: "TLSA", Data: "3 1 1 deadbeef"},
		libdns.Address{Name: "mail", TTL: 300 * time.Second, IP: netip.MustParseAddr("192.0.2.10")},
		libdns.TXT{Name: "@", TTL: 300 * time.Second, Text: "v=spf1 mx ~all"},
	}
	if _, err := fp.SetRecords(context.Background(), "example.com", sample); err != nil {
		t.Fatalf("cf SetRecords failed: %v", err)
	}
	assertCFProxiedFalse(t, records)
	got, err := fp.GetRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("cf GetRecords failed: %v", err)
	}
	if len(got) != len(sample) {
		t.Fatalf("expected %d cf records, got %d", len(sample), len(got))
	}
}

func assertCFProxiedFalse(t *testing.T, records map[string]cfRecord) {
	t.Helper()
	for _, rec := range records {
		if rec.Type == "CNAME" || rec.Type == "A" || rec.Type == "AAAA" {
			if rec.Proxied == nil || *rec.Proxied {
				t.Fatalf("expected proxied=false for %s %s, got %v", rec.Type, rec.Name, rec.Proxied)
			}
		}
	}
}

func handleFullMockCloudflare(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, records map[string]cfRecord, nextID *int) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		mustWriteJSONTest(t, w, cfEnvelope[[]cfZone]{Success: true, Result: []cfZone{{ID: "z1", Name: "example.com"}}})
	case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
		items := filterCFMockRecords(records, r.URL.Query().Get("type"), r.URL.Query().Get("name"))
		mustWriteJSONTest(t, w, cfEnvelope[[]cfRecord]{Success: true, Result: items, ResultInfo: &cfResultInfo{Page: 1, PerPage: 100, TotalPages: 1}})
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

func filterCFMockRecords(records map[string]cfRecord, typ, name string) []cfRecord {
	var out []cfRecord
	for _, rec := range records {
		if (typ == "" || strings.EqualFold(rec.Type, typ)) && (name == "" || strings.EqualFold(rec.Name, name)) {
			out = append(out, rec)
		}
	}
	return out
}

func TestRoute53FullRecordRoundTrip(t *testing.T) {
	mu := &sync.Mutex{}
	sets := map[string]r53RRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleFullMockRoute53(t, w, r, mu, sets)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderRoute53,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"access_key_id": "AK", "secret_access_key": "SK"},
	})
	if err != nil {
		t.Fatal(err)
	}
	longDKIM := "v=DKIM1; k=rsa; p=" + strings.Repeat("Z9", 180)
	input := []libdns.Record{
		libdns.MX{Name: "@", TTL: 300 * time.Second, Preference: 10, Target: "mail.example.com"},
		libdns.TXT{Name: "s1._domainkey", TTL: 300 * time.Second, Text: longDKIM},
	}
	if _, err := fp.SetRecords(context.Background(), "example.com", input); err != nil {
		t.Fatalf("r53 SetRecords failed: %v", err)
	}
	got, err := fp.GetRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("r53 GetRecords failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 r53 records, got %d", len(got))
	}
	assertFoundTXTValue(t, got, "s1._domainkey", longDKIM)
}

func assertFoundTXTValue(t *testing.T, recs []libdns.Record, wantName, wantText string) {
	t.Helper()
	for _, r := range recs {
		if txt, ok := r.(libdns.TXT); ok && txt.Name == wantName && txt.Text == wantText {
			return
		}
	}
	t.Fatalf("expected TXT %s with len=%d not found in %+v", wantName, len(wantText), recs)
}

func handleFullMockRoute53(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, sets map[string]r53RRSet) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/hostedzones") {
		mustWriteBytesTest(t, w, []byte(`<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`))
		return
	}
	if strings.Contains(r.URL.Path, "/rrset") {
		handleFullMockRoute53RRSet(t, w, r, sets)
		return
	}
	http.NotFound(w, r)
}

func handleFullMockRoute53RRSet(t *testing.T, w http.ResponseWriter, r *http.Request, sets map[string]r53RRSet) {
	t.Helper()
	if r.Method == http.MethodGet {
		var resp r53ListRRSetsResp
		for _, s := range sets {
			resp.ResourceRecordSets = append(resp.ResourceRecordSets, s)
		}
		raw, err := xml.Marshal(resp)
		if err != nil {
			t.Error(err)
			return
		}
		mustWriteBytesTest(t, w, raw)
		return
	}
	if r.Method == http.MethodPost {
		var req r53ChangeBatchReq
		if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		applyMockR53Changes(req.ChangeBatch.Changes, sets)
		mustWriteBytesTest(t, w, []byte(`<ChangeResourceRecordSetsResponse/>`))
		return
	}
	http.NotFound(w, r)
}

func applyMockR53Changes(changes []r53Change, sets map[string]r53RRSet) {
	for _, ch := range changes {
		k := ch.ResourceRecordSet.Type + "|" + strings.ToLower(ch.ResourceRecordSet.Name)
		if ch.Action == "DELETE" {
			delete(sets, k)
		} else {
			sets[k] = ch.ResourceRecordSet
		}
	}
}

func TestPowerDNSAndHetznerAndDOAndWebhookFullRecords(t *testing.T) {
	testPowerDNSFull(t)
	testHetznerCloudFull(t)
	testHetznerLegacyFull(t)
	testDigitalOceanFull(t)
	testWebhookFull(t)
}

func testPowerDNSFull(t *testing.T) {
	mu := &sync.Mutex{}
	sets := map[string]pdnsRRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			var list []pdnsRRSet
			for _, s := range sets {
				list = append(list, s)
			}
			mustWriteJSONTest(t, w, map[string]any{"rrsets": list})
			return
		}
		var body struct {
			RRSets []pdnsRRSet `json:"rrsets"`
		}
		mustDecodeJSONTest(t, r.Body, &body)
		for _, s := range body.RRSets {
			k := s.Type + "|" + strings.ToLower(s.Name)
			if s.ChangeType == "DELETE" {
				delete(sets, k)
			} else {
				sets[k] = s
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderPowerDNS,
		Config:      map[string]string{"server_url": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_key": "k"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertBasicFullRoundTrip(t, fp, "powerdns")
}

func testHetznerCloudFull(t *testing.T) {
	mu := &sync.Mutex{}
	sets := map[string]hetznerCloudRRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets") {
			var list []hetznerCloudRRSet
			for _, s := range sets {
				list = append(list, s)
			}
			mustWriteJSONTest(t, w, map[string]any{"rrsets": list})
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rrsets") {
			var s hetznerCloudRRSet
			mustDecodeJSONTest(t, r.Body, &s)
			sets[s.Type+"|"+s.Name] = s
			mustWriteJSONTest(t, w, map[string]any{"rrset": s})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderHetzner,
		Config:      map[string]string{"endpoint": srv.URL, "mode": "cloud", "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertBasicFullRoundTrip(t, fp, "hetzner-cloud")
}

func testHetznerLegacyFull(t *testing.T) {
	mu := &sync.Mutex{}
	recs := map[string]hetznerLegacyRecord{}
	nextID := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockHetznerLegacy(t, w, r, mu, recs, &nextID)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderHetzner,
		Config:      map[string]string{"endpoint": srv.URL, "mode": "legacy", "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertBasicFullRoundTrip(t, fp, "hetzner-legacy")
}

func handleMockHetznerLegacy(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, recs map[string]hetznerLegacyRecord, nextID *int) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		mustWriteJSONTest(t, w, map[string]any{"zones": []map[string]string{{"id": "hz1", "name": "example.com"}}})
	case r.Method == http.MethodGet && r.URL.Path == "/records":
		var list []hetznerLegacyRecord
		for _, rec := range recs {
			list = append(list, rec)
		}
		mustWriteJSONTest(t, w, map[string]any{"records": list})
	case r.Method == http.MethodPost && r.URL.Path == "/records":
		var rec hetznerLegacyRecord
		mustDecodeJSONTest(t, r.Body, &rec)
		rec.ID = fmt.Sprintf("hl-%d", *nextID)
		*nextID++
		recs[rec.ID] = rec
		mustWriteJSONTest(t, w, map[string]any{"record": rec})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/records/"):
		delete(recs, strings.TrimPrefix(r.URL.Path, "/records/"))
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func testDigitalOceanFull(t *testing.T) {
	mu := &sync.Mutex{}
	recs := map[int64]doRecord{}
	nextID := int64(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			var list []doRecord
			for _, rec := range recs {
				list = append(list, rec)
			}
			mustWriteJSONTest(t, w, map[string]any{"domain_records": list})
		case http.MethodPost:
			var rec doRecord
			mustDecodeJSONTest(t, r.Body, &rec)
			rec.ID = nextID
			nextID++
			recs[rec.ID] = rec
			mustWriteJSONTest(t, w, map[string]any{"domain_record": rec})
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderDigitalOcean,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertBasicFullRoundTrip(t, fp, "digitalocean")
	if _, err := fp.SetRecords(context.Background(), "example.com", []libdns.Record{
		libdns.RR{Name: "_25._tcp.mail", Type: "TLSA", TTL: 300 * time.Second, Data: "3 1 1 deadbeef"},
	}); err == nil {
		t.Fatal("expected digitalocean TLSA rejection")
	}
}

func testWebhookFull(t *testing.T) {
	mu := &sync.Mutex{}
	recs := map[string]webhookRecordItem{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var pl webhookPayload
		mustDecodeJSONTest(t, r.Body, &pl)
		switch pl.Action {
		case "list":
			var list []webhookRecordItem
			for _, item := range recs {
				list = append(list, item)
			}
			mustWriteJSONTest(t, w, map[string]any{"records": list})
		case "set":
			for _, item := range pl.Records {
				recs[item.Type+"|"+item.Name] = item
			}
			mustWriteJSONTest(t, w, map[string]any{"ok": true})
		default:
			mustWriteJSONTest(t, w, map[string]any{"ok": true})
		}
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderWebhook,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"hmac_secret": "s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertBasicFullRoundTrip(t, fp, "webhook")
}

func assertBasicFullRoundTrip(t *testing.T, fp FullRecordProvider, name string) {
	t.Helper()
	recs := []libdns.Record{
		libdns.MX{Name: "@", TTL: 300 * time.Second, Preference: 10, Target: "mail.example.com"},
		libdns.TXT{Name: "@", TTL: 300 * time.Second, Text: "v=spf1 mx ~all"},
	}
	if _, err := fp.SetRecords(context.Background(), "example.com", recs); err != nil {
		t.Fatalf("%s SetRecords failed: %v", name, err)
	}
	got, err := fp.GetRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("%s GetRecords failed: %v", name, err)
	}
	if len(got) != 2 {
		t.Fatalf("%s expected 2 records, got %d (%s)", name, len(got), mustJSON(got))
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

func TestRFC2136FullRecordRoundTripAndTargetedQuery(t *testing.T) {
	mu := &sync.Mutex{}
	store := map[string][]dns.RR{}
	pc := startMockRFC2136Server(t, mu, store)
	defer func() {
		if err := pc.Shutdown(); err != nil {
			t.Logf("shutdown dns mock: %v", err)
		}
	}()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider: directory.ACMEDNSProviderRFC2136,
		Config:   map[string]string{"server": pc.PacketConn.LocalAddr().String(), "protocol": "udp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := []libdns.Record{
		libdns.MX{Name: "@", TTL: 300 * time.Second, Preference: 10, Target: "mail.example.com"},
		libdns.TXT{Name: "@", TTL: 300 * time.Second, Text: "v=spf1 mx ~all"},
	}
	if _, err := fp.SetRecords(context.Background(), "example.com", input); err != nil {
		t.Fatalf("rfc2136 SetRecords failed: %v", err)
	}
	tg, ok := fp.(TargetedRecordGetter)
	if !ok {
		t.Fatal("expected rfc2136 provider to implement TargetedRecordGetter")
	}
	got, err := tg.GetRecordsForNames(context.Background(), "example.com", []RecordQuery{
		{Name: "example.com", Type: "MX"},
		{Name: "example.com", Type: "TXT"},
	})
	if err != nil {
		t.Fatalf("GetRecordsForNames failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 rfc2136 records, got %d", len(got))
	}
}

func startMockRFC2136Server(t *testing.T, mu *sync.Mutex, store map[string][]dns.RR) *dns.Server {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		handleMockRFC2136Msg(t, w, r, mu, store)
	})
	ready := make(chan struct{})
	acceptUpdate := func(dh dns.Header) dns.MsgAcceptAction {
		if dh.Bits>>11&0xF == dns.OpcodeUpdate {
			return dns.MsgAccept
		}
		return dns.DefaultMsgAcceptFunc(dh)
	}
	srv := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mux, MsgAcceptFunc: acceptUpdate, NotifyStartedFunc: func() { close(ready) }}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			t.Logf("dns mock stopped: %v", err)
		}
	}()
	<-ready
	return srv
}

func handleMockRFC2136Msg(t *testing.T, w dns.ResponseWriter, r *dns.Msg, mu *sync.Mutex, store map[string][]dns.RR) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	resp := new(dns.Msg)
	resp.SetReply(r)
	if r.Opcode == dns.OpcodeUpdate {
		applyMockRFC2136Update(r, store)
	} else if len(r.Question) > 0 {
		q := r.Question[0]
		key := fmt.Sprintf("%s|%d", strings.ToLower(q.Name), q.Qtype)
		resp.Answer = append(resp.Answer, store[key]...)
	}
	if err := w.WriteMsg(resp); err != nil {
		t.Logf("dns mock write: %v", err)
	}
}

func applyMockRFC2136Update(r *dns.Msg, store map[string][]dns.RR) {
	for _, rr := range r.Ns {
		hdr := rr.Header()
		key := fmt.Sprintf("%s|%d", strings.ToLower(hdr.Name), hdr.Rrtype)
		if hdr.Class == dns.ClassANY {
			delete(store, key)
			continue
		}
		store[key] = append(store[key], dns.Copy(rr))
	}
}

const sampleHTTPSB64 = "ZWNoLXRlc3QtY29uZmln"
const sampleHTTPSCanonical = `1 . alpn="h3,h2" ech="` + sampleHTTPSB64 + `"`
const sampleHTTPSReordered = `1 . ech="` + sampleHTTPSB64 + `" alpn="h3,h2"`

func TestHTTPSRecordsAcrossProvidersAndValidation(t *testing.T) {
	testCloudflareHTTPS(t)
	testPowerDNSHTTPS(t)
	testHetznerCloudHTTPS(t)
	testRoute53HTTPS(t)
	testWebhookHTTPS(t)
	testUnsupportedHTTPSProviders(t)
	testRFC2136HTTPS(t)
	testMalformedHTTPSRejected(t)
}

func testCloudflareHTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	records := map[string]cfRecord{}
	nextID := 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleFullMockCloudflare(t, w, r, mu, records, &nextID)
	}))
	defer srv.Close()

	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderCloudflare,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "cf-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := []libdns.Record{libdns.RR{Name: "mail", TTL: 300 * time.Second, Type: "HTTPS", Data: sampleHTTPSReordered}}
	if _, err := fp.SetRecords(context.Background(), "example.com", in); err != nil {
		t.Fatalf("cf HTTPS SetRecords failed: %v", err)
	}
	assertCFHTTPSPayload(t, records)
	got, err := fp.GetRecords(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].RR().Data != sampleHTTPSCanonical {
		t.Fatalf("cf HTTPS GetRecords unexpected: %+v err=%v", got, err)
	}
	mu.Lock()
	for id, rec := range records {
		rec.Data["value"] = "ech=" + sampleHTTPSB64 + " alpn=h3,h2"
		records[id] = rec
	}
	mu.Unlock()
	if _, err := fp.DeleteRecords(context.Background(), "example.com", in); err != nil {
		t.Fatalf("cf HTTPS DeleteRecords failed: %v", err)
	}
	mu.Lock()
	rem := len(records)
	mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected cf HTTPS delete to match unquoted reordered value, remaining=%d", rem)
	}
}

func assertCFHTTPSPayload(t *testing.T, records map[string]cfRecord) {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("expected 1 cf record, got %d", len(records))
	}
	for _, rec := range records {
		if rec.Proxied != nil {
			t.Fatalf("expected proxied omitted for HTTPS record, got %v", *rec.Proxied)
		}
		wantVal := `alpn="h3,h2" ech="` + sampleHTTPSB64 + `"`
		if rec.Data["priority"] != float64(1) || rec.Data["target"] != "." || rec.Data["value"] != wantVal {
			t.Fatalf("unexpected cf HTTPS data payload: %+v", rec.Data)
		}
	}
}

func testPowerDNSHTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	sets := map[string]pdnsRRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockPowerDNS(t, w, r, mu, sets)
	}))
	defer srv.Close()
	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderPowerDNS,
		Config:      map[string]string{"server_url": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_key": "k"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHTTPSRoundTrip(t, fp, "powerdns")
}

func handleMockPowerDNS(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, sets map[string]pdnsRRSet) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if r.Method == http.MethodGet {
		var list []pdnsRRSet
		for _, s := range sets {
			list = append(list, s)
		}
		mustWriteJSONTest(t, w, map[string]any{"rrsets": list})
		return
	}
	var body struct {
		RRSets []pdnsRRSet `json:"rrsets"`
	}
	mustDecodeJSONTest(t, r.Body, &body)
	for _, s := range body.RRSets {
		k := s.Type + "|" + strings.ToLower(s.Name)
		if s.ChangeType == "DELETE" {
			delete(sets, k)
		} else {
			sets[k] = s
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func testHetznerCloudHTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	sets := map[string]hetznerCloudRRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleFullMockHetznerCloud(t, w, r, mu, sets)
	}))
	defer srv.Close()
	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderHetzner,
		Config:      map[string]string{"endpoint": srv.URL, "mode": "cloud", "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHTTPSRoundTrip(t, fp, "hetzner-cloud")
}

func handleFullMockHetznerCloud(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, sets map[string]hetznerCloudRRSet) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets") {
		var list []hetznerCloudRRSet
		for _, s := range sets {
			list = append(list, s)
		}
		mustWriteJSONTest(t, w, map[string]any{"rrsets": list})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rrsets") {
		var s hetznerCloudRRSet
		mustDecodeJSONTest(t, r.Body, &s)
		sets[s.Type+"|"+s.Name] = s
		mustWriteJSONTest(t, w, map[string]any{"rrset": s})
		return
	}
	http.NotFound(w, r)
}

func testRoute53HTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	sets := map[string]r53RRSet{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleFullMockRoute53(t, w, r, mu, sets)
	}))
	defer srv.Close()
	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderRoute53,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"access_key_id": "AK", "secret_access_key": "SK"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHTTPSRoundTrip(t, fp, "route53")
}

func testWebhookHTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	recs := map[string]webhookRecordItem{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleMockWebhook(t, w, r, mu, recs)
	}))
	defer srv.Close()
	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderWebhook,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"hmac_secret": "s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHTTPSRoundTrip(t, fp, "webhook")
}

func handleMockWebhook(t *testing.T, w http.ResponseWriter, r *http.Request, mu *sync.Mutex, recs map[string]webhookRecordItem) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	var pl webhookPayload
	mustDecodeJSONTest(t, r.Body, &pl)
	switch pl.Action {
	case "list":
		var list []webhookRecordItem
		for _, item := range recs {
			list = append(list, item)
		}
		mustWriteJSONTest(t, w, map[string]any{"records": list})
	case "set":
		for _, item := range pl.Records {
			recs[item.Type+"|"+item.Name] = item
		}
		mustWriteJSONTest(t, w, map[string]any{"ok": true})
	default:
		mustWriteJSONTest(t, w, map[string]any{"ok": true})
	}
}

func assertHTTPSRoundTrip(t *testing.T, fp FullRecordProvider, name string) {
	t.Helper()
	in := []libdns.Record{libdns.RR{Name: "mail", TTL: 300 * time.Second, Type: "HTTPS", Data: sampleHTTPSReordered}}
	if _, err := fp.SetRecords(context.Background(), "example.com", in); err != nil {
		t.Fatalf("%s HTTPS SetRecords failed: %v", name, err)
	}
	got, err := fp.GetRecords(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].RR().Data != sampleHTTPSCanonical {
		t.Fatalf("%s HTTPS GetRecords unexpected: %+v err=%v", name, got, err)
	}
}

func testUnsupportedHTTPSProviders(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			mustWriteJSONTest(t, w, map[string]any{"zones": []map[string]string{{"id": "hz1", "name": "example.com"}}})
			return
		}
		mustWriteJSONTest(t, w, map[string]any{"records": []any{}, "domain_records": []any{}})
	}))
	defer srv.Close()
	rec := []libdns.Record{libdns.RR{Name: "mail", Type: "HTTPS", TTL: 300 * time.Second, Data: sampleHTTPSCanonical}}

	doProv, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderDigitalOcean,
		Config:      map[string]string{"endpoint": srv.URL, "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := doProv.SetRecords(context.Background(), "example.com", rec); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected digitalocean HTTPS rejection, got %v", err)
	}

	hlProv, err := BuildFull(directory.ACMEDNSProvider{
		Provider:    directory.ACMEDNSProviderHetzner,
		Config:      map[string]string{"endpoint": srv.URL, "mode": "legacy", "allow_internal": "true"},
		Credentials: map[string]string{"api_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hlProv.SetRecords(context.Background(), "example.com", rec); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected hetzner legacy HTTPS rejection, got %v", err)
	}
}

func testRFC2136HTTPS(t *testing.T) {
	t.Helper()
	mu := &sync.Mutex{}
	store := map[string][]dns.RR{}
	pc := startMockRFC2136Server(t, mu, store)
	defer func() {
		if err := pc.Shutdown(); err != nil {
			t.Logf("shutdown dns mock: %v", err)
		}
	}()
	fp, err := BuildFull(directory.ACMEDNSProvider{
		Provider: directory.ACMEDNSProviderRFC2136,
		Config:   map[string]string{"server": pc.PacketConn.LocalAddr().String(), "protocol": "udp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := []libdns.Record{libdns.RR{Name: "mail", TTL: 300 * time.Second, Type: "HTTPS", Data: sampleHTTPSReordered}}
	if _, err := fp.SetRecords(context.Background(), "example.com", in); err != nil {
		t.Fatalf("rfc2136 HTTPS SetRecords failed: %v", err)
	}
	tg, ok := fp.(TargetedRecordGetter)
	if !ok {
		t.Fatal("expected TargetedRecordGetter")
	}
	got, err := tg.GetRecordsForNames(context.Background(), "example.com", []RecordQuery{{Name: "mail.example.com", Type: "HTTPS"}})
	if err != nil || len(got) != 1 || got[0].RR().Data != sampleHTTPSCanonical {
		t.Fatalf("rfc2136 HTTPS query unexpected: %+v err=%v", got, err)
	}
}

func testMalformedHTTPSRejected(t *testing.T) {
	t.Helper()
	badValues := []string{"", "1", `bad . alpn="h3"`, `1 . ech="***not-base64***"`}
	for _, raw := range badValues {
		rec := libdns.RR{Name: "mail", Type: "HTTPS", TTL: 300 * time.Second, Data: raw}
		if _, err := normalizeRR(rec, "example.com", defaultHTTPTTL); err == nil {
			t.Fatalf("expected malformed HTTPS value %q to be rejected", raw)
		}
	}
}
