package siem

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

func sampleAuditEvent() directory.AuditEvent {
	return directory.AuditEvent{
		ID:            77,
		OccurredAt:    1700000000,
		Source:        directory.AuditSourceMCP,
		Category:      "role",
		Action:        "role.grant",
		Outcome:       directory.AuditOutcomeDenied,
		Actor:         "bob@acme.test",
		ActorUserID:   3,
		ActorType:     directory.AuditActorAdmin,
		RemoteIP:      "198.51.100.7",
		TargetType:    "user",
		Target:        `alice@acme.test|pipe"quote]`,
		OrgID:         4,
		DomainID:      1,
		CorrelationID: "corr-77",
		DetailsJSON:   "{\"role\":\"SystemAdmin=1\"\n}",
		EventHash:     "abc123",
		ChainID:       5,
	}
}

func TestFormattersRFC5424AndFraming(t *testing.T) {
	ev := sampleAuditEvent()

	rfc := FormatRFC5424(ev, "mail.hermesdns.com", "hermEX", 13)
	// Facility 13 * 8 + severity 4 (denied=Warning) = 108
	if !strings.HasPrefix(rfc, "<108>1 2023-11-14T22:13:20Z mail.hermesdns.com hermEX mcp role.grant [hermex@32473 ") {
		t.Fatalf("unexpected RFC 5424 prefix: %s", rfc)
	}
	if !strings.Contains(rfc, `target="alice@acme.test|pipe\"quote\]"`) || !strings.Contains(rfc, utf8BOM) {
		t.Fatalf("missing RFC 5424 SD escaping or UTF-8 BOM: %s", rfc)
	}
	framed := string(FrameSyslogMessage(rfc, directory.SIEMFramingOctetCounting))
	if !strings.HasPrefix(framed, strconv.Itoa(len(rfc))+" <108>1 ") {
		t.Fatalf("invalid RFC 5425 octet-counting frame: %q", framed[:40])
	}
	nlFramed := string(FrameSyslogMessage(rfc, directory.SIEMFramingNewline))
	if !strings.HasSuffix(nlFramed, "\n") || strings.Count(nlFramed, "\n") != 1 {
		t.Fatalf("invalid RFC 6587 newline frame: %q", nlFramed)
	}
}

func TestFormattersCEFAndLEEF(t *testing.T) {
	ev := sampleAuditEvent()

	cef := FormatCEF(ev)
	if !strings.HasPrefix(cef, "CEF:0|hermEX|hermEX|1.0|role.grant|role:role.grant|6|") {
		t.Fatalf("unexpected CEF header: %s", cef)
	}
	if !strings.Contains(cef, `cs1=alice@acme.test|pipe"quote]`) || !strings.Contains(cef, `SystemAdmin\=1`) {
		t.Fatalf("unexpected CEF extension escaping: %s", cef)
	}

	leef := FormatLEEF(ev)
	if !strings.HasPrefix(leef, "LEEF:2.0|hermEX|hermEX|1.0|role.grant|\t|") || !strings.Contains(leef, "\tcat=role\tsev=6\t") {
		t.Fatalf("unexpected LEEF 2.0 line: %q", leef)
	}
}

func TestValidateSinkConfigSSRFAndTLS(t *testing.T) {
	if err := ValidateSinkConfig(directory.SIEMSink{
		Name: "SSRF HEC", Kind: directory.SIEMKindSplunkHEC, Format: directory.SIEMFormatSplunkJSON,
		Endpoint: "https://127.0.0.1:8088/services/collector/event", HECToken: "tok", AllowInternal: false,
	}); err == nil {
		t.Fatal("expected SSRF rejection for loopback Splunk HEC without allow_internal")
	}
	if err := ValidateSinkConfig(directory.SIEMSink{
		Name: "SSRF Syslog", Kind: directory.SIEMKindSyslogTLS, Format: directory.SIEMFormatRFC5424,
		Endpoint: "127.0.0.1:6514", AllowInternal: false,
	}); err == nil {
		t.Fatal("expected SSRF rejection for loopback Syslog TLS without allow_internal")
	}
	if err := ValidateSinkConfig(directory.SIEMSink{
		Name: "Bad CA", Kind: directory.SIEMKindSyslogTLS, Format: directory.SIEMFormatCEF,
		Endpoint: "siem.example.com:6514", CACertPEM: "not-a-cert",
	}); err == nil {
		t.Fatal("expected invalid CA PEM error")
	}
}

func makeTestCertPair(t *testing.T, cn string, isCA bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	signerCert := tmpl
	signerKey := key
	if parentCert != nil {
		signerCert = parentCert
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert, key
}

func TestSendSyslogTLSWithMutualTLSAndOctetCounting(t *testing.T) {
	caPEM, _, caCert, caKey := makeTestCertPair(t, "SIEM Test CA", true, nil, nil)
	srvPEM, srvKeyPEM, _, _ := makeTestCertPair(t, "127.0.0.1", false, caCert, caKey)
	cliPEM, cliKeyPEM, _, _ := makeTestCertPair(t, "hermex-client", false, caCert, caKey)

	srvPair, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvPair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Errorf("close listener: %v", cerr)
		}
	}()

	gotCh := make(chan string, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			gotCh <- "ACCEPT_ERR:" + aErr.Error()
			return
		}
		defer func() {
			if cerr := conn.Close(); cerr != nil {
				t.Errorf("close conn: %v", cerr)
			}
		}()
		raw, rErr := io.ReadAll(bufio.NewReader(conn))
		if rErr != nil {
			gotCh <- "READ_ERR:" + rErr.Error()
			return
		}
		gotCh <- string(raw)
	}()

	sink := directory.SIEMSink{
		Name:          "QRadar mTLS",
		Kind:          directory.SIEMKindSyslogTLS,
		Format:        directory.SIEMFormatLEEF,
		Endpoint:      ln.Addr().String(),
		Framing:       directory.SIEMFramingOctetCounting,
		Facility:      13,
		AppName:       "hermEX",
		CACertPEM:     string(caPEM),
		ClientCertPEM: string(cliPEM),
		ClientKeyPEM:  string(cliKeyPEM),
		AllowInternal: true,
	}
	if err := SendBatch(t.Context(), sink, "mail.hermesdns.com", []directory.AuditEvent{sampleAuditEvent()}); err != nil {
		t.Fatalf("SendBatch syslog mTLS failed: %v", err)
	}
	received := <-gotCh
	if !strings.Contains(received, "LEEF:2.0|hermEX|hermEX|1.0|role.grant|") {
		t.Fatalf("unexpected mTLS syslog payload: %q", received)
	}
}

func newFakeSplunkHECServer(t *testing.T) (*httptest.Server, func() (string, string)) {
	t.Helper()
	var mu sync.Mutex
	var gotAuth, gotBody string
	hec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, rErr := io.ReadAll(r.Body)
		if rErr != nil {
			http.Error(w, rErr.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotBody = string(raw)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if _, wErr := io.WriteString(w, `{"text":"Success","code":0}`); wErr != nil {
			return
		}
	}))
	t.Cleanup(hec.Close)
	return hec, func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return gotAuth, gotBody
	}
}

func TestSendSplunkHECBatchAndGapAwareStreamer(t *testing.T) {
	hec, readLast := newFakeSplunkHECServer(t)
	store := &fakeSIEMStore{
		sinks: []directory.SIEMSink{{
			ID:            1,
			Name:          "Splunk",
			Kind:          directory.SIEMKindSplunkHEC,
			Format:        directory.SIEMFormatSplunkJSON,
			Endpoint:      hec.URL + "/services/collector/event",
			HECToken:      "splunk-tok-99",
			HECIndex:      "hermex",
			HECSource:     "hermex:audit",
			HECSourcetype: "hermex:audit",
			BatchSize:     50,
			Enabled:       true,
			AllowInternal: true,
		}},
		events: []directory.AuditEvent{
			{ID: 1, OccurredAt: 1700000001, Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.create", Outcome: directory.AuditOutcomeSuccess},
			{ID: 3, OccurredAt: 1700000003, Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.delete", Outcome: directory.AuditOutcomeSuccess},
		},
	}

	rep1, err := StreamDue(t.Context(), store, "mail.hermesdns.com", 1000)
	if err != nil || rep1.EventsSent != 2 {
		t.Fatalf("StreamDue pass 1 = (%+v, %v)", rep1, err)
	}
	if store.sinks[0].LastSentAuditID != 3 || store.sinks[0].PendingGaps[2] != 1000 {
		t.Fatalf("expected cursor=3 and pending gap for ID 2, got cursor=%d gaps=%v", store.sinks[0].LastSentAuditID, store.sinks[0].PendingGaps)
	}
	gotAuth, gotBody := readLast()
	if gotAuth != "Splunk splunk-tok-99" || !strings.Contains(gotBody, `"index":"hermex"`) {
		t.Fatalf("unexpected Splunk HEC request auth=%q body=%s", gotAuth, gotBody)
	}

	store.events = append(store.events, directory.AuditEvent{
		ID: 2, OccurredAt: 1700000002, Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.late_commit", Outcome: directory.AuditOutcomeSuccess,
	})
	assertSplunkGapFilled(t, store, readLast)
}

func assertSplunkGapFilled(t *testing.T, store *fakeSIEMStore, readLast func() (string, string)) {
	t.Helper()
	rep2, err := StreamDue(t.Context(), store, "mail.hermesdns.com", 1005)
	if err != nil || rep2.EventsSent != 1 || len(store.sinks[0].PendingGaps) != 0 {
		t.Fatalf("StreamDue pass 2 (gap fill) = (%+v, %v) gaps=%v", rep2, err, store.sinks[0].PendingGaps)
	}
	_, body2 := readLast()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body2)), &parsed); err != nil {
		t.Fatalf("expected valid Splunk JSON line on pass 2: %v", err)
	}
}

type fakeSIEMStore struct {
	sinks  []directory.SIEMSink
	events []directory.AuditEvent
}

func (f *fakeSIEMStore) ListDueSIEMSinks(now int64) ([]directory.SIEMSink, error) {
	var out []directory.SIEMSink
	for i := range f.sinks {
		if f.sinks[i].Enabled && !f.sinks[i].Paused && f.sinks[i].NextAttemptAt <= now {
			out = append(out, f.sinks[i])
		}
	}
	return out, nil
}

func (f *fakeSIEMStore) ListAuditEventsForSIEM(afterID int64, gapIDs []int64, limit int) ([]directory.AuditEvent, error) {
	gapSet := map[int64]bool{}
	for _, id := range gapIDs {
		gapSet[id] = true
	}
	var out []directory.AuditEvent
	for i := range f.events {
		ev := f.events[i]
		if gapSet[ev.ID] || ev.ID > afterID {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (f *fakeSIEMStore) UpdateSIEMSinkSuccess(id, lastAuditID int64, pendingGaps map[int64]int64, sentDelta int64, now int64) error {
	for i := range f.sinks {
		if f.sinks[i].ID == id {
			f.sinks[i].LastSentAuditID = lastAuditID
			f.sinks[i].PendingGaps = pendingGaps
			f.sinks[i].EventsSent += sentDelta
			f.sinks[i].LastSentAt = now
		}
	}
	return nil
}

func (f *fakeSIEMStore) UpdateSIEMSinkFailure(id int64, errMsg string, nextAttemptAt int64, autoPauseThreshold int, now int64) (bool, error) {
	for i := range f.sinks {
		if f.sinks[i].ID == id {
			f.sinks[i].ConsecutiveFails++
			f.sinks[i].LastError = errMsg
			f.sinks[i].NextAttemptAt = nextAttemptAt
			if f.sinks[i].ConsecutiveFails >= autoPauseThreshold {
				f.sinks[i].Paused = true
				return true, nil
			}
		}
	}
	return false, nil
}
