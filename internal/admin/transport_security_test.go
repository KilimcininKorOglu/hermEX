package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type fakeHTTPSResolver struct {
	fakeResolver
	recs []string
}

func (f fakeHTTPSResolver) LookupHTTPS(context.Context, string) ([]string, error) {
	return f.recs, nil
}

func TestTransportSecurityAPIAndECHSecretsOmitted(t *testing.T) {
	// Source: HTTP/3, ECH key rotation, DNS HTTPS record, and no private key leakage.
	d := &fakeDir{
		authOK: true,
		uid:    7,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	req := httptest.NewRequest(http.MethodGet, ts.URL+"/admin/tls/transport", nil)
	resp, err := http.DefaultClient.Do(&http.Request{Method: http.MethodGet, URL: req.URL})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, resp, http.StatusUnauthorized, "unauth transport api")

	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/tls/transport", session, csrf, `{"nel_max_age":10,"report_retention_days":30}`), http.StatusBadRequest, "bad nel_max_age")
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/tls/transport", session, csrf, `{"http3_enabled":true,"ech_enabled":true,"ech_public_name":"mail.hermex.test","csp_report_enabled":true,"nel_enabled":true,"nel_max_age":86400,"nel_failure_fraction":1,"report_retention_days":30}`), http.StatusOK, "save transport")

	rotBody := wantBody(t, authedReq(t, ts, http.MethodPost, "/admin/tls/ech-keys/rotate", session, csrf, `{"public_name":"mail.hermex.test"}`), http.StatusOK, "rotate ech")
	if strings.Contains(rotBody, "private_key") {
		t.Fatalf("ECH API leaked private key field: %s", rotBody)
	}
	var sum directory.ECHKeySummary
	if err := json.Unmarshal([]byte(rotBody), &sum); err != nil {
		t.Fatalf("decode rotated ECH key: %v", err)
	}
	rec, ok := ComputeServerHTTPSRecord(d, "mail.hermex.test")
	if !ok || !strings.Contains(rec, `alpn="h3,h2"`) || !strings.Contains(rec, `ech="`+sum.ConfigListB64+`"`) {
		t.Fatalf("unexpected HTTPS record: ok=%v rec=%q", ok, rec)
	}
	assertHTTPSDNSCheckParity(t, rec)
}

func assertHTTPSDNSCheckParity(t *testing.T, rec string) {
	t.Helper()
	prescribed := PrescribeDomainDNSWithOptions("example.test", "mail.hermex.test", "", "", directory.MTASTSSettings{}, DomainDNSOptions{
		HTTPSRecordEnabled: true,
		HTTPSRecordValue:   rec,
	})
	var found bool
	for i := range prescribed {
		if prescribed[i].Type == "HTTPS" && prescribed[i].Value == rec {
			found = true
		}
	}
	if !found {
		t.Fatalf("HTTPS record missing from PrescribeDomainDNSWithOptions: %+v", prescribed)
	}
	rep := CheckDomainDNSWithOptions(context.Background(), fakeHTTPSResolver{recs: []string{rec}}, "example.test", "mail.hermex.test", dkimSelector, DomainCheckOptions{
		HTTPSRecordEnabled: true,
		ExpectedHTTPS:      rec,
	})
	var okItem bool
	for i := range rep.Items {
		if rep.Items[i].Label == "HTTPS / ECH" && rep.Items[i].OK {
			okItem = true
		}
	}
	if !okItem {
		t.Fatalf("expected HTTPS / ECH DNS check OK: %+v", rep.Items)
	}
}
