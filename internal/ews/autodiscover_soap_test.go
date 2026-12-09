package ews

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// adReplyEnvelope parses the SOAP envelope wrapping a GetUserSettingsResponseMessage.
// The soap and autodiscover namespaces are fully qualified so a wrong-namespace
// emission (which a bare-local-name parser would still accept) fails the test.
type adReplyEnvelope struct {
	XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
	Body    struct {
		Reply userSettingsReply `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover GetUserSettingsResponseMessage"`
	} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
}

// userSettingsReply is a fully namespace-qualified parse of a
// GetUserSettingsResponseMessage, used to assert the real settings reach the client
// under the autodiscover namespace.
type userSettingsReply struct {
	Response struct {
		ErrorCode     string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover ErrorCode"`
		UserResponses struct {
			UserResponse []struct {
				ErrorCode    string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover ErrorCode"`
				UserSettings struct {
					UserSetting []struct {
						Name  string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Name"`
						Value string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Value"`
					} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover UserSetting"`
				} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover UserSettings"`
			} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover UserResponse"`
		} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover UserResponses"`
	} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Response"`
}

// settingValue returns the value of the named setting in the first UserResponse, or
// "" when absent.
func (r userSettingsReply) settingValue(name string) string {
	if len(r.Response.UserResponses.UserResponse) == 0 {
		return ""
	}
	for _, s := range r.Response.UserResponses.UserResponse[0].UserSettings.UserSetting {
		if s.Name == name {
			return s.Value
		}
	}
	return ""
}

// adSoapPost POSTs a SOAP Autodiscover envelope to the .svc endpoint.
func adSoapPost(t *testing.T, ts *httptest.Server, body string, auth bool) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/autodiscover/autodiscover.svc", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	if auth {
		req.SetBasicAuth(testUser, testPass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	closeBody(t, resp)
	return resp, string(data)
}

// userSettingsEnvelope wraps a GetUserSettings request naming a mailbox and the
// settings to return.
func userSettingsEnvelope(mailbox string, settings ...string) string {
	parts := []string{
		`<?xml version="1.0" encoding="utf-8"?>`,
		`<soap:Envelope xmlns:a="`, nsAutodiscover, `" xmlns:soap="`, nsSOAP, `"><soap:Body><a:GetUserSettingsRequestMessage><a:Request>`,
		`<a:Users><a:User><a:Mailbox>`, mailbox, `</a:Mailbox></a:User></a:Users><a:RequestedSettings>`,
	}
	for _, s := range settings {
		parts = append(parts, `<a:Setting>`, s, `</a:Setting>`)
	}
	parts = append(parts, `</a:RequestedSettings></a:Request></a:GetUserSettingsRequestMessage></soap:Body></soap:Envelope>`)
	return strings.Join(parts, "")
}

// TestAutodiscoverSOAPGetUserSettings proves the SOAP Autodiscover endpoint returns
// the EWS URL and the caller's identity under the autodiscover namespace, parsed
// here with fully namespace-qualified tags so a wrong-namespace emission would fail.
func TestAutodiscoverSOAPGetUserSettings(t *testing.T) {
	ts := newTestServer(t)
	body := userSettingsEnvelope(testUser, "ExternalEwsUrl", "InternalEwsUrl", "UserDisplayName", "AutoDiscoverSMTPAddress")
	resp, out := adSoapPost(t, ts, body, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, out)
	}

	var env adReplyEnvelope
	if err := xml.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("parse response: %v\n%s", err, out)
	}
	reply := env.Body.Reply
	if len(reply.Response.UserResponses.UserResponse) != 1 {
		t.Fatalf("want exactly one UserResponse, got %d: %s", len(reply.Response.UserResponses.UserResponse), out)
	}
	if reply.Response.ErrorCode != "NoError" {
		t.Errorf("Response ErrorCode = %q, want NoError", reply.Response.ErrorCode)
	}
	if reply.Response.UserResponses.UserResponse[0].ErrorCode != "NoError" {
		t.Errorf("UserResponse ErrorCode = %q, want NoError", reply.Response.UserResponses.UserResponse[0].ErrorCode)
	}

	wantURL := "https://mail.hermex.test/EWS/Exchange.asmx"
	if got := reply.settingValue("ExternalEwsUrl"); got != wantURL {
		t.Errorf("ExternalEwsUrl = %q, want %q", got, wantURL)
	}
	if got := reply.settingValue("InternalEwsUrl"); got != wantURL {
		t.Errorf("InternalEwsUrl = %q, want %q", got, wantURL)
	}
	if got := reply.settingValue("UserDisplayName"); got != testUser {
		t.Errorf("UserDisplayName = %q, want %q", got, testUser)
	}
	if got := reply.settingValue("AutoDiscoverSMTPAddress"); got != testUser {
		t.Errorf("AutoDiscoverSMTPAddress = %q, want %q", got, testUser)
	}
}

// TestAutodiscoverSOAPEcpUrl proves the SOAP endpoint names the same web
// frontend the POX response's EcpUrl does, so a client reaches the profile
// picture page by either discovery path.
func TestAutodiscoverSOAPEcpUrl(t *testing.T) {
	ts := newTestServer(t)
	resp, out := adSoapPost(t, ts, userSettingsEnvelope(testUser, "ExternalEcpUrl", "InternalEcpUrl"), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, out)
	}
	var env adReplyEnvelope
	if err := xml.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("parse response: %v\n%s", err, out)
	}
	for _, name := range []string{"ExternalEcpUrl", "InternalEcpUrl"} {
		if got := env.Body.Reply.settingValue(name); got != "https://mail.hermex.test/" {
			t.Errorf("%s = %q, want https://mail.hermex.test/", name, got)
		}
	}
}

// TestAutodiscoverSOAPOmitsUnknownSetting proves a requested setting hermEX has no
// value for is omitted from the response rather than answered with an empty or
// fabricated value.
func TestAutodiscoverSOAPOmitsUnknownSetting(t *testing.T) {
	ts := newTestServer(t)
	resp, out := adSoapPost(t, ts, userSettingsEnvelope(testUser, "ExternalEwsUrl", "UserDN"), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, out)
	}
	var env adReplyEnvelope
	if err := xml.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("parse response: %v\n%s", err, out)
	}
	reply := env.Body.Reply
	if got := reply.settingValue("ExternalEwsUrl"); got == "" {
		t.Error("ExternalEwsUrl missing, want the EWS URL")
	}
	if got := reply.settingValue("UserDN"); got != "" {
		t.Errorf("UserDN = %q, want it omitted (hermEX has no AD distinguished name)", got)
	}
}

// adDomainReplyEnvelope parses the SOAP envelope wrapping a
// GetDomainSettingsResponseMessage, fully namespace-qualified.
type adDomainReplyEnvelope struct {
	XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
	Body    struct {
		Reply domainSettingsReply `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover GetDomainSettingsResponseMessage"`
	} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
}

// domainSettingsReply is a fully namespace-qualified parse of a
// GetDomainSettingsResponseMessage.
type domainSettingsReply struct {
	Response struct {
		ErrorCode       string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover ErrorCode"`
		DomainResponses struct {
			DomainResponse []struct {
				ErrorCode      string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover ErrorCode"`
				DomainSettings struct {
					DomainSetting []struct {
						Name  string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Name"`
						Value string `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Value"`
					} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover DomainSetting"`
				} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover DomainSettings"`
			} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover DomainResponse"`
		} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover DomainResponses"`
	} `xml:"http://schemas.microsoft.com/exchange/2010/Autodiscover Response"`
}

// settingValue returns the value of the named domain setting in the first
// DomainResponse, or "" when absent.
func (r domainSettingsReply) settingValue(name string) string {
	if len(r.Response.DomainResponses.DomainResponse) == 0 {
		return ""
	}
	for _, s := range r.Response.DomainResponses.DomainResponse[0].DomainSettings.DomainSetting {
		if s.Name == name {
			return s.Value
		}
	}
	return ""
}

// domainSettingsEnvelope wraps a GetDomainSettings request naming a domain and the
// settings to return.
func domainSettingsEnvelope(domain string, settings ...string) string {
	parts := []string{
		`<?xml version="1.0" encoding="utf-8"?>`,
		`<soap:Envelope xmlns:a="`, nsAutodiscover, `" xmlns:soap="`, nsSOAP, `"><soap:Body><a:GetDomainSettingsRequestMessage><a:Request>`,
		`<a:Domains><a:Domain>`, domain, `</a:Domain></a:Domains><a:RequestedSettings>`,
	}
	for _, s := range settings {
		parts = append(parts, `<a:Setting>`, s, `</a:Setting>`)
	}
	parts = append(parts, `</a:RequestedSettings></a:Request></a:GetDomainSettingsRequestMessage></soap:Body></soap:Envelope>`)
	return strings.Join(parts, "")
}

// TestAutodiscoverSOAPGetDomainSettings proves the SOAP Autodiscover endpoint serves
// the domain-level EWS URL, carried in the DomainStringSetting form the wire format
// uses for domain settings (distinct from the user form).
func TestAutodiscoverSOAPGetDomainSettings(t *testing.T) {
	ts := newTestServer(t)
	resp, out := adSoapPost(t, ts, domainSettingsEnvelope("hermex.test", "ExternalEwsUrl"), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, out)
	}

	var env adDomainReplyEnvelope
	if err := xml.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("parse response: %v\n%s", err, out)
	}
	reply := env.Body.Reply
	if len(reply.Response.DomainResponses.DomainResponse) != 1 {
		t.Fatalf("want exactly one DomainResponse, got %d: %s", len(reply.Response.DomainResponses.DomainResponse), out)
	}
	if reply.Response.DomainResponses.DomainResponse[0].ErrorCode != "NoError" {
		t.Errorf("DomainResponse ErrorCode = %q, want NoError", reply.Response.DomainResponses.DomainResponse[0].ErrorCode)
	}
	wantURL := "https://mail.hermex.test/EWS/Exchange.asmx"
	if got := reply.settingValue("ExternalEwsUrl"); got != wantURL {
		t.Errorf("ExternalEwsUrl = %q, want %q", got, wantURL)
	}
	// The domain setting must carry the DomainStringSetting type discriminator, not
	// the user-side StringSetting.
	if !strings.Contains(out, `i:type="DomainStringSetting"`) {
		t.Errorf("domain setting missing the DomainStringSetting type: %s", out)
	}
}

// TestAutodiscoverSOAPRequiresAuth proves the SOAP Autodiscover endpoint challenges
// an unauthenticated request, so settings are not disclosed without credentials.
func TestAutodiscoverSOAPRequiresAuth(t *testing.T) {
	ts := newTestServer(t)
	resp, out := adSoapPost(t, ts, userSettingsEnvelope(testUser, "ExternalEwsUrl"), false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("missing WWW-Authenticate challenge")
	}
	wantNotContains(t, "unauth user settings body", out, "Exchange.asmx")

	domResp, domOut := adSoapPost(t, ts, domainSettingsEnvelope("hermex.test", "ExternalEwsUrl"), false)
	wantEq(t, "unauth domain settings status", domResp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth domain settings body", domOut, "Exchange.asmx")
}

func TestAutodiscoverSOAPMapiHTTPSettings(t *testing.T) {
	ts := newTestServer(t)
	body := userSettingsEnvelope(
		testUser,
		"MapiHttpEnabled",
		"ExternalMapiHttpMailStoreUrl",
		"InternalMapiHttpMailStoreUrl",
		"ExternalMapiHttpAddressBookUrl",
		"InternalMapiHttpAddressBookUrl",
	)
	resp, out := adSoapPost(t, ts, body, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", resp.StatusCode, out)
	}
	var env adReplyEnvelope
	if err := xml.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("parse response: %v\n%s", err, out)
	}
	reply := env.Body.Reply
	wantEq(t, "MapiHttpEnabled", reply.settingValue("MapiHttpEnabled"), "true")
	wantStore := "https://mail.hermex.test/mapi/emsmdb/?MailboxId=alice%40hermex.test"
	wantAB := "https://mail.hermex.test/mapi/nspi/?MailboxId=alice%40hermex.test"
	wantEq(t, "ExternalMapiHttpMailStoreUrl", reply.settingValue("ExternalMapiHttpMailStoreUrl"), wantStore)
	wantEq(t, "InternalMapiHttpMailStoreUrl", reply.settingValue("InternalMapiHttpMailStoreUrl"), wantStore)
	wantEq(t, "ExternalMapiHttpAddressBookUrl", reply.settingValue("ExternalMapiHttpAddressBookUrl"), wantAB)
	wantEq(t, "InternalMapiHttpAddressBookUrl", reply.settingValue("InternalMapiHttpAddressBookUrl"), wantAB)
}
