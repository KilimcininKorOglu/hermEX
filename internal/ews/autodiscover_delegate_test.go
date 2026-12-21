package ews

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type autoMapTestFixture struct {
	ts       *httptest.Server
	aliceDir string
	teamDir  string
	bobDir   string
	offDir   string
	aclDir   string
	otherDir string
}

func newAutoMapFixture(t *testing.T) autoMapTestFixture {
	t.Helper()
	f := autoMapTestFixture{
		aliceDir: provisionedDir(t),
		teamDir:  provisionedDir(t),
		bobDir:   provisionedDir(t),
		offDir:   provisionedDir(t),
		aclDir:   provisionedDir(t),
		otherDir: provisionedDir(t),
	}
	seedAutoMapStores(t, f)
	accs := directory.StaticAccounts{
		testUser:             {Password: testPass, MailboxPath: f.aliceDir, DisplayName: "Alice Primary"},
		"team@hermex.test":   {Password: testPass, MailboxPath: f.teamDir, DisplayName: "Team Shared", Shared: true},
		"bob@hermex.test":    {Password: testPass, MailboxPath: f.bobDir, DisplayName: "Bob Boss"},
		"optout@hermex.test": {Password: testPass, MailboxPath: f.offDir, DisplayName: "Opt Out"},
		"acl@hermex.test":    {Password: testPass, MailboxPath: f.aclDir, DisplayName: "ACL Only"},
		"other@foreign.test": {Password: testPass, MailboxPath: f.otherDir, DisplayName: "Foreign Shared", Shared: true},
	}
	srv := NewServer(accs, accs, "mail.hermex.test")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	f.ts = ts
	return f
}

func seedAutoMapStores(t *testing.T, f autoMapTestFixture) {
	t.Helper()
	mustWithStore(t, f.teamDir, func(st *objectstore.Store) error {
		return st.SetStoreOwners([]string{testUser})
	})
	mustWithStore(t, f.bobDir, func(st *objectstore.Store) error {
		return st.SetDelegates([]string{testUser})
	})
	mustWithStore(t, f.offDir, func(st *objectstore.Store) error {
		if err := st.SetStoreOwners([]string{testUser}); err != nil {
			return err
		}
		off := false
		return st.SetDelegateSettings(objectstore.DelegateSettings{
			DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe,
			Flags:                  map[string]objectstore.DelegateFlags{testUser: {AutoMap: &off}},
		})
	})
	mustWithStore(t, f.aclDir, func(st *objectstore.Store) error {
		return st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
			{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.RightsReviewer},
		})
	})
	mustWithStore(t, f.otherDir, func(st *objectstore.Store) error {
		return st.SetStoreOwners([]string{testUser})
	})
}

func mustWithStore(t *testing.T, dir string, fn func(*objectstore.Store) error) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	if err := fn(st); err != nil {
		t.Fatal(err)
	}
}

func postPOXRaw(t *testing.T, baseURL, body string, mapiHTTP bool) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/autodiscover/autodiscover.xml", strings.NewReader(body))
	mustNoErr(t, "build POX req", err)
	req.SetBasicAuth(testUser, testPass)
	if mapiHTTP {
		req.Header.Set("X-MapiHttpCapability", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, "do POX req", err)
	defer closeBody(t, resp)
	wantEq(t, "POX status", resp.StatusCode, http.StatusOK)
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read POX body", err)
	return string(raw)
}

func parsePOXAltMailboxes(t *testing.T, body string) (adUser, []adAlternativeMailbox) {
	t.Helper()
	var resp autodiscoverResponse
	if err := xml.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("unmarshal POX: %v\n%s", err, body)
	}
	return resp.Response.User, resp.Response.Account.AlternativeMailbox
}

func TestAutodiscoverDelegateAutoMappingPOXAndSOAP(t *testing.T) {
	f := newAutoMapFixture(t)
	assertPOXDelegateEntries(t, f.ts.URL)
	assertSOAPDelegateEntries(t, f.ts)
	assertSecondaryAutodiscoverTargets(t, f.ts)
}

func assertPOXDelegateEntries(t *testing.T, baseURL string) {
	t.Helper()
	assertPOXRPCEntries(t, baseURL)
	assertPOXMAPIEntries(t, baseURL)
}

func assertPOXRPCEntries(t *testing.T, baseURL string) {
	t.Helper()
	_, alts := parsePOXAltMailboxes(t, postPOXRaw(t, baseURL, "<Autodiscover/>", false))
	if len(alts) != 2 {
		t.Fatalf("POX RPC AlternativeMailbox count = %d, want 2: %+v", len(alts), alts)
	}
	want := []adAlternativeMailbox{
		{Type: "Delegate", DisplayName: "Bob Boss", LegacyDN: delegateEssdnPrefix + "bob@hermex.test", Server: "mail.hermex.test"},
		{Type: "Delegate", DisplayName: "Team Shared", LegacyDN: delegateEssdnPrefix + "team@hermex.test", Server: "mail.hermex.test"},
	}
	for i := range want {
		if alts[i] != want[i] {
			t.Fatalf("POX RPC entry[%d] = %+v, want %+v", i, alts[i], want[i])
		}
	}
}

func assertPOXMAPIEntries(t *testing.T, baseURL string) {
	t.Helper()
	_, alts := parsePOXAltMailboxes(t, postPOXRaw(t, baseURL, "<Autodiscover/>", true))
	if len(alts) != 2 {
		t.Fatalf("POX MAPI AlternativeMailbox count = %d, want 2: %+v", len(alts), alts)
	}
	want := []adAlternativeMailbox{
		{Type: "Delegate", DisplayName: "Bob Boss", SmtpAddress: "bob@hermex.test"},
		{Type: "Delegate", DisplayName: "Team Shared", SmtpAddress: "team@hermex.test"},
	}
	for i := range want {
		if alts[i] != want[i] {
			t.Fatalf("POX MAPI entry[%d] = %+v, want %+v", i, alts[i], want[i])
		}
	}
}

func assertSOAPDelegateEntries(t *testing.T, ts *httptest.Server) {
	t.Helper()
	resp, out := adSoapPost(t, ts, userSettingsEnvelope(testUser, "AlternateMailboxes"), true)
	wantEq(t, "SOAP status", resp.StatusCode, http.StatusOK)
	wantContains(t, "SOAP collection type", out, `AlternateMailboxCollectionSetting`)
	wantContains(t, "SOAP bob delegate", out, `<Type>Delegate</Type><DisplayName>Bob Boss</DisplayName><LegacyDN>`+delegateEssdnPrefix+`bob@hermex.test</LegacyDN><Server>mail.hermex.test</Server><SmtpAddress>bob@hermex.test</SmtpAddress>`)
	wantContains(t, "SOAP team delegate", out, `<Type>Delegate</Type><DisplayName>Team Shared</DisplayName><LegacyDN>`+delegateEssdnPrefix+`team@hermex.test</LegacyDN><Server>mail.hermex.test</Server><SmtpAddress>team@hermex.test</SmtpAddress>`)
	wantNotContains(t, "SOAP excludes opt-out", out, "optout@hermex.test")
	wantNotContains(t, "SOAP excludes acl-only", out, "acl@hermex.test")
	wantNotContains(t, "SOAP excludes cross-org", out, "other@foreign.test")
}

func assertSecondaryAutodiscoverTargets(t *testing.T, ts *httptest.Server) {
	t.Helper()
	secBody := postPOXRaw(t, ts.URL, `<Autodiscover><Request><EMailAddress>team@hermex.test</EMailAddress></Request></Autodiscover>`, true)
	u, alts := parsePOXAltMailboxes(t, secBody)
	if u.AutoDiscoverSMTPAddress != "team@hermex.test" || u.DisplayName != "Team Shared" {
		t.Fatalf("secondary POX User = %+v, want team@hermex.test / Team Shared", u)
	}
	if len(alts) != 0 {
		t.Fatalf("secondary POX must not chain AlternativeMailbox: %+v", alts)
	}
	wantContains(t, "secondary POX MailboxId", secBody, "MailboxId=team%40hermex.test")
	wantContains(t, "secondary POX IMAP LoginName stays caller", secBody, "<LoginName>"+testUser+"</LoginName>")

	// Opt-out hides from primary auto-mapping, but explicit secondary lookup stays authorized.
	optBody := postPOXRaw(t, ts.URL, `<Autodiscover><Request><EMailAddress>optout@hermex.test</EMailAddress></Request></Autodiscover>`, true)
	optUser, optAlts := parsePOXAltMailboxes(t, optBody)
	if optUser.AutoDiscoverSMTPAddress != "optout@hermex.test" || len(optAlts) != 0 {
		t.Fatalf("opt-out secondary POX User = %+v alts = %+v, want optout@hermex.test / empty", optUser, optAlts)
	}

	// Unauthorized (ACL-only) and cross-org targets fall back to caller identity.
	for _, blocked := range []string{"acl@hermex.test", "other@foreign.test", "nobody@hermex.test"} {
		body := postPOXRaw(t, ts.URL, `<Autodiscover><Request><EMailAddress>`+blocked+`</EMailAddress></Request></Autodiscover>`, true)
		gotUser, gotAlts := parsePOXAltMailboxes(t, body)
		if gotUser.AutoDiscoverSMTPAddress != testUser || len(gotAlts) != 2 {
			t.Fatalf("blocked target %q leaked or altered primary alts: user=%+v alts=%+v", blocked, gotUser, gotAlts)
		}
	}

	// SOAP secondary lookup returns target MailboxId and suppresses AlternateMailboxes.
	soapResp, soapOut := adSoapPost(t, ts, userSettingsEnvelope("team@hermex.test", "AutoDiscoverSMTPAddress", "UserDisplayName", "ExternalMapiHttpMailStoreUrl", "AlternateMailboxes"), true)
	wantEq(t, "SOAP secondary status", soapResp.StatusCode, http.StatusOK)
	wantContains(t, "SOAP secondary SMTP", soapOut, "<Value>team@hermex.test</Value>")
	wantContains(t, "SOAP secondary DisplayName", soapOut, "<Value>Team Shared</Value>")
	wantContains(t, "SOAP secondary MailboxId", soapOut, "MailboxId=team%40hermex.test")
	wantNotContains(t, "SOAP secondary omits AlternateMailboxes", soapOut, "AlternateMailboxCollectionSetting")
}
