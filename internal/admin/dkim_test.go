package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func dkimTestDir() *fakeDir {
	return &fakeDir{
		authOK:       true,
		uid:          7,
		roles:        []directory.AdminRole{{Role: directory.AdminSystem}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "hermex.test"},
	}
}

// TestDKIMGenerateStoresDisabled is the load-bearing test: generating a key stores it
// but does NOT enable signing, and the response shows the DNS record to publish, so
// signing never starts before the operator publishes the record and enables it.
func TestDKIMGenerateStoresDisabled(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauthReq := newRequest(t, "GET", ts.URL+"/admin/ui/domains/1/dkim/output?mode=txt", nil)
	unauthResp, err := noRedirectClient().Do(unauthReq)
	mustNoErr(t, err, "unauth GET")
	closeBody(t, unauthResp.Body)
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated dkim output = %d, want 303", unauthResp.StatusCode)
	}

	resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{})
	body := wantBody(t, resp, http.StatusOK, "generate")
	if !d.dkimFound {
		t.Fatal("a key must be stored after generate")
	}
	if d.dkimEnabled {
		t.Error("generating a key must NOT enable signing")
	}
	if d.dkimSelector != dkimSelector {
		t.Errorf("selector = %q, want %q", d.dkimSelector, dkimSelector)
	}
	if len(d.dkimPrivPEM) == 0 || !strings.Contains(d.dkimPublicTXT, "v=DKIM1") {
		t.Errorf("stored key incomplete: priv %d bytes, txt %q", len(d.dkimPrivPEM), d.dkimPublicTXT)
	}
	if !strings.Contains(body, "Publish the DNS record") {
		t.Errorf("response should tell the operator to publish the record:\n%s", body)
	}
}

// TestDKIMPanelReportsAFailedKeyRead proves a failed key read is reported and the
// panel offers no key controls. It rendered as "No DKIM key for this domain" with a
// generate form, and generating replaces the stored key the published record names.
func TestDKIMPanelReportsAFailedKeyRead(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, dkimSelector, "v=DKIM1; k=rsa; p=AAAA"
	d.readErrs = map[string]error{"GetDKIMKeyInfo": errReadFailed}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/domains/1", session), http.StatusOK, "domain page")
	panel := wantBody(t, htmxPUT(t, ts, "/admin/ui/domains/1/dkim/enable", session, csrf, url.Values{"enabled": {"1"}}), http.StatusOK, "enable")
	codeOut, output := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=txt", session)
	if codeOut != http.StatusOK {
		t.Fatalf("output fragment status = %d, want 200", codeOut)
	}
	for name, body := range map[string]string{"domain page": page, "enable": panel, "output": output} {
		wantContains(t, body, "DKIM key. The key controls are hidden", name+": the failed read is reported")
		if strings.Contains(body, "/dkim/generate") || strings.Contains(body, "No DKIM key for this domain") {
			t.Errorf("%s: a failed read offers to generate a key:\n%s", name, body)
		}
	}
}

// dkimOutputFragment fetches the read-only output fragment, which carries no CSRF token
// because it writes nothing.
func dkimOutputFragment(t *testing.T, ts *httptest.Server, path, session string) (int, string) {
	t.Helper()
	resp := authedGET(t, ts, path, session)
	defer closeBody(t, resp.Body)
	body := readBody(t, resp)
	return resp.StatusCode, string(body)
}

// TestDKIMGenerateStoresTheOperatorSelector proves a named selector is what gets stored,
// so the key publishes under the name the operator chose.
func TestDKIMGenerateStoresTheOperatorSelector(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"selector": {"S2024"}})
	wantStatus(t, resp, http.StatusOK, "generate selector")

	if d.dkimSelector != "s2024" {
		t.Errorf("selector = %q, want the lower-cased s2024", d.dkimSelector)
	}
}

// TestDKIMGenerateRejectsAnInvalidSelector is the load-bearing refusal: a selector that
// cannot be a DNS label must store nothing, or the key would publish under a name no
// receiver can look up while the panel claims a key exists.
func TestDKIMGenerateRejectsAnInvalidSelector(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	badSelectors := []string{
		"bad selector!", "-lead", "trail-", "a..b", ".a", "a.", "a_b", "../etc", "s\x00x", strings.Repeat("a", 64),
	}
	for idx := range badSelectors {
		sel := badSelectors[idx]
		resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"selector": {sel}})
		wantStatus(t, resp, http.StatusOK, "generate invalid selector "+sel)
		if d.dkimFound {
			t.Errorf("the invalid selector %q stored a key under %q", sel, d.dkimSelector)
			d.dkimFound = false
		}
	}
}

// TestDKIMGenerateAcceptsAValidSelector is the control for the refusals above: the
// RFC 6376 selector grammar allows hyphens inside a label, dots between labels, and
// a 63-character name.
func TestDKIMGenerateAcceptsAValidSelector(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	validSelectors := []string{"s-1", "2026.mail", strings.Repeat("a", 63)}
	for idx := range validSelectors {
		sel := validSelectors[idx]
		d.dkimFound = false
		resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"selector": {sel}})
		wantStatus(t, resp, http.StatusOK, "generate valid selector "+sel)
		if !d.dkimFound || d.dkimSelector != sel {
			t.Errorf("selector %q stored found=%v as %q", sel, d.dkimFound, d.dkimSelector)
		}
	}
}

// TestDKIMGenerateRejectsAnUnknownKeyType proves an algorithm hermEX cannot generate is
// refused rather than answered with a key of a different algorithm.
func TestDKIMGenerateRejectsAnUnknownKeyType(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"keytype": {"dsa"}})
	wantStatus(t, resp, http.StatusOK, "generate unknown key type")

	if d.dkimFound {
		t.Error("an unknown key type must store no key")
	}
}

// TestDKIMGenerateEd25519PublishesItsAlgorithm proves the key type reaches the generator:
// the stored record names ed25519, not the rsa default.
func TestDKIMGenerateEd25519PublishesItsAlgorithm(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"keytype": {"ed25519"}})
	wantStatus(t, resp, http.StatusOK, "generate ed25519")

	if !strings.Contains(d.dkimPublicTXT, "k=ed25519") {
		t.Errorf("stored record = %q, want a k=ed25519 tag", d.dkimPublicTXT)
	}
}

// TestDKIMOutputTXTMode proves the txt mode serves the record value on its own.
func TestDKIMOutputTXTMode(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, "hermex", "v=DKIM1; k=rsa; p=AAA"
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("empty csrf")
	}

	status, body := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=txt", session)

	if status != http.StatusOK {
		t.Fatalf("output = %d, want 200", status)
	}
	if !strings.Contains(body, "v=DKIM1; k=rsa; p=AAA") {
		t.Errorf("txt mode must serve the record value:\n%s", body)
	}
}

// TestDKIMOutputKeyMode proves the key mode serves the base64 key alone, with no tags.
func TestDKIMOutputKeyMode(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, "hermex", "v=DKIM1; k=rsa; p=AAA"
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("empty csrf")
	}

	code, body := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=key", session)
	if code != http.StatusOK {
		t.Fatalf("key mode status = %d, want 200", code)
	}
	if strings.Contains(body, "v=DKIM1") {
		t.Errorf("key mode must serve the key alone, without the record tags:\n%s", body)
	}
	if !strings.Contains(body, "AAA") {
		t.Errorf("key mode does not serve the key at all:\n%s", body)
	}
}

// TestDKIMOutputRecordMode proves the default mode serves a zone-file line naming the
// record.
func TestDKIMOutputRecordMode(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, "hermex", "v=DKIM1; k=rsa; p=AAA"
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("empty csrf")
	}

	code, body := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=record", session)
	if code != http.StatusOK {
		t.Fatalf("record mode status = %d, want 200", code)
	}
	if !strings.Contains(body, `hermex._domainkey.hermex.test. IN TXT &#34;v=DKIM1; k=rsa; p=AAA&#34;`) {
		t.Errorf("record mode must serve a zone-file line:\n%s", body)
	}
}

// TestDKIMEnableThenDisable proves enabling and disabling flip the stored flag.
func TestDKIMEnableThenDisable(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, "hermex", "v=DKIM1; k=rsa; p=AAA"
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPUT(t, ts, "/admin/ui/domains/1/dkim/enable", session, csrf, url.Values{"enabled": {"1"}})
	wantStatus(t, resp, http.StatusOK, "enable")
	if !d.dkimEnabled {
		t.Fatal("enable must turn signing on")
	}
	resp = htmxPUT(t, ts, "/admin/ui/domains/1/dkim/enable", session, csrf, url.Values{"enabled": {"0"}})
	wantStatus(t, resp, http.StatusOK, "disable")
	if d.dkimEnabled {
		t.Error("disable must turn signing off")
	}
}

// TestDomainAdminDKIMScopedAccess proves a domain admin can manage DKIM for its
// own domain (read, generate, toggle, delete) but is refused with 403 Forbidden
// for another domain's DKIM key.
func TestDomainAdminDKIMScopedAccess(t *testing.T) {
	d := dkimTestDir()
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}}
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT = true, "hermex", "v=DKIM1; k=rsa; p=AAA"
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	// Admin of domain 2 trying to manage domain 1: forbidden
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"selector": {"evil"}}), http.StatusForbidden, "forbidden generate")
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/domains/1/dkim/enable", session, csrf, url.Values{"enabled": {"1"}}), http.StatusForbidden, "forbidden enable")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/delete", session, csrf, url.Values{}), http.StatusForbidden, "forbidden delete")
	wantStatus(t, authedGET(t, ts, "/admin/ui/domains/1/dkim/output?mode=txt", session), http.StatusForbidden, "forbidden output")

	// Admin of domain 1: allowed
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}
	wantStatus(t, authedGET(t, ts, "/admin/ui/domains/1/dkim/output?mode=txt", session), http.StatusOK, "own output")
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/domains/1/dkim/enable", session, csrf, url.Values{"enabled": {"1"}}), http.StatusOK, "own enable")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{"selector": {"sel1"}}), http.StatusOK, "own generate")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/delete", session, csrf, url.Values{}), http.StatusOK, "own delete")
}

// TestDKIMGenerateNeverShowsThePrivateKey proves the generate response carries the
// public record only. The private key is stored, wrapped, in the directory and is
// exported only from the operator's shell, never over the panel.
func TestDKIMGenerateNeverShowsThePrivateKey(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	body := wantBody(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", session, csrf, url.Values{}), http.StatusOK, "generate")
	if strings.Contains(body, "PRIVATE KEY") {
		t.Errorf("the generate response carries the private key:\n%s", body)
	}
	codeFrag, output := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=record", session)
	if codeFrag != http.StatusOK {
		t.Fatalf("output fragment status = %d, want 200", codeFrag)
	}
	if strings.Contains(output, "PRIVATE KEY") {
		t.Errorf("the output fragment carries the private key:\n%s", output)
	}
}

// TestDKIMDelete proves deleting removes the key.
func TestDKIMDelete(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound = true
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/delete", session, csrf, url.Values{})
	wantStatus(t, resp, http.StatusOK, "delete")
	if d.dkimFound {
		t.Error("delete must remove the key")
	}
}

// TestDKIMKeyRotationEndpoints tests activating and deleting specific DKIM selectors,
// as well as ensuring proper RBAC enforcement.
func TestDKIMKeyRotationEndpoints(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT, d.dkimEnabled = true, "hermex", "v=DKIM1; k=rsa; p=AAA", true
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	// Activate selector
	actResp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex-2/activate", session, csrf, url.Values{})
	wantStatus(t, actResp, http.StatusOK, "activate selector")
	if d.dkimSelector != "hermex-2" {
		t.Errorf("active selector = %q, want hermex-2", d.dkimSelector)
	}

	// Delete specific selector
	delResp := htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex-2/delete", session, csrf, url.Values{})
	wantStatus(t, delResp, http.StatusOK, "delete selector")

	// Domain admin scoping test
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex/activate", session, csrf, url.Values{}), http.StatusForbidden, "forbidden activate")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex/delete", session, csrf, url.Values{}), http.StatusForbidden, "forbidden delete selector")

	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex/activate", session, csrf, url.Values{}), http.StatusOK, "own activate")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/hermex/delete", session, csrf, url.Values{}), http.StatusOK, "own delete selector")
}

func TestDKIMDualSigningModeAPIUIAndRBAC(t *testing.T) {
	d := dkimTestDir()
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/domains/1/dkim/mode", sess, csrf, `{"signing_mode":"bogus"}`), http.StatusBadRequest, "reject invalid mode")
	modeBody := wantBody(t, authedReq(t, ts, http.MethodPut, "/admin/domains/1/dkim/mode", sess, csrf, `{"signing_mode":"dual"}`), http.StatusOK, "set dual mode")
	wantContains(t, modeBody, `"signing_mode":"dual"`, "mode response dual")

	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", sess, csrf, url.Values{"selector": {"rsa1"}, "keytype": {"rsa"}}), http.StatusOK, "gen rsa1")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/generate", sess, csrf, url.Values{"selector": {"ed1"}, "keytype": {"ed25519"}}), http.StatusOK, "gen ed1")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/rsa1/activate", sess, csrf, url.Values{}), http.StatusOK, "activate rsa1")
	panel := wantBody(t, htmxPOST(t, ts, "/admin/ui/domains/1/dkim/ed1/activate", sess, csrf, url.Values{}), http.StatusOK, "activate ed1")
	wantContains(t, panel, "rsa1", "panel keeps rsa1")
	wantContains(t, panel, "ed1", "panel shows ed1")

	_, outHTML := dkimOutputFragment(t, ts, "/admin/ui/domains/1/dkim/output?mode=txt", sess)
	wantContains(t, outHTML, "rsa1._domainkey.hermex.test", "output lists rsa selector")
	wantContains(t, outHTML, "ed1._domainkey.hermex.test", "output lists ed25519 selector")

	getMode := wantBody(t, authedGET(t, ts, "/admin/domains/1/dkim/mode", sess), http.StatusOK, "get dual mode")
	wantContains(t, getMode, `"rsa1"`, "active keys include rsa1")
	wantContains(t, getMode, `"ed1"`, "active keys include ed1")

	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}}
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/domains/1/dkim/mode", sess, csrf, `{"signing_mode":"single"}`), http.StatusForbidden, "other domain mode write forbidden")
}
