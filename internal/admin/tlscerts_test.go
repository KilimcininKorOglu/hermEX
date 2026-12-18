package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"hermex/internal/directory"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// genCertKeyPEM returns a throwaway self-signed certificate (with the given SAN
// names and expiry) and its key, in PEM, for the validation and upload tests.
func genCertKeyPEM(t *testing.T, cn string, dnsNames []string, notAfter time.Time) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

// TestValidateTLSCert proves the gate an upload must pass before it is stored: a
// matching pair within its validity is accepted and its expiry and SAN names are
// surfaced, while a mismatched key, an expired certificate, and garbage are each
// rejected, a bad certificate must never reach the listener.
func TestValidateTLSCert(t *testing.T) {
	cert, key := genCertKeyPEM(t, "mail.example.com", []string{"mail.example.com", "autodiscover.example.com"}, time.Now().Add(365*24*time.Hour))
	notAfter, dnsNames, err := validateTLSCert(cert, key)
	if err != nil {
		t.Fatalf("a valid pair was rejected: %v", err)
	}
	if notAfter <= time.Now().UnixMilli() {
		t.Errorf("notAfter = %d, want a future expiry", notAfter)
	}
	if strings.Join(dnsNames, ",") != "mail.example.com,autodiscover.example.com" {
		t.Errorf("dnsNames = %v, want the certificate's SAN host names", dnsNames)
	}

	// A key from a different certificate must not pass, pairing is the core check.
	_, otherKey := genCertKeyPEM(t, "other.example.com", nil, time.Now().Add(time.Hour))
	if _, _, err := validateTLSCert(cert, otherKey); err == nil {
		t.Error("a mismatched key was accepted; the pair check must reject it")
	}

	// An already-expired certificate must be rejected even though the pair is valid.
	expiredCert, expiredKey := genCertKeyPEM(t, "old.example.com", nil, time.Now().Add(-24*time.Hour))
	if _, _, err := validateTLSCert(expiredCert, expiredKey); err == nil {
		t.Error("an expired certificate was accepted; it must be rejected")
	}

	// Non-PEM input must error rather than panic.
	if _, _, err := validateTLSCert("not a cert", "not a key"); err == nil {
		t.Error("garbage input was accepted")
	}
}

// TestTLSCertUploadStoresAndDelete proves the panel flow end to end against the
// store: a valid upload is stored and confirmed, a garbage upload is rejected and
// changes nothing, and a delete removes the certificate. It guards the handler
// wiring and the template that the pure validation test cannot.
func TestTLSCertUploadStoresAndDelete(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	unauthReq := newRequest(t, "GET", ts.URL+"/admin/ui/tls", nil)
	unauthResp, err := noRedirectClient().Do(unauthReq)
	mustNoErr(t, err, "unauth GET")
	closeBody(t, unauthResp.Body)
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated tls GET = %d, want 303", unauthResp.StatusCode)
	}

	cert, key := genCertKeyPEM(t, "mail.example.com", []string{"mail.example.com"}, time.Now().Add(365*24*time.Hour))
	resp := htmxPOST(t, ts, "/admin/ui/tls/upload", session, csrf, url.Values{"name": {""}, "cert": {cert}, "key": {key}})
	body := wantBody(t, resp, http.StatusOK, "upload")
	if !strings.Contains(body, "Stored the default certificate") {
		t.Errorf("upload response missing the stored-confirmation; got: %s", body)
	}
	if len(d.tlsCerts) != 1 {
		t.Fatalf("store has %d certs after upload, want 1", len(d.tlsCerts))
	}

	// A garbage upload is rejected and leaves the store untouched.
	bad := htmxPOST(t, ts, "/admin/ui/tls/upload", session, csrf, url.Values{"cert": {"nope"}, "key": {"nope"}})
	badBody := wantBody(t, bad, http.StatusOK, "garbage upload")
	if !strings.Contains(badBody, "Upload rejected") {
		t.Errorf("garbage upload was not rejected; got: %s", badBody)
	}
	if len(d.tlsCerts) != 1 {
		t.Errorf("garbage upload changed the store: %d certs", len(d.tlsCerts))
	}

	// Delete removes the stored certificate.
	del := htmxPOST(t, ts, "/admin/ui/tls/delete", session, csrf, url.Values{"name": {""}})
	wantStatus(t, del, http.StatusOK, "delete cert")
	if len(d.tlsCerts) != 0 {
		t.Errorf("delete left %d certs, want 0", len(d.tlsCerts))
	}
}

// TestTLSFormsNeedASystemAdmin proves a domain admin can neither replace the
// serving certificate, remove it, switch the certificate mode nor change MTA-STS:
// each one decides how every domain on the server is reached.
func TestTLSFormsNeedASystemAdmin(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	cert, key := genCertKeyPEM(t, "mail.attacker.test", []string{"mail.attacker.test"}, time.Now().Add(24*time.Hour))
	for _, c := range []struct {
		path string
		form url.Values
	}{
		{"/admin/ui/tls/upload", url.Values{"name": {""}, "cert": {cert}, "key": {key}}},
		{"/admin/ui/tls/delete", url.Values{"name": {""}}},
		{"/admin/ui/tls/mode", url.Values{"mode": {"manual"}}},
		{"/admin/ui/mtasts", url.Values{"mtasts_mode": {"testing"}}},
	} {
		wantStatus(t, htmxPOST(t, ts, c.path, session, csrf, c.form), http.StatusForbidden, "domain-admin "+c.path)
	}
	if len(d.tlsCerts) != 0 || d.tlsSettings != nil || d.mtastsSettings != nil {
		t.Errorf("a domain admin changed TLS state: certs %d, mode %+v, mta-sts %+v", len(d.tlsCerts), d.tlsSettings, d.mtastsSettings)
	}
	wantStatus(t, authedGET(t, ts, "/admin/ui/tls", session), http.StatusForbidden, "domain-admin TLS page")
}

// TestTLSCertListReportsAReadFailure proves a failed certificate read says so in
// the table. It rendered as "No uploaded certificates", which tells the operator
// the listeners serve the config-file certificate when that is unknown.
func TestTLSCertListReportsAReadFailure(t *testing.T) {
	d := systemAdminDir()
	d.readErrs = map[string]error{"ListTLSCerts": errReadFailed}
	ts := adminServer(t, d)
	session, _ := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/tls", session), http.StatusOK, "tls page")
	wantContains(t, page, "Could not read the stored certificates", "the failed read is reported")
	if strings.Contains(page, "No uploaded certificates") {
		t.Errorf("a failed read rendered as no stored certificates:\n%s", page)
	}
}

// TestTLSSaveAuditsAnUnreadablePriorValue proves a save whose prior value could
// not be read records that in the audit entry. The entry claimed an empty prior
// value, which is a state that was never stored.
func TestTLSSaveAuditsAnUnreadablePriorValue(t *testing.T) {
	for _, tc := range []struct {
		read, path string
		form       url.Values
		field      string
	}{
		{"GetTLSSettings", "/admin/ui/tls/mode", url.Values{"mode": {"manual"}}, "old_mode"},
		{"GetMTASTSSettings", "/admin/ui/mtasts", url.Values{"mtasts_mode": {"testing"}}, "old_enabled"},
		{"GetMTASTSSettings", "/admin/ui/mtasts", url.Values{"mtasts_mode": {"testing"}}, "old_mode"},
	} {
		d := systemAdminDir()
		d.readErrs = map[string]error{tc.read: errReadFailed}
		ts, sink := loggingAdminServer(t, d)
		session, csrf := loginCookies(t, ts)
		resp := htmxPOST(t, ts, tc.path, session, csrf, tc.form)
		closeBody(t, resp.Body)

		e, ok := sink.find("setting.change")
		if !ok {
			t.Fatalf("%s: the save recorded no setting.change event", tc.path)
		}
		if e.Fields[tc.field] != "unreadable" {
			t.Errorf("%s: %s = %v, want unreadable", tc.path, tc.field, e.Fields[tc.field])
		}
	}
}

// TestTLSSettingsModeSwitch proves the panel saves the certificate mode the gateway
// reads at startup: acme mode requires an account email, ToS agreement and an explicit
// CA directory URL (a save missing any of them is rejected and writes nothing, so the
// gateway never reaches out to a CA without consent and never defaults to Let's
// Encrypt production by an empty-URL slip), a complete acme save is stored, and manual
// mode is always accepted.
func TestTLSSettingsModeSwitch(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	bad := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{"mode": {"acme"}, "acme_email": {"ops@example.com"}})
	bb := wantBody(t, bad, http.StatusOK, "acme without agreement")
	if !strings.Contains(bb, "terms of service") {
		t.Errorf("acme without agreement was not rejected; got: %s", bb)
	}
	if d.tlsSettings != nil {
		t.Errorf("a rejected save still wrote settings: %+v", d.tlsSettings)
	}

	noURL := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode": {"acme"}, "acme_email": {"ops@example.com"}, "acme_agreed": {"on"},
	})
	nb := wantBody(t, noURL, http.StatusOK, "acme without CA URL")
	if !strings.Contains(nb, "CA directory URL") {
		t.Errorf("acme with a blank CA URL was not rejected; got: %s", nb)
	}

	good := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode": {"acme"}, "acme_email": {"ops@example.com"},
		"acme_ca_url": {"https://pebble:14000/dir"}, "acme_agreed": {"on"},
		"acme_challenge": {"dns-01"}, "acme_wildcard": {"on"},
	})
	wantStatus(t, good, http.StatusOK, "acme save")
	if d.tlsSettings == nil || d.tlsSettings.Mode != "acme" || d.tlsSettings.ACMEChallenge != "dns-01" || !d.tlsSettings.ACMEWildcard {
		t.Fatalf("acme save = %+v, want dns-01 + wildcard", d.tlsSettings)
	}

	man := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{"mode": {"manual"}})
	wantStatus(t, man, http.StatusOK, "manual save")
	if d.tlsSettings.Mode != "manual" {
		t.Errorf("manual save mode = %q, want manual", d.tlsSettings.Mode)
	}
}

func TestTLSSettingsRejectsWildcardWithALPN(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wildALPN := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode": {"acme"}, "acme_email": {"ops@example.com"},
		"acme_ca_url": {"https://pebble:14000/dir"}, "acme_agreed": {"on"},
		"acme_challenge": {"tls-alpn-01"}, "acme_wildcard": {"on"},
	})
	wb := wantBody(t, wildALPN, http.StatusOK, "wildcard with tls-alpn-01")
	if !strings.Contains(wb, "DNS-01") {
		t.Errorf("wildcard with tls-alpn-01 was not rejected; got: %s", wb)
	}
}

// TestMTASTSSettingsForm proves the panel saves MTA-STS publishing and that switching
// to enforce is gated: enforce mode makes senders refuse mail to a non-validated MX,
// so it must not flip on from a stray click, only an explicit confirmation enables
// it. Testing mode and disabling carry no such gate.
func TestMTASTSSettingsForm(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	// Enable in testing mode → saved, and the panel renders the MTA-STS form back.
	on := wantBody(t, htmxPOST(t, ts, "/admin/ui/mtasts", session, csrf, url.Values{
		"mtasts_enabled": {"on"}, "mtasts_mode": {"testing"}, "mtasts_max_age": {"86400"},
	}), http.StatusOK, "save testing mode")
	if d.mtastsSettings == nil {
		t.Fatal("testing mode saved nothing")
	}
	wantTrue(t, d.mtastsSettings.Enabled, "publishing is enabled")
	wantEq(t, d.mtastsSettings.Mode, "testing", "stored mode")
	wantEq(t, d.mtastsSettings.MaxAge, 86400, "stored max age")
	wantContains(t, on, "MTA-STS policy publishing", "the panel renders the form back")

	// Enforce WITHOUT the confirmation is rejected and does not flip the stored mode.
	bad := wantBody(t, htmxPOST(t, ts, "/admin/ui/mtasts", session, csrf, url.Values{
		"mtasts_enabled": {"on"}, "mtasts_mode": {"enforce"}, "mtasts_max_age": {"86400"},
	}), http.StatusOK, "unconfirmed enforce")
	wantContains(t, bad, "refuse mail", "unconfirmed enforce is refused with its consequence")
	wantEq(t, d.mtastsSettings.Mode, "testing", "the stored mode after an unconfirmed enforce")

	// Enforce WITH the confirmation is saved.
	ok := htmxPOST(t, ts, "/admin/ui/mtasts", session, csrf, url.Values{
		"mtasts_enabled": {"on"}, "mtasts_mode": {"enforce"}, "mtasts_max_age": {"604800"}, "mtasts_enforce_confirm": {"on"},
	})
	wantStatus(t, ok, http.StatusOK, "confirmed enforce")
	wantEq(t, d.mtastsSettings.Mode, "enforce", "the stored mode after a confirmed enforce")
	wantEq(t, d.mtastsSettings.MaxAge, 604800, "the stored max age after a confirmed enforce")

	// Disabling carries no gate.
	off := htmxPOST(t, ts, "/admin/ui/mtasts", session, csrf, url.Values{"mtasts_mode": {"testing"}})
	wantStatus(t, off, http.StatusOK, "disable mtasts")
	wantFalse(t, d.mtastsSettings.Enabled, "publishing after the disable")
	wantEq(t, d.mtastsSettings.MaxAge, directory.MTASTSDefaultMaxAge, "a blank max age takes the default")

	// A max age that is a typo, negative or past RFC 8461's one-year cap was swapped
	// for the default (or stored past the cap); each is now refused with nothing saved.
	for _, bad := range []string{"6048OO", "-1", "31557601"} {
		d.mtastsSettings = nil
		body := wantBody(t, htmxPOST(t, ts, "/admin/ui/mtasts", session, csrf, url.Values{
			"mtasts_mode": {"testing"}, "mtasts_max_age": {bad},
		}), http.StatusOK, "max age "+bad)
		wantContains(t, body, "31557600", "the refusal names the range for "+bad)
		if d.mtastsSettings != nil {
			t.Errorf("max age %q was stored as %+v", bad, *d.mtastsSettings)
		}
	}
}

func TestTLSSettingsSMIMECipherPreservedAndValidated(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode":         {"manual"},
		"smime_cipher": {directory.SMIMECipherAES256CBC},
	})
	wantStatus(t, resp, http.StatusOK, "save smime_cipher")
	if d.tlsSettings == nil || d.tlsSettings.SMIMECipher != directory.SMIMECipherAES256CBC {
		t.Fatalf("SMIMECipher = %+v, want %s", d.tlsSettings, directory.SMIMECipherAES256CBC)
	}

	// Omitting smime_cipher when updating TLS mode keeps the existing cipher.
	keepResp := htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode": {"manual"},
	})
	wantStatus(t, keepResp, http.StatusOK, "preserve smime_cipher")
	if d.tlsSettings.SMIMECipher != directory.SMIMECipherAES256CBC {
		t.Fatalf("omitting smime_cipher overwrote stored value: %+v", d.tlsSettings)
	}

	// Unsupported cipher must be rejected without modifying stored settings.
	badBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/tls/mode", session, csrf, url.Values{
		"mode":         {"manual"},
		"smime_cipher": {"des-ede3-cbc"},
	}), http.StatusOK, "reject invalid smime_cipher")
	wantContains(t, badBody, "Unsupported outbound S/MIME cipher", "invalid cipher rejection")
	if d.tlsSettings.SMIMECipher != directory.SMIMECipherAES256CBC {
		t.Fatalf("invalid cipher mutated settings: %+v", d.tlsSettings)
	}
}
