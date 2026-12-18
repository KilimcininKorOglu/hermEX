package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestDKIMRotationDefaultsRESTUIAndRBAC(t *testing.T) {
	d := systemAdminDir()
	ts := adminServer(t, d)
	sysSess, sysCSRF := loginCookies(t, ts)

	resp := authedReq(t, ts, http.MethodPut, "/admin/dkim/rotation-defaults", sysSess, sysCSRF,
		`{"enabled":true,"interval_days":60,"grace_period_days":7,"key_type":"ed25519","selector_prefix":"rotkey","revoke_mode":"empty_p","dns_check_interval_minutes":10}`)
	body := wantBody(t, resp, http.StatusOK, "set dkim defaults")
	var defs directory.DKIMRotationDefaults
	if err := json.Unmarshal([]byte(body), &defs); err != nil {
		t.Fatal(err)
	}
	if !defs.Enabled || defs.IntervalDays != 60 || defs.KeyType != "ed25519" || defs.RevokeMode != directory.DKIMRevokeEmptyP {
		t.Fatalf("unexpected saved defaults: %+v", defs)
	}

	uiResp := htmxPOST(t, ts, "/admin/ui/dkim/rotation-defaults", sysSess, sysCSRF, url.Values{
		"enabled":                    {"on"},
		"auto_publish_dns":           {"on"},
		"interval_days":              {"45"},
		"grace_period_days":          {"10"},
		"key_type":                   {"rsa"},
		"selector_prefix":            {"hermex"},
		"revoke_mode":                {"delete"},
		"dns_check_interval_minutes": {"5"},
	})
	wantStatus(t, uiResp, http.StatusOK, "ui save defaults")

	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/dkim/rotation-defaults", sysSess, sysCSRF, `{"interval_days":2}`), http.StatusBadRequest, "reject short interval")

	roDir := &fakeDir{authOK: true, uid: 9, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	roTS := adminServer(t, roDir)
	roSess, roCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/dkim/rotation-defaults", roSess), http.StatusOK, "ro get defaults")
	wantStatus(t, authedReq(t, roTS, http.MethodPut, "/admin/dkim/rotation-defaults", roSess, roCSRF, `{}`), http.StatusForbidden, "ro put defaults forbidden")
}

func TestDKIMDomainRotationLifecycleAPIAndRBAC(t *testing.T) {
	d := dkimTestDir()
	d.dkimFound, d.dkimSelector, d.dkimPublicTXT, d.dkimEnabled = true, "hermex", "v=DKIM1; k=rsa; p=OLDKEY", true
	d.dkimPrivPEM = []byte("SUPER-SECRET-PRIVATE-KEY")
	ts := adminServer(t, d)
	sess, csrf := loginCookies(t, ts)

	setResp := authedReq(t, ts, http.MethodPut, "/admin/domains/1/dkim/rotation", sess, csrf,
		`{"enabled":true,"interval_days":30,"grace_period_days":7,"auto_publish_dns":false}`)
	wantStatus(t, setResp, http.StatusOK, "set domain rotation policy")

	rotResp := authedReq(t, ts, http.MethodPost, "/admin/domains/1/dkim/rotate", sess, csrf, "")
	rotBody := wantBody(t, rotResp, http.StatusOK, "stage rotation key")
	if strings.Contains(rotBody, "SUPER-SECRET-PRIVATE-KEY") || strings.Contains(rotBody, "PRIVATE KEY") {
		t.Fatalf("rotation response leaked private key material: %s", rotBody)
	}
	if !strings.Contains(rotBody, `"staged_selector":"`) {
		t.Fatalf("expected staged_selector in rotate response, got %s", rotBody)
	}

	keys, err := d.ListDKIMKeys("hermex.test")
	if err != nil || len(keys) != 2 {
		t.Fatalf("expected 2 keys after stage, got %+v (err=%v)", keys, err)
	}
	staged := keys[1]

	chkNoDNS := authedReq(t, ts, http.MethodPost, "/admin/domains/1/dkim/rotate?check_only=true", sess, csrf, "")
	chkNoDNSBody := wantBody(t, chkNoDNS, http.StatusOK, "check without dns")
	if strings.Contains(chkNoDNSBody, `"promoted_selector":"`+staged.Selector) {
		t.Fatalf("must not promote before DNS TXT propagates: %s", chkNoDNSBody)
	}

	r := acmeResolver()
	r.txt[staged.Selector+"._domainkey.hermex.test"] = []string{staged.PublicTXT}

	// Inject matching DNS resolver into a test server backed by the same fakeDir.
	tsDNS := adminServerDNS(t, d, r)
	dnsSess, dnsCSRF := loginCookies(t, tsDNS)
	promResp := authedReq(t, tsDNS, http.MethodPost, "/admin/domains/1/dkim/rotate?check_only=true", dnsSess, dnsCSRF, "")
	promBody := wantBody(t, promResp, http.StatusOK, "promote after dns")
	if !strings.Contains(promBody, `"promoted_selector":"`+staged.Selector+`"`) {
		t.Fatalf("expected promote after DNS TXT matches, body=%s", promBody)
	}

	retResp := authedReq(t, ts, http.MethodPost, "/admin/domains/1/dkim/hermex/retire", sess, csrf, "")
	wantStatus(t, retResp, http.StatusOK, "retire superseded selector")

	// Domain scoping check: domain admin for domain 2 must be rejected on domain 1.
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}}
	wantStatus(t, authedGET(t, ts, "/admin/domains/1/dkim/rotation", sess), http.StatusForbidden, "other domain read forbidden")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/domains/1/dkim/rotate", sess, csrf, ""), http.StatusForbidden, "other domain rotate forbidden")
}
