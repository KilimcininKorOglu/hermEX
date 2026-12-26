package admin

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminLDAPServerRBACCRUDAndDNS(t *testing.T) {
	domDir := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	srv := NewServer(domDir, fakePaths{root: t.TempDir()}, []byte("ldap-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/ldap-server/settings", "", "", ""), http.StatusUnauthorized, "unauth settings")
	sess, csrf := loginCookies(t, ts)
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/ldap-server/settings", sess, csrf, ""), http.StatusForbidden, "dom admin settings forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/ldap-server/binds", sess, csrf, `{}`), http.StatusMethodNotAllowed, "wrong method")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/ldap-server/binds", sess, csrf, `{"name":"sys","domain_id":0,"enabled":true}`), http.StatusForbidden, "dom admin sys bind forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/ldap-server/binds", sess, csrf, `{"name":"other","domain_id":2,"enabled":true}`), http.StatusForbidden, "dom admin other bind forbidden")

	emptyBody := wantBody(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/ldap-server/binds", sess, csrf, ""), http.StatusOK, "empty binds")
	if !strings.Contains(emptyBody, `"binds":[]`) {
		t.Fatalf("empty binds JSON = %s, want {\"binds\":[]}", emptyBody)
	}
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/ldap-server/binds", sess, csrf, `{"name":"bad/name","domain_id":1,"enabled":true}`), http.StatusBadRequest, "bad bind name")
	if len(domDir.ldapServiceBinds) != 0 {
		t.Fatalf("refusals created binds: %+v", domDir.ldapServiceBinds)
	}
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/ldap-server/binds", sess, csrf, `{"name":"pbx1","domain_id":1,"enabled":true}`), http.StatusOK, "create dom1 bind")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/ldap-server/binds/1/rotate", sess, csrf, `{}`), http.StatusOK, "rotate dom1 bind")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/ldap-server/binds/1", sess, csrf, `{"description":"Updated","enabled":false}`), http.StatusOK, "update dom1 bind")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/ldap-server/binds/1", sess, csrf, ""), http.StatusNoContent, "delete dom1 bind")

	assertAdminLDAPServerSettingsAndDNS(t)
}

func assertAdminLDAPServerSettingsAndDNS(t *testing.T) {
	t.Helper()
	sysDir := &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	srv := NewServer(sysDir, fakePaths{root: t.TempDir()}, []byte("ldap-sys-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)

	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/ldap-server/settings", sess, csrf, `{"enabled":true,"max_results":99999,"max_search_seconds":15}`), http.StatusBadRequest, "invalid max_results")
	if sysDir.ldapServerSet {
		t.Fatal("invalid settings persisted")
	}
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPut, "/admin/ldap-server/settings", sess, csrf, `{"enabled":true,"require_tls":true,"allow_user_bind":false,"max_results":300,"max_search_seconds":15}`), http.StatusOK, "save valid settings")
	assertAdminLDAPDNSChecks(t)
}

func assertAdminLDAPDNSChecks(t *testing.T) {
	t.Helper()
	recsOff := PrescribeDomainDNSWithOptions("example.test", "mail.example.test", "", "", directory.MTASTSSettings{}, DomainDNSOptions{LDAPSRVEnabled: false})
	if hasRecordName(recsOff, "_ldap._tcp.example.test") || hasRecordName(recsOff, "_ldaps._tcp.example.test") {
		t.Fatalf("unexpected LDAP SRV records when disabled: %+v", recsOff)
	}
	recsOn := PrescribeDomainDNSWithOptions("example.test", "mail.example.test", "", "", directory.MTASTSSettings{}, DomainDNSOptions{LDAPSRVEnabled: true})
	if !hasRecordName(recsOn, "_ldap._tcp.example.test") || !hasRecordName(recsOn, "_ldaps._tcp.example.test") {
		t.Fatalf("missing LDAP SRV records when enabled: %+v", recsOn)
	}

	res := &ldapSRVFakeResolver{}
	rep := CheckDomainDNSWithOptions(context.Background(), res, "example.test", "mail.example.test", "", DomainCheckOptions{LDAPSRVEnabled: true})
	if !hasOKCheckLabel(rep.Items, "LDAP SRV") || !hasOKCheckLabel(rep.Items, "LDAPS SRV") {
		t.Fatalf("checkDomainDNSWithOptions missing LDAP/LDAPS SRV OK items: %+v", rep.Items)
	}
}

func hasOKCheckLabel(items []DNSCheckItem, label string) bool {
	for _, it := range items {
		if it.Label == label && it.OK {
			return true
		}
	}
	return false
}

func hasRecordName(recs []PrescribedRecord, name string) bool {
	for _, r := range recs {
		if r.Name == name {
			return true
		}
	}
	return false
}

type ldapSRVFakeResolver struct{}

func (ldapSRVFakeResolver) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }
func (ldapSRVFakeResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, nil
}
func (ldapSRVFakeResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, nil
}
func (ldapSRVFakeResolver) LookupSRV(_ context.Context, service, proto, _ string) (string, []*net.SRV, error) {
	if proto == "tcp" && service == "ldap" {
		return "", []*net.SRV{{Target: "mail.example.test.", Port: 389}}, nil
	}
	if proto == "tcp" && service == "ldaps" {
		return "", []*net.SRV{{Target: "mail.example.test.", Port: 636}}, nil
	}
	return "", nil, nil
}
