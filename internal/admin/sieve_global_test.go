package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminSieveGlobalScriptsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK:  true,
		uid:     7,
		domains: []directory.DomainInfo{{ID: 1, Name: "example.com"}, {ID: 2, Name: "other.com"}},
		roles:   []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	sysSess, sysCSRF := loginCookies(t, ts)

	// Invalid Sieve script rejected with 400.
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", sysSess, sysCSRF,
		`{"domain_id":0,"name":"common","script":"bogus_command;"}`),
		http.StatusBadRequest, "invalid global sieve script")

	// System admin saves system-wide (domain_id=0) and domain-scoped scripts.
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", sysSess, sysCSRF,
		`{"domain_id":0,"name":"common","script":"require [\"fileinto\"]; fileinto \"Archive\";"}`),
		http.StatusNoContent, "put system global script")
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", sysSess, sysCSRF,
		`{"domain_id":1,"name":"spam-route","script":"require [\"spamtest\",\"relational\",\"comparator-i;ascii-numeric\",\"fileinto\"]; if spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"5\" { fileinto \"Junk\"; }"}`),
		http.StatusNoContent, "put domain global script")

	listBody := wantBody(t, authedGET(t, ts, "/admin/sieve-global-scripts", sysSess), http.StatusOK, "list global scripts")
	var items []directory.SieveGlobalScript
	mustNoErr(t, json.Unmarshal([]byte(listBody), &items), "unmarshal global scripts")
	wantEq(t, len(items), 2, "global scripts count")

	// UI save & delete via htmx endpoints.
	uiOut := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/sieve-global", sysSess, sysCSRF, url.Values{
		"global_domain_id": {"0"}, "global_name": {"imapsieve-default"}, "global_script": {`require ["environment"]; keep;`},
	}), http.StatusOK, "ui save global script")
	wantContains(t, uiOut, `imapsieve-default`, "ui lists saved global script")

	wantStatus(t, authedReq(t, ts, http.MethodDelete, "/admin/sieve-global-scripts?domain_id=1&name=spam-route", sysSess, sysCSRF, ""),
		http.StatusNoContent, "delete domain global script")
}

func TestAdminSieveGlobalScriptsDomainAdminRBAC(t *testing.T) {
	d := &fakeDir{
		authOK:  true,
		uid:     8,
		domains: []directory.DomainInfo{{ID: 1, Name: "example.com"}, {ID: 2, Name: "other.com"}},
		perms:   []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
	}
	d.sieveGlobalScripts = []directory.SieveGlobalScript{
		{ID: 1, DomainID: 0, Name: "sys", Script: "keep;"},
		{ID: 2, DomainID: 1, Name: "d1", Script: "keep;"},
		{ID: 3, DomainID: 2, Name: "d2", Script: "keep;"},
	}
	ts := adminServer(t, d)
	domSess, domCSRF := loginCookies(t, ts)

	// Domain admin can only see its own domain script (not domain_id=0 or domain_id=2).
	listBody := wantBody(t, authedGET(t, ts, "/admin/sieve-global-scripts", domSess), http.StatusOK, "domain admin list")
	if strings.Contains(listBody, `"sys"`) || strings.Contains(listBody, `"d2"`) || !strings.Contains(listBody, `"d1"`) {
		t.Fatalf("domain admin scope leaked or omitted scripts: %s", listBody)
	}
	// Domain admin cannot write system-wide (domain_id=0) or another domain (domain_id=2).
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", domSess, domCSRF,
		`{"domain_id":0,"name":"sys","script":"keep;"}`), http.StatusForbidden, "domain admin forbid system global")
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", domSess, domCSRF,
		`{"domain_id":2,"name":"d2","script":"keep;"}`), http.StatusForbidden, "domain admin forbid other domain")
	// Domain admin can write own domain (domain_id=1).
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-global-scripts", domSess, domCSRF,
		`{"domain_id":1,"name":"d1-new","script":"keep;"}`), http.StatusNoContent, "domain admin allow own domain")
}
