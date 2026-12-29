package admin

import (
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestArchivePolicyEndpointsAuthzAndValidation(t *testing.T) {
	srvQ, _, _, qTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermQuarantineOperator})
	if rec := adminAPICall(srvQ, qTok, http.MethodGet, "/admin/av-quarantine/archive-policy", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET global quarantine operator status=%d body=%s", rec.Code, rec.Body.String())
	}
	good := directory.DefaultArchivePolicySettings()
	good.EncryptedAction = directory.ArchiveActionReject
	if rec := adminAPICall(srvQ, qTok, http.MethodPut, "/admin/av-quarantine/archive-policy", good); rec.Code != http.StatusForbidden {
		t.Fatalf("quarantine operator PUT global status=%d, want 403", rec.Code)
	}

	srvSys, fd, _, sysTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdmin})
	domID, err := fd.CreateDomain("arch.test", "/tmp/arch.test")
	mustNoErr(t, err, "CreateDomain")

	bad := directory.DefaultArchivePolicySettings()
	bad.MaxRatio = 1
	if rec := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/av-quarantine/archive-policy", bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid ratio status=%d, want 400", rec.Code)
	}
	if rec := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/av-quarantine/archive-policy", good); rec.Code != http.StatusOK {
		t.Fatalf("sysadmin PUT global status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/domains/"+itoa64(domID)+"/archive-policy", good); rec.Code != http.StatusOK {
		t.Fatalf("sysadmin PUT domain status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := adminAPICall(srvSys, sysTok, http.MethodDelete, "/admin/domains/"+itoa64(domID)+"/archive-policy", nil); rec.Code != http.StatusOK {
		t.Fatalf("sysadmin DELETE domain status=%d body=%s", rec.Code, rec.Body.String())
	}

	ts := adminServer(t, &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}})
	session, csrfTok := loginCookies(t, ts)
	if csrfTok == "" {
		t.Fatal("expected csrf cookie from login")
	}
	req := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/avquarantine/archive-policy", strings.NewReader("enabled=on"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "missing csrf POST")
	defer closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d, want 403", resp.StatusCode)
	}
}
