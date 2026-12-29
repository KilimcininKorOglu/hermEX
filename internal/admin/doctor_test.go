package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/doctor"
)

func TestDoctorAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	badResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/doctor?timeout=abc", "")
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid timeout status = %d, want 400", badResp.StatusCode)
	}
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/doctor?skip_dns=1&skip_ntp=1&timeout=5", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/doctor status = %d", resp.StatusCode)
	}
	var rep doctor.Report
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatalf("decode doctor report: %v", err)
	}
	if rep.Checks == nil || rep.Summary.Skip == 0 {
		t.Fatalf("unexpected doctor report: %+v", rep)
	}
	assertDomainAdminDoctorForbidden(t)
}

func assertDomainAdminDoctorForbidden(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    2,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	resp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/doctor?skip_dns=1&skip_ntp=1", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin GET /admin/doctor = %d, want 403", resp.StatusCode)
	}
}

func TestDoctorUIAndHookIntegration(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.SetOperatorHooks(OperatorHooks{
		Doctor: func(_ context.Context, opts doctor.Options, _ doctor.DNSCheckFunc) (doctor.Report, error) {
			return doctor.Report{
				OK:       true,
				Hostname: "mail.acme.test",
				Checks:   []doctor.Check{{Name: "config.permissions", Category: "config", Status: doctor.StatusPass, Detail: "mode 0600"}},
				Summary:  doctor.Summary{Pass: 1},
			}, nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	session, csrf := loginCookies(t, ts)
	body := wantBody(t, htmxPOST(t, ts, "/admin/ui/status/doctor", session, csrf, url.Values{"skip_dns": {"1"}, "skip_ntp": {"1"}}), http.StatusOK, "doctor ui")
	if !strings.Contains(body, "config.permissions") || !strings.Contains(body, "mode 0600") {
		t.Fatalf("unexpected doctor UI output:\n%s", body)
	}
}
