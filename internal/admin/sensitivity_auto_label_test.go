package admin

import (
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminSensitivityAutoLabelRulesRESTAndRBAC(t *testing.T) {
	// Source: Admin sensitivity auto-label REST contract requiring non-null empty list,
	// strict JSON validation, RBAC denial for cross-scope callers, and dry-run evaluation.
	db := openAdminSensitivityDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM sensitivity_auto_label_rules"); err != nil {
			t.Errorf("cleanup auto rules: %v", err)
		}
	})
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sysCookie, sysCSRF := seedSensitivityAdmin(t, dir, srv)

	if st, body := sensReq(t, srv, http.MethodGet, "/admin/sensitivity-labels/auto-rules", "", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401: %s", st, body)
	}
	if st, body := sensReq(t, srv, http.MethodGet, "/admin/sensitivity-labels/auto-rules", sysCookie, sysCSRF, nil); st != http.StatusOK || !strings.Contains(body, `"rules":[]`) {
		t.Fatalf("empty list = %d: %s", st, body)
	}
	if st, body := sensReq(t, srv, http.MethodGet, "/admin/ui/sensitivity-labels", sysCookie, "", nil); st != http.StatusOK || !strings.Contains(body, "sensitivity-auto-rules-panel") {
		t.Fatalf("UI GET missing auto-rules panel: status=%d len=%d", st, len(body))
	}
	good := assertAdminAutoLabelCreateAndDryRun(t, srv, sysCookie, sysCSRF)
	assertDomainAdminCannotWriteGlobalAutoRule(t, dir, srv, good)
}

func assertAdminAutoLabelCreateAndDryRun(t *testing.T, srv *Server, sysCookie, sysCSRF string) map[string]any {
	t.Helper()
	bad := map[string]any{
		"name": "X", "unknown_field": 1, "label_uuid": directory.BuiltinLabelConfidentialUUID,
		"detectors": map[string]any{"keywords": []string{"secret"}},
	}
	if st, body := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels/auto-rules", sysCookie, sysCSRF, bad); st != http.StatusBadRequest {
		t.Fatalf("unknown field POST = %d, want 400: %s", st, body)
	}
	good := map[string]any{
		"name": "IBAN Auto", "scope_type": "global", "direction": "any", "mode": "recommend", "enabled": true,
		"label_uuid": directory.BuiltinLabelConfidentialUUID, "detectors": map[string]any{"builtin": []string{"iban"}},
	}
	if st, body := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels/auto-rules", sysCookie, sysCSRF, good); st != http.StatusCreated {
		t.Fatalf("create rule = %d: %s", st, body)
	}
	dry := map[string]any{
		"sender": "a@corp.test", "recipients": []string{"b@ext.test"}, "subject": "Pay", "body": "TR330006100519786457841326",
	}
	if st, body := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels/auto-rules/test", sysCookie, sysCSRF, dry); st != http.StatusOK || !strings.Contains(body, `"action":"recommend"`) {
		t.Fatalf("dry-run test = %d: %s", st, body)
	}
	return good
}

func assertDomainAdminCannotWriteGlobalAutoRule(t *testing.T, dir *directory.SQLDirectory, srv *Server, payload map[string]any) {
	t.Helper()
	doms, err := dir.ListDomains()
	if err != nil || len(doms) == 0 {
		t.Fatalf("list domains: %v", err)
	}
	email := "domauto@sens.test"
	uid, found, err := dir.UserID(email)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		uid, err = dir.CreateUser(email, "StrongPass!1", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := dir.GrantAdminRole(uid, directory.AdminDomain, doms[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	dCookie, dCSRF := srv.issueSession(email, uid)
	if st, body := sensReq(t, srv, http.MethodPost, "/admin/sensitivity-labels/auto-rules", dCookie, dCSRF, payload); st != http.StatusForbidden {
		t.Fatalf("domain admin global POST = %d, want 403: %s", st, body)
	}
}
