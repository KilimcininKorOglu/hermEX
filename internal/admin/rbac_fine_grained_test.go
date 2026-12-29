package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

func setupFineGrainedServer(t *testing.T, perms ...directory.Permission) (*Server, *fakeDir, *fakeStore, string) {
	t.Helper()
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	alice := directory.UserDetail{ID: 2, Username: "alice@acme.test", DomainID: 1, Maildir: filepath.Join(t.TempDir(), "alice")}
	dir := &fakeDir{
		authOK:        true,
		uid:           50,
		perms:         perms,
		domains:       []directory.DomainInfo{dom1},
		orgs:          map[int64]directory.OrgInfo{10: {ID: 10, Name: "AcmeOrg"}},
		userDetail:    alice,
		knownUsers:    map[string]directory.UserDetail{alice.Username: alice},
		heldMailboxes: map[string]bool{alice.Username: true},
		namedRoles: map[int64]directory.RoleDetail{
			1: roleDetail(1, "Discovery Management", "", []directory.Permission{{Name: directory.PermDiscoveryManagement}}, nil),
		},
	}
	st := &fakeStore{
		heldItems: map[string][]objectstore.HeldItem{
			alice.Maildir: {{MessageID: 77, FolderID: 1, State: objectstore.DeletedStatePurgedHeld, Subject: "Evidence Subject", Sender: "bob@partner.test", Size: 512}},
		},
		heldExport: map[string]map[int64][]byte{
			alice.Maildir: {77: []byte("From: bob@partner.test\r\nSubject: Evidence Subject\r\n\r\npreserved bytes\r\n")},
		},
	}
	root := t.TempDir()
	sp, err := relay.Open(filepath.Join(root, "relay.sqlite3"))
	if err != nil {
		t.Fatalf("open relay spool: %v", err)
	}
	if err := sp.Close(); err != nil {
		t.Fatalf("close relay spool: %v", err)
	}
	srv := NewServer(dir, fakePaths{root: root}, []byte("fine-grained-test-secret"))
	srv.store = st
	tok := loginAdminSession(t, srv)
	return srv, dir, st, tok
}

func TestEDiscoverySeparationOfDuties(t *testing.T) {
	deniedCases := []struct {
		name  string
		perms []directory.Permission
	}{
		{"SystemAdminRO", []directory.Permission{{Name: directory.PermSystemAdminRO}}},
		{"DomainAdminRO", []directory.Permission{{Name: directory.PermDomainAdminRO, Params: "*"}}},
		{"DomainAdmin", []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}},
		{"OrgAdmin", []directory.Permission{{Name: directory.PermOrgAdmin, Params: "*"}}},
		{"ComplianceAdmin", []directory.Permission{{Name: directory.PermComplianceAdmin}}},
	}
	for _, tc := range deniedCases {
		t.Run("denied/"+tc.name, func(t *testing.T) {
			srv, _, _, tok := setupFineGrainedServer(t, tc.perms...)
			assertEDiscoveryStatus(t, srv, tok, http.StatusForbidden, false)
		})
	}
	allowedCases := []struct {
		name  string
		perms []directory.Permission
	}{
		{"DiscoveryManagement", []directory.Permission{{Name: directory.PermDiscoveryManagement}}},
		{"SystemAdmin", []directory.Permission{{Name: directory.PermSystemAdmin}}},
	}
	for _, tc := range allowedCases {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			srv, _, _, tok := setupFineGrainedServer(t, tc.perms...)
			assertEDiscoveryStatus(t, srv, tok, http.StatusOK, true)
		})
	}
}

func assertEDiscoveryStatus(t *testing.T, srv *Server, tok string, wantStatus int, wantBodyContent bool) {
	t.Helper()
	endpoints := []string{
		"/admin/ediscovery/alice@acme.test/items",
		"/admin/ediscovery/alice@acme.test/items/77/export",
		"/admin/ui/litigation-holds/ediscovery?email=alice@acme.test",
		"/admin/ui/litigation-holds/ediscovery/export?email=alice@acme.test&mid=77",
	}
	for _, ep := range endpoints {
		rec := adminAPICall(srv, tok, http.MethodGet, ep, nil)
		if rec.Code != wantStatus {
			t.Errorf("GET %s status = %d, want %d (%s)", ep, rec.Code, wantStatus, rec.Body.String())
		}
		if wantBodyContent && !strings.Contains(rec.Body.String(), "Evidence Subject") {
			t.Errorf("GET %s missing expected evidence content: %s", ep, rec.Body.String())
		}
	}
	page := adminUIGet(srv, tok, "/admin/ui/litigation-holds")
	if page.Code != http.StatusOK {
		t.Fatalf("GET /admin/ui/litigation-holds status = %d", page.Code)
	}
	hasPanel := strings.Contains(page.Body.String(), `id="ediscovery-panel"`)
	if hasPanel != wantBodyContent {
		t.Errorf("ediscovery-panel visibility = %t, want %t", hasPanel, wantBodyContent)
	}
}

func TestFineGrainedOperatorRBAC(t *testing.T) {
	t.Run("DiscoveryManagement", assertDiscoveryManagementOperator)
	t.Run("ComplianceAdmin", assertComplianceAdminOperator)
	t.Run("AuditReader", assertAuditReaderOperator)
	t.Run("QueueOperator", assertQueueOperator)
	t.Run("QuarantineOperator", assertQuarantineOperator)
	t.Run("BackupOperator", assertBackupOperator)
}

func assertStatusCheck(t *testing.T, srv *Server, tok, method, path string, body any, want int) {
	t.Helper()
	rec := adminAPICall(srv, tok, method, path, body)
	if rec.Code != want {
		t.Errorf("%s %s status = %d, want %d (%s)", method, path, rec.Code, want, rec.Body.String())
	}
}

func assertUIFormStatus(t *testing.T, srv *Server, tok, path string, vals url.Values, want int) {
	t.Helper()
	rec := adminUIPostForm(srv, tok, "csrf-tok", path, vals)
	if rec.Code != want {
		t.Errorf("POST %s status = %d, want %d (%s)", path, rec.Code, want, rec.Body.String())
	}
}

func assertDiscoveryManagementOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermDiscoveryManagement})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/litigation-holds", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPost, "/admin/litigation-holds", map[string]any{
		"target_type": "user", "target_label": "alice@acme.test", "reason": "Legal Hold",
	}, http.StatusCreated)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/cases", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPost, "/admin/ediscovery/cases", map[string]any{"name": "Discovery RBAC Matter"}, http.StatusCreated)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/dlp-rules", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func assertComplianceAdminOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermComplianceAdmin})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/dlp-rules", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/dlp-incidents", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodDelete, "/admin/dlp-incidents?days=30", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/journal-rules", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/transport-rules", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/moderation", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/moderation/settings", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPut, "/admin/moderation/settings", map[string]any{"default_expire_hours": 24}, http.StatusOK)
	assertUIFormStatus(t, srv, tok, "/admin/ui/moderation/settings", url.Values{"default_expire_hours": {"24"}}, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/litigation-holds", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/cases", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func assertAuditReaderOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermAuditReader})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit/export?format=json", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit/verify", nil, http.StatusOK)
	uiAudit := adminUIGet(srv, tok, "/admin/ui/audit")
	if uiAudit.Code != http.StatusOK || !strings.Contains(uiAudit.Body.String(), "/admin/ui/audit/verify") {
		t.Errorf("GET /admin/ui/audit status=%d or missing verify form", uiAudit.Code)
	}
	assertUIFormStatus(t, srv, tok, "/admin/ui/audit/verify", url.Values{}, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPut, "/admin/audit/settings", map[string]any{"retention_days": 30}, http.StatusForbidden)
	assertUIFormStatus(t, srv, tok, "/admin/ui/audit-retention", url.Values{"retention_days": {"30"}}, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func assertQueueOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermQueueOperator})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPost, "/admin/mailq/999/retry", nil, http.StatusNoContent)
	assertStatusCheck(t, srv, tok, http.MethodDelete, "/admin/mailq/999", nil, http.StatusNoContent)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/tasq/status", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ui/mailq", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ui/taskq", nil, http.StatusOK)
	assertUIFormStatus(t, srv, tok, "/admin/ui/mailq/retry", url.Values{"id": {"999"}}, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func assertQuarantineOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermQuarantineOperator})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ui/avquarantine", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ui/spam-history", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ui/users/alice@acme.test/quarantine", nil, http.StatusOK)
	assertUIFormStatus(t, srv, tok, "/admin/ui/users/alice@acme.test/quarantine/release", url.Values{"uid": {"1"}}, http.StatusOK)
	assertUIFormStatus(t, srv, tok, "/admin/ui/users/alice@acme.test/quarantine/delete", url.Values{"uid": {"1"}}, http.StatusOK)
	assertUIFormStatus(t, srv, tok, "/admin/ui/spam-history/retention", url.Values{"retain": {"500"}}, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func assertBackupOperator(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermBackupOperator})
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/targets", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPost, "/admin/backups/targets", map[string]any{
		"name": "op-local", "kind": "local", "local_path": t.TempDir(),
	}, http.StatusCreated)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/policies", nil, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/backups/runs", nil, http.StatusOK)
	uiBackups := adminUIGet(srv, tok, "/admin/ui/backups")
	if uiBackups.Code != http.StatusOK || !strings.Contains(uiBackups.Body.String(), "/admin/ui/backups/targets") {
		t.Errorf("GET /admin/ui/backups status=%d or missing write form", uiBackups.Code)
	}
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/mailq", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/audit", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil, http.StatusForbidden)
	assertStatusCheck(t, srv, tok, http.MethodGet, "/admin/roles", nil, http.StatusForbidden)
}

func TestMCPFineGrainedSeparationOfDuties(t *testing.T) {
	cases := []struct {
		name        string
		perms       []directory.Permission
		wantVisible []string
		wantHidden  []string
	}{
		{
			name:        "SystemAdminRO",
			perms:       []directory.Permission{{Name: directory.PermSystemAdminRO}},
			wantVisible: []string{"list_litigation_holds", "list_roles", "list_audit_events", "verify_audit_chain", "mailq", "list_backup_targets", "list_av_quarantine", "show_av_quarantine_settings", "list_phishing_reports", "list_egress_pools", "show_egress_pool", "check_egress_fcrdns", "list_zap_jobs", "show_zap_job", "show_zap_settings", "show_antibec_policy", "list_antibec_vips", "list_antibec_events", "test_antibec"},
			wantHidden:  []string{"list_held_items", "export_held_item", "list_ediscovery_cases", "create_role", "run_backup_policy", "show_av_quarantine", "download_av_quarantine", "release_quarantine", "delete_av_quarantine", "decide_phishing_report", "create_egress_pool", "pause_egress_ip", "set_domain_egress_pool", "run_zap", "rollback_zap_job", "set_zap_settings", "trigger_zap_clamav_scan", "set_antibec_policy", "delete_antibec_policy", "create_antibec_vip", "delete_antibec_vip"},
		},
		{
			name:        "DiscoveryManagement",
			perms:       []directory.Permission{{Name: directory.PermDiscoveryManagement}},
			wantVisible: []string{"list_litigation_holds", "create_litigation_hold", "list_held_items", "export_held_item", "list_ediscovery_cases", "validate_kql"},
			wantHidden:  []string{"list_dlp_rules", "list_audit_events", "mailq", "list_av_quarantine", "list_backup_targets"},
		},
		{
			name:        "ComplianceAdmin",
			perms:       []directory.Permission{{Name: directory.PermComplianceAdmin}},
			wantVisible: []string{"list_dlp_rules", "purge_dlp_incidents", "list_journal_rules", "list_transport_rules", "set_moderation_settings", "list_litigation_holds", "list_zap_jobs", "show_zap_job", "show_zap_settings", "show_antibec_policy", "set_antibec_policy", "create_antibec_vip", "list_antibec_events", "test_antibec"},
			wantHidden:  []string{"list_held_items", "export_held_item", "list_ediscovery_cases", "list_audit_events", "mailq", "list_backup_targets", "run_zap", "rollback_zap_job", "set_zap_settings", "trigger_zap_clamav_scan"},
		},
		{
			name:        "AuditReader",
			perms:       []directory.Permission{{Name: directory.PermAuditReader}},
			wantVisible: []string{"list_audit_events", "show_audit_event", "export_audit_events", "verify_audit_chain", "list_siem_sinks", "show_siem_sink", "list_zap_jobs", "show_zap_job", "show_zap_settings", "show_antibec_policy", "list_antibec_vips", "list_antibec_events"},
			wantHidden:  []string{"set_audit_retention", "create_siem_sink", "delete_siem_sink", "flush_siem", "list_held_items", "list_dlp_rules", "mailq", "list_backup_targets", "run_zap", "rollback_zap_job", "set_zap_settings", "trigger_zap_clamav_scan", "set_antibec_policy", "create_antibec_vip"},
		},
		{
			name:        "QueueOperator",
			perms:       []directory.Permission{{Name: directory.PermQueueOperator}},
			wantVisible: []string{"mailq", "flush_queue", "delete_queue_item", "taskq_status", "list_egress_pools", "show_egress_pool", "check_egress_fcrdns", "pause_egress_ip", "resume_egress_ip"},
			wantHidden:  []string{"status", "list_audit_events", "list_held_items", "list_backup_targets", "create_egress_pool", "update_egress_pool", "delete_egress_pool", "add_egress_ip", "reset_egress_warmup", "set_domain_egress_pool"},
		},
		{
			name:        "QuarantineOperator",
			perms:       []directory.Permission{{Name: directory.PermQuarantineOperator}},
			wantVisible: []string{"list_av_quarantine", "show_av_quarantine", "download_av_quarantine", "release_quarantine", "delete_av_quarantine", "deny_av_quarantine_request", "show_av_quarantine_settings", "show_archive_policy", "show_domain_archive_policy", "list_phishing_reports", "show_phishing_report", "decide_phishing_report", "delete_phishing_report", "list_user_quarantine", "user_quarantine_action", "spam_history", "run_zap", "list_zap_jobs", "show_zap_job", "rollback_zap_job", "show_zap_settings", "trigger_zap_clamav_scan", "show_antibec_policy", "list_antibec_events", "test_antibec"},
			wantHidden:  []string{"set_antispam", "set_av_quarantine_settings", "set_domain_av_policy", "set_archive_policy", "set_domain_archive_policy", "reset_domain_archive_policy", "mailq", "list_audit_events", "list_backup_targets", "list_held_items", "set_zap_settings", "set_antibec_policy", "create_antibec_vip"},
		},
		{
			name:        "BackupOperator",
			perms:       []directory.Permission{{Name: directory.PermBackupOperator}},
			wantVisible: []string{"list_backup_targets", "create_backup_policy", "run_backup_policy", "verify_backup_run", "backup_db", "backup_mail"},
			wantHidden:  []string{"ensure_schema", "mailq", "list_audit_events", "list_held_items"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMCPToolVisibilityForPerms(t, tc.perms, tc.wantVisible, tc.wantHidden)
		})
	}
}

func assertMCPToolVisibilityForPerms(t *testing.T, perms []directory.Permission, wantVisible, wantHidden []string) {
	t.Helper()
	dir := newMCPFakeDir()
	dir.userByID[42] = perms
	dir.tokens["tok-42"] = directory.MCPTokenAuth{
		TokenID: 42, UserID: 42, Username: "op@acme.test", Scope: directory.MCPScopeReadWrite,
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("mcp-fg-secret"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	sess := connectMCPClient(t, ts.URL+"/admin/mcp", "tok-42")

	list, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make(map[string]bool, len(list.Tools))
	for i := range list.Tools {
		names[list.Tools[i].Name] = true
	}
	for _, want := range wantVisible {
		if !names[want] {
			t.Errorf("expected tool %q visible, but missing", want)
		}
	}
	for _, hidden := range wantHidden {
		if names[hidden] {
			t.Errorf("expected tool %q hidden for separation of duties, but visible", hidden)
		}
		assertMCPToolRejected(t, sess, hidden)
	}
}

func assertMCPToolRejected(t *testing.T, sess *mcp.ClientSession, toolName string) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      toolName,
		Arguments: map[string]any{},
	})
	if err == nil && (res == nil || !res.IsError) {
		t.Errorf("CallTool(%q) succeeded unexpectedly for unauthorized role", toolName)
	}
}

func TestCloudMigrationRBACParityMCP(t *testing.T) {
	assertMCPToolVisibilityForPerms(t,
		[]directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		[]string{"list_migration_endpoints", "create_migration_endpoint", "list_migration_batches", "create_migration_batch", "trigger_migration_delta"},
		[]string{"ensure_schema", "set_migration_settings"},
	)
	assertMCPToolVisibilityForPerms(t,
		[]directory.Permission{{Name: directory.PermSystemAdminRO}},
		[]string{"list_migration_endpoints", "list_migration_batches", "list_migrations"},
		[]string{"create_migration_endpoint", "create_migration_batch", "delete_migration_endpoint", "trigger_migration_batch_cutover"},
	)
}
