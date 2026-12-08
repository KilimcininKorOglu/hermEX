package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/quarantine"
)

type fakeAVQuarantineExec struct {
	rawByID   map[int64][]byte
	released  map[int64][]string
	releaseFn func(id int64, rcpts []string, actor, reason string) (directory.QuarantineRecord, []string, error)
}

func (f *fakeAVQuarantineExec) Preview(id int64) (quarantine.Preview, error) {
	raw, ok := f.rawByID[id]
	if !ok {
		return quarantine.Preview{}, http.ErrAbortHandler
	}
	return quarantine.InspectRaw(raw), nil
}

func (f *fakeAVQuarantineExec) LoadRaw(id int64) ([]byte, error) {
	raw, ok := f.rawByID[id]
	if !ok {
		return nil, http.ErrAbortHandler
	}
	return raw, nil
}

func (f *fakeAVQuarantineExec) Release(id int64, recipients []string, actor, reason string) (directory.QuarantineRecord, []string, error) {
	if f.releaseFn != nil {
		return f.releaseFn(id, recipients, actor, reason)
	}
	f.released[id] = recipients
	return directory.QuarantineRecord{ID: id, Status: directory.AVStatusReleased}, recipients, nil
}

func setupAVQuarantineServer(t *testing.T, perms ...directory.Permission) (*Server, *fakeDir, string) {
	t.Helper()
	srv, dir, _, tok := setupFineGrainedServer(t, perms...)
	rawAV := []byte("From: attacker@evil.test\r\nTo: alice@acme.test\r\nSubject: Malware Invoice\r\nContent-Type: text/plain\r\n\r\nEICAR body\r\n")
	rawPhish := []byte("From: spoof@phish.test\r\nTo: alice@acme.test\r\nSubject: Reset Password\r\nContent-Type: text/plain\r\n\r\nClick link\r\n")

	dir.quarantine = []directory.QuarantineRecord{
		{
			ID:                   11,
			QuarantineEntry:      directory.QuarantineEntry{Direction: "inbound", MailFrom: "attacker@evil.test", Recipients: []string{"alice@acme.test"}, Subject: "Malware Invoice", VirusName: "Eicar-Test-Signature", InfectedFile: "inv.exe", DomainID: 1, CreatedAt: 1000, SizeBytes: int64(len(rawAV))},
			Status:               directory.AVStatusHeld,
			ReleaseRequestStatus: directory.AVReqPending,
			ReleaseRequestedBy:   "alice@acme.test",
			ReleaseRequestReason: "Need invoice",
		},
	}
	dir.ensureQuarantineState()
	dir.phishReports[21] = directory.PhishingReport{
		ID: 21, ReportType: directory.ReportTypePhishing, Reporter: "alice@acme.test", DomainID: 1,
		MailFrom: "spoof@phish.test", Subject: "Reset Password", SHA256: "abc", Status: directory.PhishStatusOpen, CreatedAt: 1100,
	}
	dir.phishPayloads[21] = rawPhish

	exec := &fakeAVQuarantineExec{
		rawByID:  map[int64][]byte{11: rawAV},
		released: map[int64][]string{},
		releaseFn: func(id int64, rcpts []string, actor, reason string) (directory.QuarantineRecord, []string, error) {
			rec := dir.quarantine[0]
			rec.Status = directory.AVStatusReleased
			rec.DecidedBy = actor
			rec.DecidedAt = time.Now().Unix()
			rec.DecisionReason = reason
			dir.quarantine[0] = rec
			targets := rcpts
			if len(targets) == 0 {
				targets = rec.Recipients
			}
			return rec, targets, nil
		},
	}
	srv.SetAVQuarantineExecutor(exec)
	return srv, dir, tok
}

func TestAVQuarantineAndPhishingRBACMatrix(t *testing.T) {
	readOnlyMetaRoles := []struct {
		name  string
		perms []directory.Permission
	}{
		{"SystemAdminRO", []directory.Permission{{Name: directory.PermSystemAdminRO}}},
		{"OrgAdmin", []directory.Permission{{Name: directory.PermOrgAdmin, Params: "10"}}},
		{"DomainAdmin", []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}},
		{"DomainAdminRO", []directory.Permission{{Name: directory.PermDomainAdminRO, Params: "1"}}},
	}
	for _, tc := range readOnlyMetaRoles {
		t.Run("metaOnly/"+tc.name, func(t *testing.T) {
			srv, _, tok := setupAVQuarantineServer(t, tc.perms...)
			if rec := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine", nil); rec.Code != http.StatusOK {
				t.Fatalf("list av-quarantine status = %d, want 200", rec.Code)
			}
			if rec := adminAPICall(srv, tok, http.MethodGet, "/admin/phishing-reports", nil); rec.Code != http.StatusOK {
				t.Fatalf("list phishing-reports status = %d, want 200", rec.Code)
			}
			for _, denyReq := range []struct{ method, path string }{
				{http.MethodGet, "/admin/av-quarantine/11"},
				{http.MethodGet, "/admin/av-quarantine/11/download?format=eml"},
				{http.MethodPost, "/admin/av-quarantine/11/release"},
				{http.MethodDelete, "/admin/av-quarantine/11"},
				{http.MethodGet, "/admin/phishing-reports/21"},
				{http.MethodPost, "/admin/phishing-reports/21/decide"},
				{http.MethodDelete, "/admin/phishing-reports/21"},
			} {
				rec := adminAPICall(srv, tok, denyReq.method, denyReq.path, nil)
				if rec.Code != http.StatusForbidden {
					t.Errorf("%s %s status = %d, want 403", denyReq.method, denyReq.path, rec.Code)
				}
			}
		})
	}

	noAccessRoles := []struct {
		name  string
		perms []directory.Permission
	}{
		{"ComplianceAdmin", []directory.Permission{{Name: directory.PermComplianceAdmin}}},
		{"DiscoveryManagement", []directory.Permission{{Name: directory.PermDiscoveryManagement}}},
		{"AuditReader", []directory.Permission{{Name: directory.PermAuditReader}}},
		{"QueueOperator", []directory.Permission{{Name: directory.PermQueueOperator}}},
		{"BackupOperator", []directory.Permission{{Name: directory.PermBackupOperator}}},
	}
	for _, tc := range noAccessRoles {
		t.Run("denied/"+tc.name, func(t *testing.T) {
			srv, _, tok := setupAVQuarantineServer(t, tc.perms...)
			if rec := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine", nil); rec.Code != http.StatusForbidden {
				t.Errorf("GET /admin/av-quarantine status = %d, want 403", rec.Code)
			}
			if rec := adminAPICall(srv, tok, http.MethodGet, "/admin/phishing-reports", nil); rec.Code != http.StatusForbidden {
				t.Errorf("GET /admin/phishing-reports status = %d, want 403", rec.Code)
			}
		})
	}
}

func TestAVQuarantineDownloadInspectReleaseAndPhishingTriage(t *testing.T) {
	srv, dir, tok := setupAVQuarantineServer(t, directory.Permission{Name: directory.PermQuarantineOperator})

	verifyAVInspectAndDownloads(t, srv, tok)
	verifyAVDenyReleaseAndSettings(t, srv, tok)
	verifyPhishingTriageAndDelete(t, srv, dir, tok)
}

func verifyAVInspectAndDownloads(t *testing.T, srv *Server, tok string) {
	t.Helper()
	rec := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine/11", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "EICAR body") {
		t.Fatalf("inspect AV status=%d body=%s", rec.Code, rec.Body.String())
	}
	shortPass := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine/11/download?format=zip&password=123", nil)
	if shortPass.Code != http.StatusBadRequest {
		t.Fatalf("short password status = %d, want 400", shortPass.Code)
	}
	zipRec := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine/11/download?format=zip&password=StrongZipPass1", nil)
	if zipRec.Code != http.StatusOK {
		t.Fatalf("zip download status = %d", zipRec.Code)
	}
	if zipRec.Header().Get("X-Content-Type-Options") != "nosniff" || zipRec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("unexpected zip download headers: %v", zipRec.Header())
	}
	if !bytes.HasPrefix(zipRec.Body.Bytes(), []byte{0x50, 0x4b, 0x03, 0x04}) {
		t.Fatalf("downloaded archive missing PKZIP header")
	}
	emlRec := adminAPICall(srv, tok, http.MethodGet, "/admin/av-quarantine/11/download?format=eml", nil)
	if emlRec.Code != http.StatusOK || emlRec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("eml download status=%d ct=%q", emlRec.Code, emlRec.Header().Get("Content-Type"))
	}
}

func verifyAVDenyReleaseAndSettings(t *testing.T, srv *Server, tok string) {
	t.Helper()
	denyRec := adminAPICall(srv, tok, http.MethodPost, "/admin/av-quarantine/11/deny-request", map[string]any{"reason": "needs verification"})
	if denyRec.Code != http.StatusOK {
		t.Fatalf("deny-request status=%d body=%s", denyRec.Code, denyRec.Body.String())
	}
	relRec := adminAPICall(srv, tok, http.MethodPost, "/admin/av-quarantine/11/release", map[string]any{"reason": "fp verified"})
	if relRec.Code != http.StatusOK || !strings.Contains(relRec.Body.String(), `"released"`) {
		t.Fatalf("release status=%d body=%s", relRec.Code, relRec.Body.String())
	}
	setDenied := adminAPICall(srv, tok, http.MethodPut, "/admin/av-quarantine/settings", map[string]any{"retain_days": 15, "user_av_policy": "admin_only"})
	if setDenied.Code != http.StatusForbidden {
		t.Fatalf("QuarantineOperator settings write status=%d, want 403", setDenied.Code)
	}
}

func verifyPhishingTriageAndDelete(t *testing.T, srv *Server, dir *fakeDir, tok string) {
	t.Helper()
	tri := adminAPICall(srv, tok, http.MethodPost, "/admin/phishing-reports/21/decide", map[string]any{
		"status": directory.PhishStatusConfirmedPhishing, "note": "malicious domain", "block_sender": true,
	})
	if tri.Code != http.StatusOK {
		t.Fatalf("decide phishing status=%d body=%s", tri.Code, tri.Body.String())
	}
	var updated directory.PhishingReport
	if err := json.Unmarshal(tri.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal phishing decision: %v", err)
	}
	if updated.Status != directory.PhishStatusConfirmedPhishing {
		t.Fatalf("updated status = %q", updated.Status)
	}
	if len(dir.senderRules) != 1 || dir.senderRules[0].Pattern != "spoof@phish.test" || dir.senderRules[0].Action != directory.SenderBlock {
		t.Fatalf("expected global sender block rule, got %+v", dir.senderRules)
	}
	if len(dir.auditEvents) == 0 {
		t.Fatal("expected audit events for quarantine and phishing actions")
	}
	del := adminAPICall(srv, tok, http.MethodDelete, "/admin/phishing-reports/21", nil)
	if del.Code != http.StatusOK {
		t.Fatalf("delete phishing report status=%d", del.Code)
	}
}

func TestUserQuarantineRESTEndpointsAndAudit(t *testing.T) {
	srv, dir, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermQuarantineOperator})
	st, err := objectstore.Open(dir.userDetail.Maildir)
	if err != nil {
		t.Fatalf("open alice store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	res := adminAPICall(srv, tok, http.MethodGet, "/admin/users/alice@acme.test/quarantine", nil)
	if res.Code != http.StatusOK || strings.TrimSpace(res.Body.String()) != "[]" {
		t.Fatalf("list user quarantine status=%d body=%s", res.Code, res.Body.String())
	}
	badUID := adminAPICall(srv, tok, http.MethodPost, "/admin/users/alice@acme.test/quarantine/0/release", nil)
	if badUID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for uid 0, got %d", badUID.Code)
	}
}
