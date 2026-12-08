package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func TestMRMRESTLifecycleAndRBAC(t *testing.T) {
	// Read-only system admin can inspect MRM state but cannot mutate it.
	roSrv, _, _, roTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdminRO})
	assertStatusCheck(t, roSrv, roTok, http.MethodGet, "/admin/mrm/tags", nil, http.StatusOK)
	assertStatusCheck(t, roSrv, roTok, http.MethodGet, "/admin/mrm/settings", nil, http.StatusOK)
	assertStatusCheck(t, roSrv, roTok, http.MethodPost, "/admin/mrm/tags", map[string]any{"name": "X"}, http.StatusForbidden)
	assertStatusCheck(t, roSrv, roTok, http.MethodPost, "/admin/mrm/run", nil, http.StatusForbidden)

	// Domain-scoped admin cannot mutate global MRM policies.
	domSrv, _, _, domTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermDomainAdmin, Params: "1"})
	assertStatusCheck(t, domSrv, domTok, http.MethodGet, "/admin/mrm/tags", nil, http.StatusForbidden)
	assertStatusCheck(t, domSrv, domTok, http.MethodPost, "/admin/mrm/tags", map[string]any{"name": "X"}, http.StatusForbidden)

	// ComplianceAdmin can manage tags, policies, settings, and trigger manual MRM runs.
	cSrv, _, _, cTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermComplianceAdmin})
	tagRR := adminAPICall(cSrv, cTok, http.MethodPost, "/admin/mrm/tags", map[string]any{
		"name": "Finance Archive 30d", "tag_type": directory.RetentionTagPersonal,
		"retention_days": 30, "action": directory.RetentionActionMoveToArchive, "is_visible": true,
	})
	if tagRR.Code != http.StatusCreated {
		t.Fatalf("POST /admin/mrm/tags status = %d body=%s", tagRR.Code, tagRR.Body.String())
	}
	var createdTag directory.RetentionTag
	if err := json.Unmarshal(tagRR.Body.Bytes(), &createdTag); err != nil || createdTag.ID <= 0 {
		t.Fatalf("decode tag: err=%v body=%s", err, tagRR.Body.String())
	}

	polRR := adminAPICall(cSrv, cTok, http.MethodPost, "/admin/mrm/policies", map[string]any{
		"name": "Compliance Policy", "tag_ids": []int64{createdTag.ID},
	})
	if polRR.Code != http.StatusCreated {
		t.Fatalf("POST /admin/mrm/policies status = %d body=%s", polRR.Code, polRR.Body.String())
	}
	var createdPol directory.RetentionPolicy
	if err := json.Unmarshal(polRR.Body.Bytes(), &createdPol); err != nil || createdPol.ID <= 0 {
		t.Fatalf("decode policy: err=%v body=%s", err, polRR.Body.String())
	}

	assertStatusCheck(t, cSrv, cTok, http.MethodPut, "/admin/domains/1/retention-policy", map[string]any{
		"retention_policy_id": createdPol.ID,
	}, http.StatusNoContent)
	assertStatusCheck(t, cSrv, cTok, http.MethodPut, "/admin/mrm/settings", directory.MRMSettings{
		Enabled: true, IntervalMinutes: 15, BatchSize: 100, DryRun: true,
	}, http.StatusOK)
	assertStatusCheck(t, cSrv, cTok, http.MethodPost, "/admin/mrm/run", map[string]any{"dry_run": true}, http.StatusOK)
	assertStatusCheck(t, cSrv, cTok, http.MethodGet, "/admin/mrm/runs", nil, http.StatusOK)
}

func TestArchiveLifecycleAndLitigationHoldProtection(t *testing.T) {
	srv, dir, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermComplianceAdmin})
	dir.heldMailboxes = map[string]bool{"alice@acme.test": true}

	enRR := adminAPICall(srv, tok, http.MethodPost, "/admin/users/alice@acme.test/archive/enable", map[string]any{
		"display_name": "Alice Archive", "quota_kb": 102400,
	})
	if enRR.Code != http.StatusOK || !strings.Contains(enRR.Body.String(), "Alice Archive") {
		t.Fatalf("enable archive = %d %s", enRR.Code, enRR.Body.String())
	}
	assertStatusCheck(t, srv, tok, http.MethodPut, "/admin/users/alice@acme.test/archive", map[string]any{
		"display_name": "Alice Renamed Archive", "quota_kb": 204800,
	}, http.StatusOK)
	assertStatusCheck(t, srv, tok, http.MethodPost, "/admin/users/alice@acme.test/archive/disable", nil, http.StatusOK)

	// Litigation Hold must block archive purge with 409 Conflict.
	assertStatusCheck(t, srv, tok, http.MethodDelete, "/admin/users/alice@acme.test/archive/purge", nil, http.StatusConflict)

	// Clearing hold permits explicit archive purge (204 No Content).
	dir.heldMailboxes["alice@acme.test"] = false
	assertStatusCheck(t, srv, tok, http.MethodDelete, "/admin/users/alice@acme.test/archive/purge", nil, http.StatusNoContent)
}

func TestEDiscoveryIncludesArchiveStore(t *testing.T) {
	srv, dir, st, discTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermDiscoveryManagement})
	archDir := filepath.Join(t.TempDir(), "alice-archive")
	u := dir.knownUsers["alice@acme.test"]
	u.ArchiveMaildir = archDir
	u.ArchiveEnabled = true
	dir.knownUsers["alice@acme.test"] = u
	dir.userDetail = u

	st.heldItems[archDir] = []objectstore.HeldItem{
		{MessageID: 99, FolderID: 2, State: objectstore.DeletedStatePurgedHeld, Subject: "Archived Evidence", Sender: "ceo@acme.test", Size: 600},
	}
	st.heldExport[archDir] = map[int64][]byte{
		99: []byte("From: ceo@acme.test\r\nSubject: Archived Evidence\r\n\r\narchive evidence payload\r\n"),
	}

	rrList := adminAPICall(srv, discTok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items", nil)
	if rrList.Code != http.StatusOK {
		t.Fatalf("list held items status = %d body=%s", rrList.Code, rrList.Body.String())
	}
	var items []heldItemResult
	if err := json.Unmarshal(rrList.Body.Bytes(), &items); err != nil || len(items) != 2 {
		t.Fatalf("expected 2 held items (primary + archive), got err=%v items=%+v", err, items)
	}
	if items[0].Store != "primary" || items[1].Store != "archive" {
		t.Fatalf("unexpected stores: %+v", items)
	}

	rrExp := adminAPICall(srv, discTok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items/99/export?store=archive", nil)
	if rrExp.Code != http.StatusOK || !strings.Contains(rrExp.Body.String(), "archive evidence payload") {
		t.Fatalf("archive export = %d %s", rrExp.Code, rrExp.Body.String())
	}

	// Separation of duties: ComplianceAdmin without DiscoveryManagement is denied export.
	compSrv, compDir, compSt, compTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermComplianceAdmin})
	cu := compDir.knownUsers["alice@acme.test"]
	cu.ArchiveMaildir = archDir
	compDir.knownUsers["alice@acme.test"] = cu
	compSt.heldExport[archDir] = st.heldExport[archDir]
	assertStatusCheck(t, compSrv, compTok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items/99/export?store=archive", nil, http.StatusForbidden)
}

func TestMRMUIAndCSRF(t *testing.T) {
	srv, _, _, tok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermComplianceAdmin})
	pageRR := adminAPICall(srv, tok, http.MethodGet, "/admin/ui/mrm", nil)
	if pageRR.Code != http.StatusOK || !strings.Contains(pageRR.Body.String(), "Managed Folder Assistant") {
		t.Fatalf("GET /admin/ui/mrm = %d", pageRR.Code)
	}
	// Missing CSRF token must be rejected on state-changing UI POST.
	noCSRFRR := adminUIPostForm(srv, tok, "", "/admin/ui/mrm/run", url.Values{"dry_run": {"1"}})
	if noCSRFRR.Code != http.StatusForbidden {
		t.Fatalf("POST /admin/ui/mrm/run without CSRF = %d, want 403", noCSRFRR.Code)
	}
	assertUIFormStatus(t, srv, tok, "/admin/ui/mrm/run", url.Values{"dry_run": {"1"}}, http.StatusOK)
}
