package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedAdminEDiscMail(t *testing.T, dir, subject, body string) int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: legal@acme.test\r\nTo: alice@acme.test\r\nSubject: "+subject+"\r\n\r\n"+body+"\r\n"),
		time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	return mi.ID
}

func TestEDiscoveryCaseHoldSearchExportAndStrictRBAC(t *testing.T) {
	srv, dir, _, discTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermDiscoveryManagement})
	aliceDetail := dir.knownUsers["alice@acme.test"]
	if err := os.MkdirAll(aliceDetail.Maildir, 0o750); err != nil {
		t.Fatal(err)
	}
	msgID := seedAdminEDiscMail(t, aliceDetail.Maildir, "Helios Admin Case", "Contract evidence body.")

	// Verify SystemAdminRO is strictly denied access to eDiscovery cases.
	roSrv, _, _, roTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdminRO})
	assertStatusCheck(t, roSrv, roTok, http.MethodGet, "/admin/ediscovery/cases", nil, http.StatusForbidden)
	assertUIStatus(t, roSrv, roTok, http.MethodGet, "/admin/ui/ediscovery", http.StatusForbidden)

	// 1. Create case, custodian, hold, validate KQL, and run search.
	caseResp := doJSONRequest(t, srv, discTok, http.MethodPost, "/admin/ediscovery/cases", map[string]any{
		"name": "Helios Matter", "case_number": "CASE-99",
	})
	if caseResp.Code != http.StatusCreated {
		t.Fatalf("create case status = %d: %s", caseResp.Code, caseResp.Body.String())
	}
	var createdCase directory.EDiscoveryCase
	mustJSONDecode(t, caseResp.Body.Bytes(), &createdCase)

	custResp := doJSONRequest(t, srv, discTok, http.MethodPost, "/admin/ediscovery/cases/"+itoa64(createdCase.ID)+"/custodians", map[string]any{
		"target_type": "user", "target_label": "alice@acme.test",
	})
	if custResp.Code != http.StatusCreated {
		t.Fatalf("add custodian status = %d: %s", custResp.Code, custResp.Body.String())
	}

	holdResp := doJSONRequest(t, srv, discTok, http.MethodPost, "/admin/ediscovery/cases/"+itoa64(createdCase.ID)+"/holds", map[string]any{
		"name": "Helios Hold", "query": `subject:"Helios Admin Case"`,
		"targets": []map[string]any{{"target_type": "user", "target_label": "alice@acme.test"}},
	})
	if holdResp.Code != http.StatusCreated {
		t.Fatalf("create hold status = %d: %s", holdResp.Code, holdResp.Body.String())
	}

	valResp := doJSONRequest(t, srv, discTok, http.MethodPost, "/admin/ediscovery/validate-kql", map[string]any{
		"query": "Helios AND Contract",
	})
	if valResp.Code != http.StatusOK || !strings.Contains(valResp.Body.String(), `"valid":true`) {
		t.Fatalf("validate-kql unexpected: %d %s", valResp.Code, valResp.Body.String())
	}

	searchID, exportID := runAdminSearchAndExportCycle(t, srv, dir, discTok, createdCase.ID, msgID)
	verifyAdminExportDownloadAndUI(t, srv, discTok, createdCase.ID, searchID, exportID)
}

func runAdminSearchAndExportCycle(t *testing.T, srv *Server, dir *fakeDir, tok string, caseID, msgID int64) (int64, int64) {
	t.Helper()
	mgr := ediscovery.NewManager(dir, srv.paths, nil, 0, nil)
	srResp := doJSONRequest(t, srv, tok, http.MethodPost, "/admin/ediscovery/cases/"+itoa64(caseID)+"/searches", map[string]any{
		"name": "Initial Sweep", "query": "Helios", "scope_type": "custodians",
		"include_primary": true, "include_recoverable": true, "include_versions": true, "deduplicate": true,
	})
	if srResp.Code != http.StatusCreated {
		t.Fatalf("create search status = %d: %s", srResp.Code, srResp.Body.String())
	}
	var sr directory.EDiscoverySearch
	mustJSONDecode(t, srResp.Body.Bytes(), &sr)
	if !mgr.ProcessOneSearch(context.Background()) {
		t.Fatal("expected search job claimed")
	}

	prevRec := adminAPICall(srv, tok, http.MethodGet, "/admin/ediscovery/searches/"+itoa64(sr.ID)+"/preview/alice@acme.test/"+itoa64(msgID), nil)
	if prevRec.Code != http.StatusOK || !strings.Contains(prevRec.Body.String(), "Contract evidence body.") {
		t.Fatalf("preview item unexpected: %d %s", prevRec.Code, prevRec.Body.String())
	}

	expResp := doJSONRequest(t, srv, tok, http.MethodPost, "/admin/ediscovery/cases/"+itoa64(caseID)+"/exports", map[string]any{
		"search_id": sr.ID, "name": "Legal Bundle", "format": "zip_eml", "deduplicate": true,
	})
	if expResp.Code != http.StatusCreated {
		t.Fatalf("create export status = %d: %s", expResp.Code, expResp.Body.String())
	}
	var exp directory.EDiscoveryExport
	mustJSONDecode(t, expResp.Body.Bytes(), &exp)
	if !mgr.ProcessOneExport(context.Background()) {
		t.Fatal("expected export job claimed")
	}
	return sr.ID, exp.ID
}

func verifyAdminExportDownloadAndUI(t *testing.T, srv *Server, tok string, caseID, _, exportID int64) {
	t.Helper()
	dlRec := adminAPICall(srv, tok, http.MethodGet, "/admin/ediscovery/exports/"+itoa64(exportID)+"/download", nil)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("download status = %d: %s", dlRec.Code, dlRec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(dlRec.Body.Bytes()), int64(dlRec.Body.Len()))
	if err != nil || len(zr.File) == 0 {
		t.Fatalf("downloaded ZIP invalid: len=%d err=%v", dlRec.Body.Len(), err)
	}
	mfRec := adminAPICall(srv, tok, http.MethodGet, "/admin/ediscovery/exports/"+itoa64(exportID)+"/manifest", nil)
	if mfRec.Code != http.StatusOK || !strings.Contains(mfRec.Body.String(), `"schema_version"`) {
		t.Fatalf("manifest unexpected: %d %s", mfRec.Code, mfRec.Body.String())
	}

	uiRec := adminUIGet(srv, tok, "/admin/ui/ediscovery/cases/"+itoa64(caseID))
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "Helios Matter") {
		t.Fatalf("GET /admin/ui/ediscovery status=%d body=%s", uiRec.Code, uiRec.Body.String())
	}
	assertUIFormStatus(t, srv, tok, "/admin/ui/ediscovery/settings", url.Values{
		"export_ttl_hours": {"72"}, "max_concurrent_jobs": {"2"}, "max_export_size_mb": {"1024"},
		"default_pst_split_mb": {"512"}, "max_search_mailboxes": {"100"},
	}, http.StatusOK)
}

func mustJSONDecode(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("json decode failed: %v (raw=%s)", err, string(raw))
	}
}

func doJSONRequest(_ *testing.T, srv *Server, tok, method, path string, body any) *httptest.ResponseRecorder {
	return adminAPICall(srv, tok, method, path, body)
}

func assertUIStatus(t *testing.T, srv *Server, tok, method, path string, want int) {
	t.Helper()
	rec := adminUIGet(srv, tok, path)
	if rec.Code != want {
		t.Fatalf("%s %s status = %d, want %d", method, path, rec.Code, want)
	}
}
