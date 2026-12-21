package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

func authedJSONReq(t *testing.T, srv *Server, secret []byte, email, mailbox, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	token, err := mintToken(secret, sessionClaims{Email: email, Mailbox: mailbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func setTestVersionPolicy(t *testing.T, includePersonal, requireLock bool) {
	t.Helper()
	objectstore.RegisterItemVersionResolver(func(string) objectstore.ItemVersionPolicy {
		return objectstore.ItemVersionPolicy{
			Enabled:             true,
			IncludePersonal:     includePersonal,
			RequireLock:         requireLock,
			MaxRevisionsPerItem: 10,
			RetentionDays:       30,
		}
	})
}

func TestContactOptimisticLockRequireLockAndAppendOnlyRestore(t *testing.T) {
	t.Cleanup(func() { objectstore.RegisterItemVersionResolver(nil) })
	setTestVersionPolicy(t, true, false)

	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustClose(t, st)

	secret := []byte("revisions-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)

	id, v1ETag := createContactAndCheckBadETag(t, srv, secret, dir)
	v2ETag := updateContactWithETag(t, srv, secret, dir, id, v1ETag)
	assertStaleAndRequiredLockContact(t, srv, secret, dir, id, v1ETag, v2ETag)
	assertContactAppendOnlyRestore(t, srv, secret, dir, id)
}

func createContactAndCheckBadETag(t *testing.T, srv *Server, secret []byte, dir string) (string, string) {
	t.Helper()
	createRec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodPost, "/api/v1/contacts", map[string]any{
		"name": "Team Vendor", "email": "vendor@example.com", "phone": "111",
	}, nil)
	if createRec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Contact contactJSON `json:"contact"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.Contact.ID == "" || created.Contact.ETag == "" {
		t.Fatalf("expected id and etag, got %+v", created.Contact)
	}
	badRec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodPut, "/api/v1/contacts/"+created.Contact.ID, map[string]any{
		"name": "Team Vendor", "email": "vendor@example.com", "phone": "999",
	}, map[string]string{"If-Match": "not-an-etag"})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid If-Match status=%d want 400", badRec.Code)
	}
	return created.Contact.ID, created.Contact.ETag
}

func updateContactWithETag(t *testing.T, srv *Server, secret []byte, dir, id, v1ETag string) string {
	t.Helper()
	okRec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodPut, "/api/v1/contacts/"+id, map[string]any{
		"name": "Team Vendor", "email": "vendor@example.com", "phone": "222",
	}, map[string]string{"If-Match": v1ETag})
	if okRec.Code != http.StatusOK {
		t.Fatalf("update1 status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	var updated struct {
		Contact contactJSON `json:"contact"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode update1: %v", err)
	}
	if updated.Contact.ETag == v1ETag {
		t.Fatalf("expected ETag to advance after update")
	}
	return updated.Contact.ETag
}

func assertStaleAndRequiredLockContact(t *testing.T, srv *Server, secret []byte, dir, id, v1ETag, v2ETag string) {
	t.Helper()
	conflictRec := authedJSONReq(t, srv, secret, "bob@hermex.test", dir, http.MethodPut, "/api/v1/contacts/"+id, map[string]any{
		"name": "Team Vendor", "email": "vendor@example.com", "phone": "333",
	}, map[string]string{"If-Match": v1ETag})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("stale update status=%d body=%s", conflictRec.Code, conflictRec.Body.String())
	}
	var cp conflictPayload
	if err := json.Unmarshal(conflictRec.Body.Bytes(), &cp); err != nil {
		t.Fatalf("decode conflict: %v", err)
	}
	if cp.CurrentETag != v2ETag || len(cp.Conflicts) == 0 {
		t.Fatalf("unexpected conflict payload: %+v", cp)
	}
	setTestVersionPolicy(t, true, true)
	reqLockRec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodPut, "/api/v1/contacts/"+id, map[string]any{
		"name": "Team Vendor", "email": "vendor@example.com", "phone": "444",
	}, nil)
	if reqLockRec.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing lock with require_lock status=%d body=%s", reqLockRec.Code, reqLockRec.Body.String())
	}
}

func assertContactAppendOnlyRestore(t *testing.T, srv *Server, secret []byte, dir, id string) {
	t.Helper()
	revList := fetchRevisionList(t, srv, secret, dir, "/api/v1/contacts/"+id+"/revisions")
	if len(revList.Revisions) < 2 {
		t.Fatalf("expected >= 2 revisions (baseline + edit), got %d", len(revList.Revisions))
	}
	baselineID := revList.Revisions[len(revList.Revisions)-1].RevisionID
	restoreRec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodPost,
		"/api/v1/contacts/"+id+"/revisions/"+strconv.FormatInt(baselineID, 10)+"/restore",
		map[string]any{"expectedEtag": revList.ETag}, nil)
	if restoreRec.Code != http.StatusOK {
		t.Fatalf("restore status=%d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	afterList := fetchRevisionList(t, srv, secret, dir, "/api/v1/contacts/"+id+"/revisions")
	if len(afterList.Revisions) != len(revList.Revisions)+1 || afterList.Revisions[0].Source != "restore" {
		t.Fatalf("expected append-only restore revision, got %+v", afterList.Revisions)
	}
}

type revisionListResp struct {
	Revisions []objectstore.ItemRevisionMeta `json:"revisions"`
	ETag      string                         `json:"etag"`
}

func fetchRevisionList(t *testing.T, srv *Server, secret []byte, dir, target string) revisionListResp {
	t.Helper()
	rec := authedJSONReq(t, srv, secret, "alice@hermex.test", dir, http.MethodGet, target, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list revisions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out revisionListResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode revisions: %v", err)
	}
	return out
}

func TestPublicFolderConflictAndRevisions(t *testing.T) {
	t.Cleanup(func() { objectstore.RegisterItemVersionResolver(nil) })
	setTestVersionPolicy(t, false, false)

	svc, fidStr, uidStr := seedPublicPostForRevisions(t)
	secret := []byte("pf-conflict-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)
	srv.Pub = svc
	mbDir := t.TempDir()
	mb, err := objectstore.Open(mbDir)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	mustClose(t, mb)

	detailRec := authedJSONReq(t, srv, secret, "alice@hermex.test", mbDir, http.MethodGet, "/api/v1/public-message?fid="+fidStr+"&uid="+uidStr, nil, nil)
	v1ETag := detailRec.Header().Get("ETag")
	if detailRec.Code != http.StatusOK || v1ETag == "" {
		t.Fatalf("detail status=%d etag=%q body=%s", detailRec.Code, v1ETag, detailRec.Body.String())
	}
	edit1 := authedJSONReq(t, srv, secret, "alice@hermex.test", mbDir, http.MethodPut, "/api/v1/public-folders/"+fidStr+"/messages/"+uidStr, map[string]any{
		"subject": "Plan", "body": "V2 body",
	}, map[string]string{"If-Match": v1ETag})
	if edit1.Code != http.StatusOK {
		t.Fatalf("edit1 status=%d body=%s", edit1.Code, edit1.Body.String())
	}
	var updated struct {
		UID uint32 `json:"uid"`
	}
	if err := json.Unmarshal(edit1.Body.Bytes(), &updated); err != nil || updated.UID == 0 {
		t.Fatalf("decode edit1 uid: %v body=%s", err, edit1.Body.String())
	}
	newUIDStr := strconv.FormatUint(uint64(updated.UID), 10)
	stale := authedJSONReq(t, srv, secret, "bob@hermex.test", mbDir, http.MethodPut, "/api/v1/public-folders/"+fidStr+"/messages/"+uidStr, map[string]any{
		"subject": "Plan", "body": "Bob stale",
	}, map[string]string{"If-Match": v1ETag})
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale public edit on superseded uid status=%d body=%s", stale.Code, stale.Body.String())
	}
	revList := fetchRevisionList(t, srv, secret, mbDir, "/api/v1/public-folders/"+fidStr+"/messages/"+newUIDStr+"/revisions")
	if len(revList.Revisions) < 2 {
		t.Fatalf("expected >= 2 public post revisions, got %d", len(revList.Revisions))
	}
}

func seedPublicPostForRevisions(t *testing.T) (*publicfolder.Service, string, string) {
	t.Helper()
	svc := publicfolder.New(fakePaths{root: t.TempDir()})
	fid, err := svc.CreateFolder("hermex.test", "Ops")
	if err != nil {
		t.Fatalf("create folder: %v", err)
	}
	pst, err := svc.OpenForDomain("hermex.test")
	if err != nil {
		t.Fatalf("open public store: %v", err)
	}
	defer mustClose(t, pst)
	if err := pst.ModifyPermissions(fid, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.RightsOwner},
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.RightsEditor},
	}); err != nil {
		t.Fatalf("grant: %v", err)
	}
	info, err := pst.AppendPost(fid, []byte("From: alice@hermex.test\r\nSubject: Plan\r\n\r\nV1 body\r\n"), time.Now(), 0, objectstore.PostMeta{CreatorEmail: "alice@hermex.test"})
	if err != nil {
		t.Fatalf("append post: %v", err)
	}
	return svc, strconv.FormatInt(fid, 10), strconv.FormatUint(uint64(info.UID), 10)
}
