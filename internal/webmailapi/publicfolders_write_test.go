package webmailapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/avtest"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type pubWriteEnv struct {
	t      *testing.T
	srv    *Server
	secret []byte
	pub    *publicfolder.Service
	alice  string
	bob    string
	carol  string
	evil   string
	boxA   string
	boxB   string
	rootID int64
	altID  int64
}

func newPubWriteEnv(t *testing.T) *pubWriteEnv {
	t.Helper()
	alice, bob, carol, evil := "alice@hermex.test", "bob@hermex.test", "carol@hermex.test", "eve@other.test"
	accts := directory.StaticAccounts{
		alice: {Password: "p1", MailboxPath: t.TempDir()},
		bob:   {Password: "p2", MailboxPath: t.TempDir()},
		carol: {Password: "p3", MailboxPath: t.TempDir()},
		evil:  {Password: "p4", MailboxPath: t.TempDir()},
	}
	for _, a := range []string{alice, bob, carol, evil} {
		dir, ok := accts.Resolve(a)
		if !ok {
			t.Fatalf("resolve %s", a)
		}
		st, err := objectstore.Open(dir)
		mustNoErr(t, "open mailbox "+a, err)
		mustClose(t, st)
	}
	secret := []byte("pub-write-secret")
	srv := NewServer(accts, accts, nil, "mail.hermex.test", secret, "", false)
	pub := publicfolder.New(fakePaths{t.TempDir()})
	srv.Pub = pub

	rootID, err := pub.CreateFolder("hermex.test", "Engineering")
	mustNoErr(t, "create root", err)
	altID, err := pub.CreateFolder("hermex.test", "ArchiveBoard")
	mustNoErr(t, "create alt", err)
	mustNoErr(t, "grant alice root", pub.Grant("hermex.test", rootID, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: alice, Rights: mapi.RightsOwner}))
	mustNoErr(t, "grant bob root", pub.Grant("hermex.test", rootID, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: bob, Rights: mapi.RightsPublishingAuthor}))
	mustNoErr(t, "grant carol root", pub.Grant("hermex.test", rootID, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: carol, Rights: mapi.RightsReviewer}))
	mustNoErr(t, "grant alice alt", pub.Grant("hermex.test", altID, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: alice, Rights: mapi.RightsOwner}))
	mustNoErr(t, "grant bob alt", pub.Grant("hermex.test", altID, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: bob, Rights: mapi.RightsReviewer}))

	boxA, okA := accts.Resolve(alice)
	if !okA {
		t.Fatalf("resolve %s", alice)
	}
	boxB, okB := accts.Resolve(bob)
	if !okB {
		t.Fatalf("resolve %s", bob)
	}
	return &pubWriteEnv{
		t: t, srv: srv, secret: secret, pub: pub,
		alice: alice, bob: bob, carol: carol, evil: evil,
		boxA: boxA, boxB: boxB, rootID: rootID, altID: altID,
	}
}

func (e *pubWriteEnv) do(email, method, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	mbox := e.boxA
	if strings.EqualFold(email, e.bob) {
		mbox = e.boxB
	}
	tok, err := mintToken(e.secret, sessionClaims{Email: email, Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	mustNoErr(e.t, "mintToken", err)
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPublicFolderPostReplyEditAttachmentAndOwnership(t *testing.T) {
	e := newPubWriteEnv(t)
	pdfB64 := base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\n%test\n"))
	postBody := fmt.Sprintf(`{"subject":"Release Plan","body":"<p>Initial plan</p>","body_type":"html","attachments":[{"filename":"spec.pdf","contentType":"application/pdf","content":"%s"}]}`, pdfB64)

	// Reviewer carol cannot post (403).
	wantStatus(t, "reviewer post denied", e.do(e.carol, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), postBody), http.StatusForbidden)

	// Bob (PublishingAuthor) creates a post.
	rec := e.do(e.bob, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), postBody)
	wantStatus(t, "author post created", rec, http.StatusCreated)
	var created struct {
		UID          uint32 `json:"uid"`
		MessageClass string `json:"message_class"`
	}
	mustNoErr(t, "decode create post", json.Unmarshal(rec.Body.Bytes(), &created))
	wantEq(t, "message_class", created.MessageClass, "IPM.Post")

	// Alice replies to Bob's post.
	replyRec := e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), fmt.Sprintf(`{"subject":"Re: Release Plan","body":"Approved","reply_to_uid":%d}`, created.UID))
	wantStatus(t, "reply created", replyRec, http.StatusCreated)
	var replyOut struct {
		UID uint32 `json:"uid"`
	}
	mustNoErr(t, "decode reply", json.Unmarshal(replyRec.Body.Bytes(), &replyOut))

	assertDetailAndAttachment(e, created.UID, replyOut.UID)
	assertOwnershipIsolation(e, created.UID, replyOut.UID)
}

func assertDetailAndAttachment(e *pubWriteEnv, bobUID, aliceUID uint32) {
	e.t.Helper()
	detRec := e.do(e.alice, http.MethodGet, fmt.Sprintf("/api/v1/public-message?fid=%d&uid=%d", e.rootID, bobUID), "")
	wantStatus(e.t, "detail", detRec, http.StatusOK)
	var det mailDetailJSON
	mustNoErr(e.t, "decode detail", json.Unmarshal(detRec.Body.Bytes(), &det))
	wantEq(e.t, "creator", det.Creator, e.bob)
	wantEq(e.t, "class", det.MessageClass, "IPM.Post")
	if !det.CanEdit || !det.CanDelete || !det.CanReply || !det.HasAttachments {
		e.t.Fatalf("unexpected owner detail flags: %+v", det)
	}
	attRec := e.do(e.carol, http.MethodGet, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d/attachment/0", e.rootID, bobUID), "")
	wantStatus(e.t, "attachment", attRec, http.StatusOK)
	if !strings.HasPrefix(attRec.Header().Get("Content-Type"), "application/pdf") {
		e.t.Fatalf("att Content-Type = %q", attRec.Header().Get("Content-Type"))
	}

	replyDetRec := e.do(e.bob, http.MethodGet, fmt.Sprintf("/api/v1/public-message?fid=%d&uid=%d", e.rootID, aliceUID), "")
	wantStatus(e.t, "reply detail", replyDetRec, http.StatusOK)
	var rdet mailDetailJSON
	mustNoErr(e.t, "decode reply detail", json.Unmarshal(replyDetRec.Body.Bytes(), &rdet))
	if rdet.CanEdit || rdet.CanDelete {
		e.t.Fatalf("author bob must not edit/delete alice's reply: %+v", rdet)
	}
}

func assertOwnershipIsolation(e *pubWriteEnv, bobUID, aliceUID uint32) {
	e.t.Helper()
	// Bob (Author) cannot edit or delete Alice's reply.
	wantStatus(e.t, "bob edit alice denied", e.do(e.bob, http.MethodPut, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", e.rootID, aliceUID), `{"subject":"Hijack","body":"x"}`), http.StatusForbidden)
	wantStatus(e.t, "bob delete alice denied", e.do(e.bob, http.MethodDelete, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", e.rootID, aliceUID), ""), http.StatusForbidden)

	// Bob CAN edit his own post, receiving a new UID, and then delete it.
	editRec := e.do(e.bob, http.MethodPut, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", e.rootID, bobUID), `{"subject":"Release Plan v2","body":"Updated"}`)
	wantStatus(e.t, "bob edit own", editRec, http.StatusOK)
	var edited struct {
		UID uint32 `json:"uid"`
	}
	mustNoErr(e.t, "decode edit", json.Unmarshal(editRec.Body.Bytes(), &edited))
	wantStatus(e.t, "bob delete own", e.do(e.bob, http.MethodDelete, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d", e.rootID, edited.UID), ""), http.StatusOK)
}

func TestPublicFolderMoveCopyAndCrossTenantIsolation(t *testing.T) {
	e := newPubWriteEnv(t)
	postRec := e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), `{"subject":"MoveMe","body":"hello"}`)
	wantStatus(t, "post created", postRec, http.StatusCreated)
	var p struct {
		UID uint32 `json:"uid"`
	}
	mustNoErr(t, "decode", json.Unmarshal(postRec.Body.Bytes(), &p))

	// Bob has only Reviewer on altID -> cannot copy/move there (403).
	wantStatus(t, "move to read-only public denied", e.do(e.bob, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d/move", e.rootID, p.UID), fmt.Sprintf(`{"target_type":"public","target_folder_id":%d,"copy":true}`, e.altID)), http.StatusForbidden)

	// Alice copies to mailbox, then moves to altID.
	wantStatus(t, "copy to mailbox", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d/move", e.rootID, p.UID), `{"target_type":"mailbox","target_mailbox_folder":"inbox","copy":true}`), http.StatusOK)
	wantStatus(t, "move to alt public", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/messages/%d/move", e.rootID, p.UID), fmt.Sprintf(`{"target_type":"public","target_folder_id":%d,"copy":false}`, e.altID)), http.StatusOK)

	// Alice copies a message back from her Inbox into rootID.
	wantStatus(t, "from mailbox to public", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/messages/from-mailbox", e.rootID), `{"message_id":"inbox:1","copy":true}`), http.StatusCreated)

	// Different domain tenant cannot touch hermex.test folder.
	wantStatus(t, "cross tenant create denied", e.do(e.evil, http.MethodPost, "/api/v1/public-folders", fmt.Sprintf(`{"parent_id":%d,"name":"Hack"}`, e.rootID)), http.StatusForbidden)
	wantStatus(t, "cross tenant post denied", e.do(e.evil, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), `{"subject":"x","body":"y"}`), http.StatusNotFound)
}

func TestPublicFolderSubfolderACLAndLastOwnerProtection(t *testing.T) {
	e := newPubWriteEnv(t)

	// Reviewer carol cannot create subfolder (403); Author bob can (201).
	wantStatus(t, "carol subfolder denied", e.do(e.carol, http.MethodPost, "/api/v1/public-folders", fmt.Sprintf(`{"parent_id":%d,"name":"Denied"}`, e.rootID)), http.StatusForbidden)
	subRec := e.do(e.bob, http.MethodPost, "/api/v1/public-folders", fmt.Sprintf(`{"parent_id":%d,"name":"Backend"}`, e.rootID))
	wantStatus(t, "bob subfolder created", subRec, http.StatusCreated)
	var sub struct {
		ID int64 `json:"id"`
	}
	mustNoErr(t, "decode sub", json.Unmarshal(subRec.Body.Bytes(), &sub))

	// Bob is Owner on sub; grant anyone Reviewer + recursive on rootID via Alice.
	wantStatus(t, "alice grant anyone recursive", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/acl", e.rootID), fmt.Sprintf(`{"grantee":"anyone","rights":%d,"recursive":true}`, mapi.RightsReviewer)), http.StatusOK)
	wantStatus(t, "cross-domain acl rejected", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/acl", e.rootID), fmt.Sprintf(`{"grantee":"%s","rights":%d}`, e.evil, mapi.RightsReviewer)), http.StatusBadRequest)
	wantStatus(t, "non-owner acl write denied", e.do(e.bob, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/acl", e.rootID), fmt.Sprintf(`{"grantee":"anyone","rights":%d}`, mapi.RightsOwner)), http.StatusForbidden)

	// Alice is sole Owner on rootID: demoting or deleting her must return 409 Conflict.
	wantStatus(t, "demote sole owner 409", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/acl", e.rootID), fmt.Sprintf(`{"grantee":"%s","rights":%d}`, e.alice, mapi.RightsReviewer)), http.StatusConflict)
	wantStatus(t, "delete sole owner 409", e.do(e.alice, http.MethodDelete, fmt.Sprintf("/api/v1/public-folders/%d/acl/%s", e.rootID, e.alice), ""), http.StatusConflict)

	// Bob (Owner on sub) renames and deletes sub; structural FID rejected.
	wantStatus(t, "rename structural 400", e.do(e.alice, http.MethodPatch, "/api/v1/public-folders/2", `{"name":"Hack"}`), http.StatusBadRequest)
	wantStatus(t, "rename sub", e.do(e.bob, http.MethodPatch, fmt.Sprintf("/api/v1/public-folders/%d", sub.ID), `{"name":"Core"}`), http.StatusOK)
	wantStatus(t, "delete sub", e.do(e.bob, http.MethodDelete, fmt.Sprintf("/api/v1/public-folders/%d", sub.ID), ""), http.StatusOK)
}

func TestPublicFolderPostClamAVRejectsInfectedPayload(t *testing.T) {
	withScanner(t, avtest.Infected)
	e := newPubWriteEnv(t)
	wantStatus(t, "infected post rejected", e.do(e.alice, http.MethodPost, fmt.Sprintf("/api/v1/public-folders/%d/posts", e.rootID), `{"subject":"Virus","body":"EICAR"}`), http.StatusBadRequest)
}
