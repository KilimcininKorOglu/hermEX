package ews

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func createItemReq(disposition, to, subject, body string) string {
	return wrapRequest(`<CreateItem MessageDisposition="` + disposition + `" xmlns="` + nsMessages + `">` +
		`<Items><t:Message xmlns:t="` + nsTypes + `">` +
		`<t:Subject>` + subject + `</t:Subject>` +
		`<t:Body BodyType="Text">` + body + `</t:Body>` +
		`<t:ToRecipients><t:Mailbox><t:EmailAddress>` + to + `</t:EmailAddress></t:Mailbox></t:ToRecipients>` +
		`</t:Message></Items></CreateItem>`)
}

// TestCreateItemSaveOnlyReportsAFailedSave proves a draft the store could not keep
// is reported as a failure, not as a success carrying no item.
func TestCreateItemSaveOnlyReportsAFailedSave(t *testing.T) {
	dir := provisionedDir(t)
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	srv := NewServer(accs, accs, "mail.hermex.test")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A closed store refuses the append, standing in for a disk or database fault.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	m := createMessage{Subject: "draft"}
	m.ToRecipients.Mailbox = []mailboxEntry{{EmailAddress: "bob@hermex.test"}}
	rm := srv.createOneItem(st, &session{user: testUser, mailbox: dir}, m, "SaveOnly", false, true)
	wantEq(t, "the response code", rm.ResponseCode, "ErrorItemSave")
}

// TestCreateItemSendAndSave confirms SendAndSaveCopy delivers (loopback to the
// sender) and files a Sent copy.
func TestCreateItemSendAndSave(t *testing.T) {
	ts, dir := seededWithMessage(t)
	resp, out := soapPost(t, ts, createItemReq("SendAndSaveCopy", testUser, "Sent via EWS", "hello there"), true)
	wantEq(t, "CreateItem SendAndSaveCopy status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	inbox := mustListMessages(t, st, int64(mapi.PrivateFIDInbox))
	sent := mustListMessages(t, st, int64(mapi.PrivateFIDSentItems))
	if len(inbox) != 1 {
		t.Errorf("inbox = %d, want 1 (delivered to self)", len(inbox))
	}
	if len(sent) != 1 {
		t.Errorf("sent = %d, want 1 (saved copy)", len(sent))
	}
}

// TestCreateItemSaveOnly confirms SaveOnly stores a draft and does not deliver.
func TestCreateItemSaveOnly(t *testing.T) {
	ts, dir := seededWithMessage(t)
	unauthResp, _ := soapPost(t, ts, createItemReq("SaveOnly", testUser, "Draft via EWS", "work in progress"), false)
	wantEq(t, "unauth CreateItem status", unauthResp.StatusCode, http.StatusUnauthorized)

	resp, out := soapPost(t, ts, createItemReq("SaveOnly", testUser, "Draft via EWS", "work in progress"), true)
	wantEq(t, "CreateItem SaveOnly status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	drafts := mustListMessages(t, st, int64(mapi.PrivateFIDDraft))
	inbox := mustListMessages(t, st, int64(mapi.PrivateFIDInbox))
	if len(drafts) != 1 {
		t.Errorf("drafts = %d, want 1", len(drafts))
	}
	if len(inbox) != 0 {
		t.Errorf("inbox = %d, want 0 (SaveOnly must not deliver)", len(inbox))
	}
}

// TestCreateItemSendOnly confirms SendOnly delivers (loopback) but files no Sent
// copy, and, the regression guard, that the response still carries an <Items>
// container. A real EWS client rejects a CreateItemResponseMessage with no Items
// element; SendOnly persists nothing, so its container is present but empty. The
// store-only assertions in the sibling tests passed while this wire shape was
// malformed (the container omitted entirely), which is exactly how the defect
// reached the live smoke, so this test gates the shape, not just the effect.
func TestCreateItemSendOnly(t *testing.T) {
	ts, dir := seededWithMessage(t)
	resp, out := soapPost(t, ts, createItemReq("SendOnly", testUser, "Send via EWS", "fire and forget"), true)
	wantEq(t, "CreateItem SendOnly status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	if !strings.Contains(out, "<Items") {
		t.Errorf("SendOnly response omits the <Items> container (clients reject its absence): %s", out)
	}
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	inbox := mustListMessages(t, st, int64(mapi.PrivateFIDInbox))
	sent := mustListMessages(t, st, int64(mapi.PrivateFIDSentItems))
	if len(inbox) != 1 {
		t.Errorf("inbox = %d, want 1 (delivered to self)", len(inbox))
	}
	if len(sent) != 0 {
		t.Errorf("sent = %d, want 0 (SendOnly files no copy)", len(sent))
	}
}

// multiAccountServer builds an EWS server over a directory with several accounts
// (for ResolveNames).
func multiAccountServer(t *testing.T) *httptest.Server {
	t.Helper()
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: testPass, MailboxPath: provisionedDir(t)},
		"alex@hermex.test":  {Password: testPass, MailboxPath: provisionedDir(t)},
		"bob@hermex.test":   {Password: testPass, MailboxPath: provisionedDir(t)},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)
	return ts
}

func resolveReq(entry string) string {
	return wrapRequest(`<ResolveNames xmlns="` + nsMessages + `"><UnresolvedEntry>` + entry + `</UnresolvedEntry></ResolveNames>`)
}

// TestResolveNames confirms the single/multiple/none outcomes.
func TestResolveNames(t *testing.T) {
	ts := multiAccountServer(t)

	r1, single := soapPost(t, ts, resolveReq("bob"), true)
	wantEq(t, "ResolveNames single status", r1.StatusCode, http.StatusOK)
	if !strings.Contains(single, `ResponseClass="Success"`) || !strings.Contains(single, "bob@hermex.test") {
		t.Errorf("single resolve failed: %s", single)
	}

	r2, multi := soapPost(t, ts, resolveReq("al"), true)
	wantEq(t, "ResolveNames multiple status", r2.StatusCode, http.StatusOK)
	if !strings.Contains(multi, "ErrorNameResolutionMultipleResults") {
		t.Errorf("multiple resolve should warn multiple: %s", multi)
	}

	r3, none := soapPost(t, ts, resolveReq("zzz-nobody"), true)
	wantEq(t, "ResolveNames none status", r3.StatusCode, http.StatusOK)
	if !strings.Contains(none, "ErrorNameResolutionNoResults") {
		t.Errorf("no-match resolve should warn no results: %s", none)
	}
}

type officeGAL struct {
	directory.StaticAccounts
	offices map[string]string
}

func (g officeGAL) SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error) {
	entries, err := g.StaticAccounts.SearchGAL(caller, query, limit, hide)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].OfficeLocation = g.offices[entries[i].Address]
	}
	return entries, nil
}

func TestResolveNamesReturnFullContactDataIncludesOfficeLocation(t *testing.T) {
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: testPass, MailboxPath: provisionedDir(t)},
		"bob@hermex.test":   {Password: testPass, MailboxPath: provisionedDir(t)},
	}
	gal := officeGAL{StaticAccounts: accs, offices: map[string]string{"bob@hermex.test": "Istanbul HQ"}}
	ts := httptest.NewServer(NewServer(gal, gal, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	noContactReq := wrapRequest(`<ResolveNames xmlns="` + nsMessages + `" ReturnFullContactData="false"><UnresolvedEntry>bob</UnresolvedEntry></ResolveNames>`)
	r0, body0 := soapPost(t, ts, noContactReq, true)
	wantEq(t, "ResolveNames no contact status", r0.StatusCode, http.StatusOK)
	if strings.Contains(body0, "<Contact") || strings.Contains(body0, "Istanbul HQ") {
		t.Errorf("expected no Contact block when ReturnFullContactData=false: %s", body0)
	}

	fullReq := wrapRequest(`<ResolveNames xmlns="` + nsMessages + `" ReturnFullContactData="true"><UnresolvedEntry>bob</UnresolvedEntry></ResolveNames>`)
	r1, body1 := soapPost(t, ts, fullReq, true)
	wantEq(t, "ResolveNames full contact status", r1.StatusCode, http.StatusOK)
	if !strings.Contains(body1, ">Istanbul HQ</OfficeLocation>") || !strings.Contains(body1, ">ActiveDirectory</ContactSource>") {
		t.Errorf("missing Contact OfficeLocation in ResolveNames: %s", body1)
	}
}

// TestCreateItemLeavesTheOnlyCopyToAnExclusiveMailbox sends as a mailbox that files
// its own copy and asks for it to be the only one: the caller's Sent Items stays
// empty on SendAndSaveCopy, and the represented mailbox holds the copy.
func TestCreateItemLeavesTheOnlyCopyToAnExclusiveMailbox(t *testing.T) {
	dir, sharedDir := provisionedDir(t), provisionedDir(t)
	shared, err := objectstore.Open(sharedDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.SetSendAs([]string{testUser}); err != nil {
		mustCloseStore(t, shared)
		t.Fatal(err)
	}
	if err := shared.SetSentCopyConfig(objectstore.SentCopyConfig{ForSendAs: true, Exclusive: true}); err != nil {
		mustCloseStore(t, shared)
		t.Fatal(err)
	}
	mustCloseStore(t, shared)
	if st, err := objectstore.Open(dir); err == nil {
		mustCloseStore(t, st)
	}
	accs := directory.StaticAccounts{
		testUser:             {Password: testPass, MailboxPath: dir},
		"shared@hermex.test": {Shared: true, MailboxPath: sharedDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	req := wrapRequest(`<CreateItem MessageDisposition="SendAndSaveCopy" xmlns="` + nsMessages + `">` +
		`<Items><t:Message xmlns:t="` + nsTypes + `">` +
		`<t:Subject>team</t:Subject><t:Body BodyType="Text">hi</t:Body>` +
		`<t:ToRecipients><t:Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></t:Mailbox></t:ToRecipients>` +
		`<t:From><t:Mailbox><t:EmailAddress>shared@hermex.test</t:EmailAddress></t:Mailbox></t:From>` +
		`</t:Message></Items></CreateItem>`)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "exclusive SendAs CreateItem status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("not success: %s", out)
	}
	for d, want := range map[string]int{dir: 0, sharedDir: 1} {
		st, err := objectstore.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		sent := mustListMessages(t, st, int64(mapi.PrivateFIDSentItems))
		mustCloseStore(t, st)
		if len(sent) != want {
			t.Errorf("%s Sent Items holds %d, want %d", d, len(sent), want)
		}
	}
}
