package ews

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxews"
)

var (
	ediscPreviewIDRE = regexp.MustCompile(`<(?:t:)?Id\b[^>]*\bId="([^"]+)"`)
	ediscSortValRE   = regexp.MustCompile(`<(?:t:)?SortValue[^>]*>([^<]+)</(?:t:)?SortValue>`)
)

const testPNG1x1B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="

func setUserPhotoSOAP(t *testing.T, ts *http.Client, url, user, pass, email, b64 string) string {
	t.Helper()
	body := wrapRequest(`<SetUserPhoto xmlns="` + nsMessages + `"><Email>` + email + `</Email><Content>` + b64 + `</Content></SetUserPhoto>`)
	req, err := http.NewRequest(http.MethodPost, url+"/EWS/Exchange.asmx", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	resp, err := ts.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	wantEq(t, "SetUserPhoto HTTP", resp.StatusCode, http.StatusOK)
	respRead, out := readSOAPRespBody(t, resp)
	wantEq(t, "SetUserPhoto read resp HTTP", respRead.StatusCode, http.StatusOK)
	return out
}

func TestSetAndGetUserPhotoAndAdversarialRejections(t *testing.T) {
	ts, paths := delegateServer(t)
	if len(paths) == 0 {
		t.Fatal("empty delegate paths")
	}
	cl := http.DefaultClient
	okOut := setUserPhotoSOAP(t, cl, ts.URL, testUser, testPass, testUser, testPNG1x1B64)
	if !strings.Contains(okOut, "NoError") {
		t.Fatalf("SetUserPhoto PNG failed:\n%s", okOut)
	}

	getReq := wrapRequest(`<GetUserPhoto xmlns="` + nsMessages + `"><Email>` + testUser + `</Email><SizeRequested>HR96x96</SizeRequested></GetUserPhoto>`)
	resp, getOut := soapPost(t, ts, getReq, true)
	wantEq(t, "GetUserPhoto HTTP", resp.StatusCode, http.StatusOK)
	if !strings.Contains(getOut, testPNG1x1B64) {
		t.Fatalf("GetUserPhoto did not return uploaded PNG:\n%s", getOut)
	}

	if deny := setUserPhotoSOAP(t, cl, ts.URL, "bob@hermex.test", testPass, testUser, testPNG1x1B64); !strings.Contains(deny, "ErrorAccessDenied") {
		t.Errorf("cross-user SetUserPhoto must return ErrorAccessDenied:\n%s", deny)
	}
	svgB64 := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	if badType := setUserPhotoSOAP(t, cl, ts.URL, testUser, testPass, testUser, svgB64); !strings.Contains(badType, "ErrorInvalidRequest") {
		t.Errorf("SVG payload SetUserPhoto must fail:\n%s", badType)
	}
	huge := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{'A'}, 5<<20)...)
	hugeB64 := base64.StdEncoding.EncodeToString(huge)
	if tooBig := setUserPhotoSOAP(t, cl, ts.URL, testUser, testPass, testUser, hugeB64); !strings.Contains(tooBig, "Error") {
		t.Errorf("oversized SetUserPhoto must fail:\n%s", tooBig)
	}
	if clearOut := setUserPhotoSOAP(t, cl, ts.URL, testUser, testPass, testUser, ""); !strings.Contains(clearOut, "NoError") {
		t.Fatalf("SetUserPhoto clear failed:\n%s", clearOut)
	}
	respGone, goneOut := soapPost(t, ts, getReq, true)
	wantEq(t, "GetUserPhoto after clear HTTP", respGone.StatusCode, http.StatusOK)
	if !strings.Contains(goneOut, "ErrorItemNotFound") {
		t.Errorf("GetUserPhoto after clear expected ErrorItemNotFound:\n%s", goneOut)
	}
}

func TestArchiveItemChangeKeyAndRefResolution(t *testing.T) {
	ts, primaryDir, archDir := newArchiveEWSServer(t, true, 10240)
	if primaryDir == "" || archDir == "" {
		t.Fatal("empty archive dirs")
	}
	id, ck := createSavedMailEWS(t, ts, "Archive Subject", "Archive Body")
	badReq := wrapRequest(`<ArchiveItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ArchiveSourceFolderId><t:DistinguishedFolderId Id="drafts"/></ArchiveSourceFolderId>` +
		`<ItemIds><t:ItemId Id="` + id + `" ChangeKey="wrong-key"/></ItemIds></ArchiveItem>`)
	respBad, outBad := soapPost(t, ts, badReq, true)
	wantEq(t, "bad ArchiveItem HTTP", respBad.StatusCode, http.StatusOK)
	if !strings.Contains(outBad, "ErrorInvalidChangeKey") {
		t.Fatalf("ArchiveItem malformed key expected ErrorInvalidChangeKey:\n%s", outBad)
	}
	staleReq := wrapRequest(`<ArchiveItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ArchiveSourceFolderId><t:DistinguishedFolderId Id="drafts"/></ArchiveSourceFolderId>` +
		`<ItemIds><t:ItemId Id="` + id + `" ChangeKey="999999"/></ItemIds></ArchiveItem>`)
	respStale, outStale := soapPost(t, ts, staleReq, true)
	wantEq(t, "stale ArchiveItem HTTP", respStale.StatusCode, http.StatusOK)
	if !strings.Contains(outStale, "ErrorIrresolvableConflict") {
		t.Fatalf("ArchiveItem stale key expected ErrorIrresolvableConflict:\n%s", outStale)
	}

	okReq := wrapRequest(`<ArchiveItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ArchiveSourceFolderId><t:DistinguishedFolderId Id="drafts"/></ArchiveSourceFolderId>` +
		`<ItemIds><t:ItemId Id="` + id + `" ChangeKey="` + ck + `"/></ItemIds></ArchiveItem>`)
	respOK, outOK := soapPost(t, ts, okReq, true)
	wantEq(t, "ok ArchiveItem HTTP", respOK.StatusCode, http.StatusOK)
	if !strings.Contains(outOK, "NoError") {
		t.Fatalf("ArchiveItem failed:\n%s", outOK)
	}
}

func TestSearchMailboxesPaginationAndGuidOrder(t *testing.T) {
	ts, discUser, regUser := newEDiscoveryTestHarness(t)
	listEnv := wrapRequest(`<GetSearchableMailboxes xmlns="` + nsMessages + `"/>`)
	respList, listBody := soapPostAs(t, ts, discUser, listEnv)
	wantEq(t, "GetSearchableMailboxes HTTP", respList.StatusCode, http.StatusOK)
	gIdx := strings.Index(listBody, "<Guid>")
	sIdx := strings.Index(listBody, "<PrimarySmtpAddress>")
	if gIdx < 0 || sIdx < 0 || gIdx > sIdx {
		t.Fatalf("SearchableMailbox Guid order wrong: guid=%d smtp=%d\n%s", gIdx, sIdx, listBody)
	}

	searchP1 := wrapRequest(`<SearchMailboxes xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<SearchQueries><t:MailboxQuery><t:Query>Helios</t:Query><t:MailboxSearchScopes>` +
		`<t:MailboxSearchScope><t:Mailbox>` + regUser + `</t:Mailbox><t:SearchScope>All</t:SearchScope></t:MailboxSearchScope>` +
		`</t:MailboxSearchScopes></t:MailboxQuery></SearchQueries>` +
		`<ResultType>PreviewOnly</ResultType>` +
		`<SortBy Order="Descending"><t:FieldURI FieldURI="item:DateTimeReceived"/></SortBy>` +
		`<Language>en-US</Language><PageSize>1</PageSize><PageDirection>Next</PageDirection></SearchMailboxes>`)
	respP1, p1Body := soapPostAs(t, ts, discUser, searchP1)
	wantEq(t, "SearchMailboxes p1 HTTP", respP1.StatusCode, http.StatusOK)
	for i := range []string{"<SortValue", "<OwaLink", "<Importance", "<Read"} {
		tag := []string{"<SortValue", "<OwaLink", "<Importance", "<Read"}[i]
		if !strings.Contains(p1Body, tag) {
			t.Errorf("SearchPreviewItem missing %s:\n%s", tag, p1Body)
		}
	}
	sortMatch := ediscSortValRE.FindStringSubmatch(p1Body)
	if len(sortMatch) != 2 {
		t.Fatalf("missing SortValue in page 1:\n%s", p1Body)
	}
	searchP2 := wrapRequest(`<SearchMailboxes xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<SearchQueries><t:MailboxQuery><t:Query>Helios</t:Query><t:MailboxSearchScopes>` +
		`<t:MailboxSearchScope><t:Mailbox>` + regUser + `</t:Mailbox><t:SearchScope>All</t:SearchScope></t:MailboxSearchScope>` +
		`</t:MailboxSearchScopes></t:MailboxQuery></SearchQueries>` +
		`<ResultType>PreviewOnly</ResultType>` +
		`<SortBy Order="Descending"><t:FieldURI FieldURI="item:DateTimeReceived"/></SortBy>` +
		`<Language>en-US</Language><PageSize>1</PageSize>` +
		`<PageItemReference>` + sortMatch[1] + `</PageItemReference><PageDirection>Next</PageDirection></SearchMailboxes>`)
	respP2, p2Body := soapPostAs(t, ts, discUser, searchP2)
	wantEq(t, "SearchMailboxes p2 HTTP", respP2.StatusCode, http.StatusOK)
	previewID2 := extractPreviewIDAttr(t, p2Body)
	if got := getItemEWS(t, ts, previewID2, "Default"); !strings.Contains(got, "NoError") || !strings.Contains(got, "Helios Agreement") {
		t.Fatalf("GetItem on page-2 SearchPreviewItem.Id %q failed:\n%s", previewID2, got)
	}
}

func extractPreviewIDAttr(t *testing.T, xmlStr string) string {
	t.Helper()
	m := ediscPreviewIDRE.FindStringSubmatch(xmlStr)
	if len(m) != 2 {
		t.Fatalf("missing preview Id attribute:\n%s", xmlStr)
	}
	return m[1]
}

func TestDelegateFlagsAndViewPrivateItemsEWS(t *testing.T) {
	ts, paths := delegateServer(t)
	aliceDir := paths[testUser]

	addReq := wrapRequest(`<AddDelegate xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></Mailbox>` +
		`<DelegateUsers><t:DelegateUser><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId>` +
		`<t:DelegatePermissions><t:InboxFolderPermissionLevel>Reviewer</t:InboxFolderPermissionLevel></t:DelegatePermissions>` +
		`<t:ReceiveCopiesOfMeetingMessages>true</t:ReceiveCopiesOfMeetingMessages>` +
		`<t:ViewPrivateItems>false</t:ViewPrivateItems></t:DelegateUser></DelegateUsers>` +
		`<DeliverMeetingRequests>DelegatesAndMe</DeliverMeetingRequests></AddDelegate>`)
	if out := delegatePostOK(t, ts, addReq); !strings.Contains(out, "NoError") {
		t.Fatalf("AddDelegate failed:\n%s", out)
	}
	verifyDelegateFlagRoundTrip(t, ts)
	privMsgID := seedPrivateAndPublicItemsForDelegate(t, ts, aliceDir)
	assertDelegatePrivateIsolationEWS(t, ts, privMsgID)
}

func verifyDelegateFlagRoundTrip(t *testing.T, ts *httptest.Server) {
	t.Helper()
	got1 := delegatePostOK(t, ts, getDelegateReq(testUser, true))
	if !strings.Contains(got1, "<ReceiveCopiesOfMeetingMessages>true</ReceiveCopiesOfMeetingMessages>") ||
		!strings.Contains(got1, "<ViewPrivateItems>false</ViewPrivateItems>") ||
		!strings.Contains(got1, "<DeliverMeetingRequests>DelegatesAndMe</DeliverMeetingRequests>") {
		t.Fatalf("GetDelegate initial flags mismatch:\n%s", got1)
	}
	updReq := wrapRequest(`<UpdateDelegate xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></Mailbox>` +
		`<DelegateUsers><t:DelegateUser><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId>` +
		`<t:ReceiveCopiesOfMeetingMessages>false</t:ReceiveCopiesOfMeetingMessages>` +
		`<t:ViewPrivateItems>false</t:ViewPrivateItems></t:DelegateUser></DelegateUsers>` +
		`<DeliverMeetingRequests>DelegatesAndSendInformationToMe</DeliverMeetingRequests></UpdateDelegate>`)
	if out := delegatePostOK(t, ts, updReq); !strings.Contains(out, "NoError") {
		t.Fatalf("UpdateDelegate failed:\n%s", out)
	}
	got2 := delegatePostOK(t, ts, getDelegateReq(testUser, true))
	if !strings.Contains(got2, "<DeliverMeetingRequests>DelegatesAndSendInformationToMe</DeliverMeetingRequests>") {
		t.Fatalf("GetDelegate after UpdateDelegate mismatch:\n%s", got2)
	}
}

func seedPrivateAndPublicItemsForDelegate(t *testing.T, ts *httptest.Server, aliceDir string) string {
	t.Helper()
	st := mustOpenStore(t, aliceDir)
	now := time.Now().UTC()
	pubMsg, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: Public Notice\r\n\r\nPublic\r\n"), now, 0)
	if err != nil {
		t.Fatal(err)
	}
	privMsg, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: Secret Notice\r\n\r\nPrivate\r\n"), now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pubMsg.ID == 0 || privMsg.ID == 0 {
		t.Fatal("missing appended message ids")
	}
	if err := st.ModifyMessageProperties(privMsg.ID, mapi.PropertyValues{{Tag: mapi.PrSensitivity, Value: int32(2)}}); err != nil {
		t.Fatal(err)
	}
	mustCloseStore(t, st)
	grantFolder(t, aliceDir, int64(mapi.PrivateFIDCalendar), "bob@hermex.test", mapi.RightsReviewer)

	findPriv := wrapRequest(`<FindItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" Traversal="Shallow">` +
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>` +
		`<ParentFolderIds><t:DistinguishedFolderId Id="inbox"/></ParentFolderIds></FindItem>`)
	respFind, out := soapPost(t, ts, findPriv, true)
	wantEq(t, "owner FindItem HTTP", respFind.StatusCode, http.StatusOK)
	if !strings.Contains(out, "<Subject>Secret Notice</Subject>") {
		t.Fatalf("owner FindItem missing private item:\n%s", out)
	}
	return oxews.EncodeItemID(oxews.ItemID{
		FolderID:  int64(mapi.PrivateFIDInbox),
		MessageID: privMsg.ID,
		UID:       privMsg.UID,
		Mailbox:   testUser,
	})
}

func assertDelegatePrivateIsolationEWS(t *testing.T, ts *httptest.Server, privMsgID string) {
	t.Helper()
	findDel := wrapRequest(`<FindItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" Traversal="Shallow">` +
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>` +
		`<ParentFolderIds><t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId></ParentFolderIds></FindItem>`)
	respDel, delOut := soapPostUser(t, ts, "bob@hermex.test", testPass, findDel)
	wantEq(t, "delegate FindItem HTTP", respDel.StatusCode, http.StatusOK)
	if !strings.Contains(delOut, "Public Notice") || strings.Contains(delOut, "Secret Notice") {
		t.Fatalf("ViewPrivateItems=false FindItem leaked private item:\n%s", delOut)
	}
	syncDel := wrapRequest(`<SyncFolderItems xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>` +
		`<SyncFolderId><t:DistinguishedFolderId Id="inbox"><t:Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId></SyncFolderId>` +
		`<MaxChangesReturned>50</MaxChangesReturned></SyncFolderItems>`)
	respSync, syncOut := soapPostUser(t, ts, "bob@hermex.test", testPass, syncDel)
	wantEq(t, "delegate SyncFolderItems HTTP", respSync.StatusCode, http.StatusOK)
	if strings.Contains(syncOut, "Secret Notice") {
		t.Fatalf("ViewPrivateItems=false SyncFolderItems leaked private item:\n%s", syncOut)
	}
	getPriv := wrapRequest(`<GetItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>` +
		`<ItemIds><t:ItemId Id="` + privMsgID + `"/></ItemIds></GetItem>`)
	respDeny, getDenied := soapPostUser(t, ts, "bob@hermex.test", testPass, getPriv)
	wantEq(t, "delegate GetItem deny HTTP", respDeny.StatusCode, http.StatusOK)
	if strings.Contains(getDenied, "Secret Notice") || strings.Contains(getDenied, "NoError") {
		t.Fatalf("ViewPrivateItems=false GetItem must deny private item:\n%s", getDenied)
	}

	flipOn := wrapRequest(`<UpdateDelegate xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<Mailbox><t:EmailAddress>` + testUser + `</t:EmailAddress></Mailbox>` +
		`<DelegateUsers><t:DelegateUser><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId>` +
		`<t:ViewPrivateItems>true</t:ViewPrivateItems></t:DelegateUser></DelegateUsers></UpdateDelegate>`)
	delegatePostOK(t, ts, flipOn)
	respAllow, allowedGet := soapPostUser(t, ts, "bob@hermex.test", testPass, getPriv)
	wantEq(t, "delegate GetItem allow HTTP", respAllow.StatusCode, http.StatusOK)
	if !strings.Contains(allowedGet, "Secret Notice") {
		t.Fatalf("ViewPrivateItems=true GetItem failed:\n%s", allowedGet)
	}
}
