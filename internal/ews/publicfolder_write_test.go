package ews

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
	"hermex/internal/publicfolder"
)

var ewsItemIDRE = regexp.MustCompile(`<(?:t:)?ItemId Id="([^"]+)"`)

func soapPostUser(t *testing.T, ts *httptest.Server, user, pass, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/EWS/Exchange.asmx", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.SetBasicAuth(user, pass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	closeBody(t, resp)
	return resp, string(data)
}

func seedEWSPublicWrite(t *testing.T) (*httptest.Server, *publicfolder.Service, int64, int64, int64) {
	t.Helper()
	root := t.TempDir()
	aliceDir := filepath.Join(root, "alice")
	bobDir := filepath.Join(root, "bob")
	for _, dir := range []string{aliceDir, bobDir} {
		st, err := objectstore.Open(dir)
		mustNoErr(t, "open user mailbox", err)
		mustCloseStore(t, st)
	}
	accs := directory.StaticAccounts{
		testUser:          {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test": {Password: testPass, MailboxPath: bobDir},
	}
	pub := publicfolder.New(pubPaths{root: root})
	mustNoErr(t, "provision public store", pub.Provision("hermex.test"))
	ps, err := pub.OpenForDomain("hermex.test")
	mustNoErr(t, "open public store", err)
	team, err := ps.CreateFolder(nil, "Team")
	mustNoErr(t, "create Team", err)
	mustNoErr(t, "grant alice owner", ps.ModifyPermissions(team, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.RightsOwner},
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.RightsAuthor},
	}))
	posts, err := ps.CreateFolder(nil, "Posts")
	mustNoErr(t, "create Posts", err)
	mustNoErr(t, "grant posts authors", ps.ModifyPermissions(posts, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.RightsAuthor},
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.RightsAuthor},
	}))
	bobInfo, err := ps.AppendPost(posts, []byte("Subject: Bob Post\r\nFrom: bob@hermex.test\r\n\r\nbob"),
		time.Unix(1700000000, 0), 0, objectstore.PostMeta{CreatorEmail: "bob@hermex.test"})
	mustNoErr(t, "seed bob post", err)
	mustCloseStore(t, ps)

	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.Pub = pub
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, pub, team, posts, bobInfo.ID
}

func TestEWSPublicFolderCreateRenamePermissionsDelete(t *testing.T) {
	ts, _, teamFID, _, _ := seedEWSPublicWrite(t)
	teamEWS := oxews.EncodeFolderIDFor(teamFID, publicMailboxToken)

	// Root create refused without admin.
	rootCreate := wrapRequest(`<CreateFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ParentFolderId><t:DistinguishedFolderId Id="publicfoldersroot"/></ParentFolderId>` +
		`<Folders><t:Folder><t:DisplayName>TopDeny</t:DisplayName></t:Folder></Folders></CreateFolder>`)
	_, rootOut := soapPostUser(t, ts, testUser, testPass, rootCreate)
	wantContains(t, "top-level create denied", rootOut, "ErrorAccessDenied")

	// Author bob cannot create subfolder.
	subCreate := wrapRequest(`<CreateFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ParentFolderId><t:FolderId Id="` + teamEWS + `"/></ParentFolderId>` +
		`<Folders><t:Folder><t:DisplayName>Backend</t:DisplayName></t:Folder></Folders></CreateFolder>`)
	_, bobCreateOut := soapPostUser(t, ts, "bob@hermex.test", testPass, subCreate)
	wantContains(t, "bob create subfolder denied", bobCreateOut, "ErrorAccessDenied")

	// Owner alice creates subfolder -> inherits bob Author + alice Owner.
	_, aliceCreateOut := soapPostUser(t, ts, testUser, testPass, subCreate)
	wantContains(t, "alice creates subfolder", aliceCreateOut, `ResponseClass="Success"`)
	m := ewsFolderIDRE.FindStringSubmatch(aliceCreateOut)
	if m == nil {
		t.Fatalf("missing FolderId in CreateFolder response:\n%s", aliceCreateOut)
	}
	subEWS := m[1]

	// Bob cannot rename subfolder; alice can.
	renameReq := wrapRequest(`<UpdateFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `"><FolderChanges><t:FolderChange>` +
		`<t:FolderId Id="` + subEWS + `"/>` +
		`<t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:DisplayName"/><t:Folder><t:DisplayName>Platform</t:DisplayName></t:Folder></t:SetFolderField></t:Updates>` +
		`</t:FolderChange></FolderChanges></UpdateFolder>`)
	_, bobRenameOut := soapPostUser(t, ts, "bob@hermex.test", testPass, renameReq)
	wantContains(t, "bob rename denied", bobRenameOut, "ErrorAccessDenied")
	_, aliceRenameOut := soapPostUser(t, ts, testUser, testPass, renameReq)
	wantContains(t, "alice renames subfolder", aliceRenameOut, `ResponseClass="Success"`)

	// UpdateFolder PermissionSet dropping all owners must be refused.
	dropOwnerReq := wrapRequest(`<UpdateFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `"><FolderChanges><t:FolderChange>` +
		`<t:FolderId Id="` + subEWS + `"/>` +
		`<t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:PermissionSet"/><t:Folder><t:PermissionSet><t:Permissions>` +
		`<t:Permission><t:UserId><t:PrimarySmtpAddress>bob@hermex.test</t:PrimarySmtpAddress></t:UserId><t:PermissionLevel>Author</t:PermissionLevel></t:Permission>` +
		`</t:Permissions></t:PermissionSet></t:Folder></t:SetFolderField></t:Updates>` +
		`</t:FolderChange></FolderChanges></UpdateFolder>`)
	_, dropOwnerOut := soapPostUser(t, ts, testUser, testPass, dropOwnerReq)
	wantContains(t, "dropping all owners denied", dropOwnerOut, "ErrorAccessDenied")

	// Delete structural folder refused; bob delete refused; alice delete succeeds.
	structEWS := oxews.EncodeFolderIDFor(int64(mapi.PublicFIDIPMSubtree), publicMailboxToken)
	delStruct := wrapRequest(`<DeleteFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DeleteType="SoftDelete"><FolderIds><t:FolderId Id="` + structEWS + `"/></FolderIds></DeleteFolder>`)
	_, structOut := soapPostUser(t, ts, testUser, testPass, delStruct)
	wantContains(t, "structural folder delete refused", structOut, "ErrorDeleteDistinguishedFolder")

	delSub := wrapRequest(`<DeleteFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DeleteType="SoftDelete"><FolderIds><t:FolderId Id="` + subEWS + `"/></FolderIds></DeleteFolder>`)
	_, bobDelOut := soapPostUser(t, ts, "bob@hermex.test", testPass, delSub)
	wantContains(t, "bob delete subfolder denied", bobDelOut, "ErrorAccessDenied")
	_, aliceDelOut := soapPostUser(t, ts, testUser, testPass, delSub)
	wantContains(t, "alice deletes subfolder", aliceDelOut, `ResponseClass="Success"`)
}

func TestEWSPublicCreateItemUpdateAndDelete(t *testing.T) {
	ts, _, _, postsFID, _ := seedEWSPublicWrite(t)
	postsEWS := oxews.EncodeFolderIDFor(postsFID, publicMailboxToken)

	createReq := wrapRequest(`<CreateItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" MessageDisposition="SaveOnly">` +
		`<SavedItemFolderId><t:FolderId Id="` + postsEWS + `"/></SavedItemFolderId>` +
		`<Items><t:Message><t:Subject>Alice Public Post</t:Subject><t:Body BodyType="Text">Hello public EWS</t:Body></t:Message></Items>` +
		`</CreateItem>`)
	_, createOut := soapPostUser(t, ts, testUser, testPass, createReq)
	wantContains(t, "alice creates post in public folder", createOut, `ResponseClass="Success"`)
	m := ewsItemIDRE.FindStringSubmatch(createOut)
	if m == nil {
		t.Fatalf("missing ItemId in CreateItem response:\n%s", createOut)
	}
	aliceItemID := m[1]

	// Bob (Author) cannot delete Alice's post.
	delAliceItem := wrapRequest(`<DeleteItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DeleteType="MoveToDeletedItems"><ItemIds><t:ItemId Id="` + aliceItemID + `"/></ItemIds></DeleteItem>`)
	_, bobDelOut := soapPostUser(t, ts, "bob@hermex.test", testPass, delAliceItem)
	wantContains(t, "bob cannot delete alice public post", bobDelOut, "ErrorAccessDenied")

	// Alice deletes her own post via MoveToDeletedItems (soft-delete in public store).
	_, aliceDelOut := soapPostUser(t, ts, testUser, testPass, delAliceItem)
	wantContains(t, "alice deletes own public post", aliceDelOut, `ResponseClass="Success"`)

	_, listOut := soapPostUser(t, ts, testUser, testPass, findItemByFolderID(postsEWS))
	wantNotContains(t, "alice post removed from folder", listOut, "Alice Public Post")
	wantContains(t, "bob post still present", listOut, "Bob Post")
}
