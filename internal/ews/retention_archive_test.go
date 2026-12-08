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
)

type fakeMRMArchiveAccounts struct {
	directory.StaticAccounts
	archiveByUser map[string]directory.ArchiveInfo
	policyByUser  map[string]*directory.EffectiveRetentionPolicy
}

func (f *fakeMRMArchiveAccounts) GetArchiveInfo(user string) (directory.ArchiveInfo, bool, error) {
	info, ok := f.archiveByUser[strings.ToLower(user)]
	return info, ok, nil
}

func (f *fakeMRMArchiveAccounts) ResolveArchiveByGUID(guid string) (directory.ArchiveInfo, bool, error) {
	for _, info := range f.archiveByUser {
		if strings.EqualFold(info.GUID, guid) {
			return info, true, nil
		}
	}
	return directory.ArchiveInfo{}, false, nil
}

func (f *fakeMRMArchiveAccounts) GetEffectiveUserRetention(user string) (*directory.EffectiveRetentionPolicy, bool, error) {
	eff, ok := f.policyByUser[strings.ToLower(user)]
	return eff, ok, nil
}

func newArchiveEWSServer(t *testing.T, enabled bool, quotaKB int64) (*httptest.Server, string, string) {
	t.Helper()
	primaryDir := provisionedDir(t)
	st, err := objectstore.Open(primaryDir)
	mustNoErr(t, "open primary", err)
	mustCloseStore(t, st)

	archDir := filepath.Join(t.TempDir(), "archive")
	archSt, err := objectstore.Open(archDir)
	mustNoErr(t, "open archive", err)
	mustCloseStore(t, archSt)

	accs := &fakeMRMArchiveAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:            {Password: testPass, MailboxPath: primaryDir},
			"other@hermex.test": {Password: testPass, MailboxPath: provisionedDir(t)},
		},
		archiveByUser: map[string]directory.ArchiveInfo{
			testUser: {
				Username:    testUser,
				Enabled:     enabled,
				GUID:        "2B8F6A10-1001-4E11-8001-00000000A001",
				Maildir:     archDir,
				DisplayName: "Online Archive - Alice",
				QuotaKB:     quotaKB,
			},
		},
		policyByUser: map[string]*directory.EffectiveRetentionPolicy{
			testUser: {
				Source: "user",
				Policy: directory.RetentionPolicy{
					ID: 1, Name: "Corp Policy",
					Tags: []directory.RetentionTag{
						{
							GUID: "2B8F6A10-1001-4E11-8001-000000000001", Name: "2 Yr Archive",
							TagType: directory.RetentionTagAll, RetentionDays: 730,
							Action: directory.RetentionActionMoveToArchive, IsVisible: true,
						},
						{
							GUID: "2B8F6A10-1001-4E11-8001-000000000002", Name: "1 Yr Personal",
							TagType: directory.RetentionTagPersonal, RetentionDays: 365,
							Action: directory.RetentionActionDeleteAndAllowRecovery, IsVisible: true,
						},
					},
				},
			},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)
	return ts, primaryDir, archDir
}

func TestRetentionPolicyTagsAndFolderItemUpdate(t *testing.T) {
	ts, primaryDir, _ := newArchiveEWSServer(t, true, 10240)

	resp, out := soapPost(t, ts, wrapRequest(`<GetUserRetentionPolicyTags xmlns="`+nsMessages+`"/>`), true)
	wantEq(t, "GetUserRetentionPolicyTags status", resp.StatusCode, http.StatusOK)
	wantContains(t, "policy tag name", out, "2 Yr Archive")
	wantContains(t, "policy tag guid", out, "2B8F6A10-1001-4E11-8001-000000000001")
	wantContains(t, "isArchive flag", out, "<IsArchive>true</IsArchive>")

	// Tag a custom folder and verify GetFolder returns PolicyTag.
	st, err := objectstore.OpenExisting(primaryDir)
	mustNoErr(t, "reopen", err)
	fid, err := st.CreateFolder(nil, "LegalDocs")
	mustNoErr(t, "create folder", err)
	info, err := st.AppendMessage(fid, []byte("From: a@hermex.test\r\nTo: "+testUser+"\r\nSubject: Legal\r\n\r\nhi\r\n"), time.Now().UTC(), 0)
	mustNoErr(t, "append item", err)
	mustCloseStore(t, st)

	updFolder := wrapRequest(`<UpdateFolder xmlns="` + nsMessages + `"><FolderChanges><t:FolderChange xmlns:t="` + nsTypes + `">` +
		`<t:FolderId Id="` + oxews.EncodeFolderID(fid) + `"/>` +
		`<t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:PolicyTag"/>` +
		`<t:Folder><t:PolicyTag IsExplicit="true">2B8F6A10-1001-4E11-8001-000000000002</t:PolicyTag></t:Folder>` +
		`</t:SetFolderField></t:Updates></t:FolderChange></FolderChanges></UpdateFolder>`)
	resp, out = soapPost(t, ts, updFolder, true)
	wantEq(t, "UpdateFolder PolicyTag status", resp.StatusCode, http.StatusOK)
	wantContains(t, "UpdateFolder PolicyTag success", out, `ResponseClass="Success"`)

	getFolder := wrapRequest(`<GetFolder xmlns="` + nsMessages + `"><FolderShape><BaseShape>AllProperties</BaseShape></FolderShape>` +
		`<FolderIds><t:FolderId Id="` + oxews.EncodeFolderID(fid) + `" xmlns:t="` + nsTypes + `"/></FolderIds></GetFolder>`)
	_, out = soapPost(t, ts, getFolder, true)
	wantContains(t, "GetFolder returns PolicyTag", out, "2B8F6A10-1001-4E11-8001-000000000002")

	// Set item PolicyTag and read back via GetItem.
	itemTok := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: info.ID, UID: info.UID})
	updItem := wrapRequest(`<UpdateItem MessageDisposition="SaveOnly" xmlns="` + nsMessages + `"><ItemChanges><t:ItemChange xmlns:t="` + nsTypes + `">` +
		`<t:ItemId Id="` + itemTok + `"/>` +
		`<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:PolicyTag"/>` +
		`<t:Message><t:PolicyTag IsExplicit="true">2B8F6A10-1001-4E11-8001-000000000002</t:PolicyTag></t:Message>` +
		`</t:SetItemField></t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	_, out = soapPost(t, ts, updItem, true)
	wantContains(t, "UpdateItem PolicyTag success", out, `ResponseClass="Success"`)

	getItem := wrapRequest(`<GetItem xmlns="` + nsMessages + `"><ItemShape><BaseShape>IdOnly</BaseShape></ItemShape>` +
		`<ItemIds><t:ItemId Id="` + itemTok + `" xmlns:t="` + nsTypes + `"/></ItemIds></GetItem>`)
	_, out = soapPost(t, ts, getItem, true)
	wantContains(t, "GetItem PolicyTag", out, "2B8F6A10-1001-4E11-8001-000000000002")
}

func TestArchiveEWSOperationsAndAutodiscover(t *testing.T) {
	ts, primaryDir, archDir := newArchiveEWSServer(t, true, 10240)

	// POX Autodiscover (RPC/HTTP vs MAPI/HTTP).
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/autodiscover/autodiscover.xml", strings.NewReader("<Autodiscover/>"))
	mustNoErr(t, "pox req", err)
	req.SetBasicAuth(testUser, testPass)
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, "pox rpc do", err)
	poxBody, err := io.ReadAll(resp.Body)
	mustNoErr(t, "pox read", err)
	closeBody(t, resp)
	wantContains(t, "POX AlternativeMailbox LegacyDN", string(poxBody), "<LegacyDN>")
	wantNotContains(t, "POX RPC omits SmtpAddress", string(poxBody), "<SmtpAddress>")

	reqMapi, err := http.NewRequest(http.MethodPost, ts.URL+"/autodiscover/autodiscover.xml", strings.NewReader("<Autodiscover/>"))
	mustNoErr(t, "pox mapi req", err)
	reqMapi.SetBasicAuth(testUser, testPass)
	reqMapi.Header.Set("X-MapiHttpCapability", "1")
	respMapi, err := http.DefaultClient.Do(reqMapi)
	mustNoErr(t, "pox mapi do", err)
	mapiBody, err := io.ReadAll(respMapi.Body)
	mustNoErr(t, "pox mapi read", err)
	closeBody(t, respMapi)
	wantContains(t, "POX MAPI SmtpAddress", string(mapiBody), "<SmtpAddress>2b8f6a10-1001-4e11-8001-00000000a001@hermex.test</SmtpAddress>")
	wantNotContains(t, "POX MAPI omits LegacyDN", string(mapiBody), "<LegacyDN>")

	// SOAP Autodiscover AlternateMailboxes.
	soapResp, soapOut := adSoapPost(t, ts, userSettingsEnvelope(testUser, "ExternalEwsUrl", "AlternateMailboxes"), true)
	wantEq(t, "SOAP autodiscover status", soapResp.StatusCode, http.StatusOK)
	wantContains(t, "SOAP AlternateMailboxCollectionSetting", soapOut, "AlternateMailboxCollectionSetting")
	wantContains(t, "SOAP Archive DisplayName", soapOut, "Online Archive - Alice")

	// Access denied for another mailbox's archive distinguished folder.
	_, denyOut := soapPost(t, ts, wrapRequest(`<GetFolder xmlns="`+nsMessages+`"><FolderShape><BaseShape>Default</BaseShape></FolderShape>`+
		`<FolderIds><t:DistinguishedFolderId Id="archiveinbox" xmlns:t="`+nsTypes+`"><t:Mailbox><t:EmailAddress>other@hermex.test</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId></FolderIds></GetFolder>`), true)
	wantContains(t, "Cross-user archive denied", denyOut, "ErrorAccessDenied")

	// CreateFolderPath on archive store.
	cfpReq := wrapRequest(`<CreateFolderPath xmlns="` + nsMessages + `"><ParentFolderId><t:DistinguishedFolderId Id="archivemsgfolderroot" xmlns:t="` + nsTypes + `"/></ParentFolderId>` +
		`<RelativeFolderPath xmlns:t="` + nsTypes + `"><t:Folder><t:DisplayName>Dept</t:DisplayName></t:Folder><t:Folder><t:DisplayName>2026</t:DisplayName></t:Folder></RelativeFolderPath></CreateFolderPath>`)
	_, cfpOut := soapPost(t, ts, cfpReq, true)
	wantContains(t, "CreateFolderPath success", cfpOut, `ResponseClass="Success"`)

	// Seed a primary message in Inbox and ArchiveItem it.
	st, err := objectstore.OpenExisting(primaryDir)
	mustNoErr(t, "open primary", err)
	inbox := int64(mapi.PrivateFIDInbox)
	info, err := st.AppendMessage(inbox, []byte("From: a@hermex.test\r\nTo: "+testUser+"\r\nSubject: ToArchive\r\n\r\nbody\r\n"), time.Now().UTC(), 0)
	mustNoErr(t, "append", err)
	mustCloseStore(t, st)

	itemTok := oxews.EncodeItemID(oxews.ItemID{FolderID: inbox, MessageID: info.ID, UID: info.UID})
	archReq := wrapRequest(`<ArchiveItem xmlns="` + nsMessages + `">` +
		`<ArchiveSourceFolderId><t:DistinguishedFolderId Id="inbox" xmlns:t="` + nsTypes + `"/></ArchiveSourceFolderId>` +
		`<ItemIds><t:ItemId Id="` + itemTok + `" xmlns:t="` + nsTypes + `"/></ItemIds></ArchiveItem>`)
	_, archOut := soapPost(t, ts, archReq, true)
	wantContains(t, "ArchiveItem success", archOut, `ResponseClass="Success"`)

	// Verify item landed in archive Inbox and is readable via archiveinbox FindItem.
	archSt, err := objectstore.OpenExisting(archDir)
	mustNoErr(t, "open archive", err)
	msgs, err := archSt.ListMessages(inbox)
	mustNoErr(t, "list archive inbox", err)
	wantEq(t, "archive inbox count", len(msgs), 1)
	mustCloseStore(t, archSt)

	_, findArchOut := soapPost(t, ts, wrapRequest(`<FindItem Traversal="Shallow" xmlns="`+nsMessages+`">`+
		`<ItemShape><BaseShape>Default</BaseShape></ItemShape>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="archiveinbox" xmlns:t="`+nsTypes+`"/></ParentFolderIds></FindItem>`), true)
	wantContains(t, "FindItem archiveinbox sees archived mail", findArchOut, "ToArchive")

	// Disabled archive returns ErrorArchiveMailboxNotEnabled.
	decFID, decMB, err := oxews.DecodeFolderID(regexp.MustCompile(`FolderId Id="([^"]+)"`).FindStringSubmatch(cfpOut)[1])
	mustNoErr(t, "decode archive folder id", err)
	wantEq(t, "archive folder id > 0", decFID > 0, true)
	wantEq(t, "archive folder mailbox token", decMB, archiveMailboxToken)
	tsDisabled, _, _ := newArchiveEWSServer(t, false, 10240)
	_, disOut := soapPost(t, tsDisabled, distinguishedGetFolder("archiveinbox"), true)
	wantContains(t, "Disabled archive returns ErrorArchiveMailboxNotEnabled", disOut, "ErrorArchiveMailboxNotEnabled")
}
