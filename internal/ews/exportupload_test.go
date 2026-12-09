package ews

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

func getItemEWS(t *testing.T, ts *httptest.Server, id, shape string) string {
	t.Helper()
	req := wrapRequest(`<GetItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ItemShape><t:BaseShape>` + shape + `</t:BaseShape></ItemShape>` +
		`<ItemIds><t:ItemId Id="` + id + `"/></ItemIds></GetItem>`)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "GetItem HTTP status", resp.StatusCode, http.StatusOK)
	return out
}

func extractItemIDKey(t *testing.T, xmlStr string) (id, ck string) {
	t.Helper()
	m := itemKeyRE.FindStringSubmatch(xmlStr)
	if len(m) != 3 {
		t.Fatalf("missing ItemId+ChangeKey in XML:\n%s", xmlStr)
	}
	return m[1], m[2]
}

func extractExportData(t *testing.T, xmlStr string) string {
	t.Helper()
	const openTag = "<Data>"
	const closeTag = "</Data>"
	afterOpen := strings.SplitN(xmlStr, openTag, 2)
	if len(afterOpen) != 2 {
		t.Fatalf("missing <Data> in ExportItems response:\n%s", xmlStr)
	}
	beforeClose := strings.SplitN(afterOpen[1], closeTag, 2)
	if len(beforeClose) != 2 {
		t.Fatalf("missing </Data> in ExportItems response:\n%s", xmlStr)
	}
	return beforeClose[0]
}

func createSavedMailEWS(t *testing.T, ts *httptest.Server, subject, body string) (id, ck string) {
	t.Helper()
	req := createItemReq("SaveOnly", "bob@hermex.test", subject, body)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "CreateItem HTTP status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, "NoError") {
		t.Fatalf("CreateItem failed:\n%s", out)
	}
	return extractItemIDKey(t, out)
}

func exportItemSOAP(t *testing.T, ts *httptest.Server, user, pass, itemID string) string {
	t.Helper()
	req := wrapRequest(`<ExportItems xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<ItemIds><t:ItemId Id="` + itemID + `"/></ItemIds></ExportItems>`)
	resp, out := soapPostUser(t, ts, user, pass, req)
	wantEq(t, "ExportItems HTTP status", resp.StatusCode, http.StatusOK)
	return out
}

func uploadItemSOAP(t *testing.T, ts *httptest.Server, action, folder, itemID, ck, b64 string) string {
	t.Helper()
	idElem := ""
	if itemID != "" {
		idElem = `<t:ItemId Id="` + itemID + `" ChangeKey="` + ck + `"/>`
	}
	req := wrapRequest(`<UploadItems xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<Items><t:Item CreateAction="` + action + `" IsAssociated="false">` +
		`<t:ParentFolderId><t:DistinguishedFolderId Id="` + folder + `"/></t:ParentFolderId>` +
		idElem + `<t:Data>` + b64 + `</t:Data></t:Item></Items></UploadItems>`)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "UploadItems HTTP status", resp.StatusCode, http.StatusOK)
	return out
}

func TestExportAndUploadItemsRoundTrip(t *testing.T) {
	ts, dir := seededEWS(t)
	if dir == "" {
		t.Fatal("empty dir")
	}
	origID, origCK := createSavedMailEWS(t, ts, "FX Export Orig", "FX payload body")
	expOut := exportItemSOAP(t, ts, testUser, testPass, origID)
	if !strings.Contains(expOut, "NoError") {
		t.Fatalf("ExportItems failed:\n%s", expOut)
	}
	fxB64 := extractExportData(t, expOut)
	verifyUploadCreateAndUpdate(t, ts, origID, origCK, fxB64)
}

func verifyUploadCreateAndUpdate(t *testing.T, ts *httptest.Server, origID, origCK, fxB64 string) {
	t.Helper()
	upNewOut := uploadItemSOAP(t, ts, "CreateNew", "drafts", "", "", fxB64)
	if !strings.Contains(upNewOut, "NoError") {
		t.Fatalf("UploadItems CreateNew failed:\n%s", upNewOut)
	}
	newID, newCK := extractItemIDKey(t, upNewOut)
	if newID == origID {
		t.Fatalf("CreateNew reused origID %q", newID)
	}
	getNew := getItemEWS(t, ts, newID, "AllProperties")
	if !strings.Contains(getNew, "FX Export Orig") || !strings.Contains(getNew, "FX payload body") {
		t.Fatalf("uploaded item missing content:\n%s", getNew)
	}

	updReq := wrapRequest(`<UpdateItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly">` +
		`<ItemChanges><t:ItemChange><t:ItemId Id="` + origID + `" ChangeKey="` + origCK + `"/>` +
		`<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>FX Updated Subject</t:Subject></t:Message></t:SetItemField></t:Updates>` +
		`</t:ItemChange></ItemChanges></UpdateItem>`)
	resp, updOut := soapPost(t, ts, updReq, true)
	wantEq(t, "UpdateItem HTTP status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(updOut, "NoError") {
		t.Fatalf("UpdateItem failed:\n%s", updOut)
	}
	updB64 := extractExportData(t, exportItemSOAP(t, ts, testUser, testPass, origID))

	upExisting := uploadItemSOAP(t, ts, "Update", "drafts", newID, newCK, updB64)
	if !strings.Contains(upExisting, "NoError") {
		t.Fatalf("UploadItems Update failed:\n%s", upExisting)
	}
	if got := getItemEWS(t, ts, newID, "Default"); !strings.Contains(got, "FX Updated Subject") {
		t.Fatalf("UploadItems Update did not persist subject:\n%s", got)
	}
	if upCreate := uploadItemSOAP(t, ts, "UpdateOrCreate", "inbox", "", "", updB64); !strings.Contains(upCreate, "NoError") {
		t.Fatalf("UploadItems UpdateOrCreate new failed:\n%s", upCreate)
	}
}

func TestExportUploadAdversarialAndPrivateDelegate(t *testing.T) {
	ts, paths := delegateServer(t)
	badB64 := base64.StdEncoding.EncodeToString([]byte("corrupt-fx-stream"))
	for i := range []string{"!!!not-base64!!!", badB64} {
		data := []string{"!!!not-base64!!!", badB64}[i]
		out := uploadItemSOAP(t, ts, "CreateNew", "inbox", "", "", data)
		if !strings.Contains(out, `ResponseClass="Error"`) {
			t.Errorf("corrupt UploadItems %q succeeded unexpectedly:\n%s", data, out)
		}
	}
	if missing := exportItemSOAP(t, ts, testUser, testPass, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !strings.Contains(missing, `ResponseClass="Error"`) {
		t.Errorf("missing item ExportItems succeeded unexpectedly:\n%s", missing)
	}

	privID := seedPrivateInboxForDelegate(t, paths[testUser])
	if denied := exportItemSOAP(t, ts, "bob@hermex.test", testPass, privID); strings.Contains(denied, "NoError") || strings.Contains(denied, "<Data>") {
		t.Fatalf("delegate without ViewPrivateItems exported private item:\n%s", denied)
	}
	setBobViewPrivateFlag(t, paths[testUser], true)
	if allowed := exportItemSOAP(t, ts, "bob@hermex.test", testPass, privID); !strings.Contains(allowed, "NoError") || !strings.Contains(allowed, "<Data>") {
		t.Fatalf("delegate with ViewPrivateItems=true failed ExportItems:\n%s", allowed)
	}
}

func seedPrivateInboxForDelegate(t *testing.T, aliceDir string) string {
	t.Helper()
	st := mustOpenStore(t, aliceDir)
	msg, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: alice@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Secret FX\r\n\r\nPrivate FX body\r\n"),
		time.Now().UTC(), 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.ModifyMessageProperties(msg.ID, mapi.PropertyValues{{Tag: mapi.PrSensitivity, Value: int32(2)}}); err != nil {
		t.Fatalf("set sensitivity: %v", err)
	}
	mustCloseStore(t, st)
	setDelegateList(t, aliceDir, []string{"bob@hermex.test"})
	grantFolder(t, aliceDir, int64(mapi.PrivateFIDInbox), "bob@hermex.test", mapi.RightsReviewer)
	setBobViewPrivateFlag(t, aliceDir, false)
	return oxews.EncodeItemID(oxews.ItemID{
		FolderID:  int64(mapi.PrivateFIDInbox),
		MessageID: msg.ID,
		UID:       msg.UID,
		Mailbox:   testUser,
	})
}

func setBobViewPrivateFlag(t *testing.T, dir string, viewPrivate bool) {
	t.Helper()
	st := mustOpenStore(t, dir)
	defer mustCloseStore(t, st)
	err := st.UpdateDelegateSettings(func(ds *objectstore.DelegateSettings) {
		if ds.Flags == nil {
			ds.Flags = map[string]objectstore.DelegateFlags{}
		}
		ds.Flags["bob@hermex.test"] = objectstore.DelegateFlags{ViewPrivateItems: viewPrivate}
	})
	if err != nil {
		t.Fatalf("UpdateDelegateSettings: %v", err)
	}
}
