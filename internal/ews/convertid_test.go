package ews

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

func convertIDBody(destFormat, srcFormat, id, mailbox string) string {
	return `<ConvertId xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DestinationFormat="` + destFormat + `">` +
		`<SourceIds><t:AlternateId Format="` + srcFormat + `" Id="` + id + `" Mailbox="` + mailbox + `"/></SourceIds>` +
		`</ConvertId>`
}

func convertPublicFolderBody(destFormat, srcFormat, folderID string) string {
	return `<ConvertId xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DestinationFormat="` + destFormat + `">` +
		`<SourceIds><t:AlternatePublicFolderId Format="` + srcFormat + `" FolderId="` + folderID + `"/></SourceIds>` +
		`</ConvertId>`
}

func convertPublicItemBody(destFormat, srcFormat, folderID, itemID string) string {
	return `<ConvertId xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DestinationFormat="` + destFormat + `">` +
		`<SourceIds><t:AlternatePublicFolderItemId Format="` + srcFormat + `" FolderId="` + folderID + `" ItemId="` + itemID + `"/></SourceIds>` +
		`</ConvertId>`
}

type xmlAltID struct {
	Format   string `xml:"Format,attr"`
	ID       string `xml:"Id,attr"`
	Mailbox  string `xml:"Mailbox,attr"`
	FolderID string `xml:"FolderId,attr"`
	ItemID   string `xml:"ItemId,attr"`
}

type parsedConvertID struct {
	Msgs []struct {
		Class string   `xml:"ResponseClass,attr"`
		Code  string   `xml:"ResponseCode"`
		Alt   xmlAltID `xml:"AlternateId"`
	} `xml:"Body>ConvertIdResponse>ResponseMessages>ConvertIdResponseMessage"`
}

func mustParseConvertID(t *testing.T, body string) parsedConvertID {
	t.Helper()
	var p parsedConvertID
	if err := xml.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("parse ConvertId: %v\n%s", err, body)
	}
	return p
}

func mustConvertOK(t *testing.T, ts *httptest.Server, reqXML, wantFmt string) xmlAltID {
	t.Helper()
	httpResp, body := soapPost(t, ts, wrapRequest(reqXML), true)
	wantEq(t, "ConvertId HTTP status", httpResp.StatusCode, http.StatusOK)
	p := mustParseConvertID(t, body)
	if len(p.Msgs) != 1 {
		t.Fatalf("got %d response messages, want 1\n%s", len(p.Msgs), body)
	}
	m := p.Msgs[0]
	if m.Class != "Success" || m.Code != "NoError" {
		t.Fatalf("ConvertId failed: class/code = %q/%q\n%s", m.Class, m.Code, body)
	}
	wantEq(t, "converted format", m.Alt.Format, wantFmt)
	return m.Alt
}

func mustConvertErr(t *testing.T, ts *httptest.Server, reqXML, wantCode string) {
	t.Helper()
	httpResp, body := soapPost(t, ts, wrapRequest(reqXML), true)
	wantEq(t, "ConvertId HTTP status", httpResp.StatusCode, http.StatusOK)
	p := mustParseConvertID(t, body)
	if len(p.Msgs) != 1 {
		t.Fatalf("got %d response messages, want 1\n%s", len(p.Msgs), body)
	}
	m := p.Msgs[0]
	wantEq(t, "ResponseClass", m.Class, "Error")
	wantEq(t, "ResponseCode", m.Code, wantCode)
	wantEq(t, "error AlternateId empty", m.Alt.ID, "")
}

// TestConvertIdEwsIdentity proves the supported EwsId-to-EwsId conversion echoes a
// valid item id unchanged, with its mailbox preserved.
func TestConvertIdEwsIdentity(t *testing.T) {
	ts, _ := seededEWS(t)
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: 0x0d, MessageID: 42, UID: 7})

	unauthResp, unauthBody := soapPost(t, ts, wrapRequest(convertIDBody("EwsId", "EwsId", id, testUser)), false)
	wantEq(t, "unauth ConvertId status", unauthResp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth ConvertId body", unauthBody, "AlternateId")

	alt := mustConvertOK(t, ts, convertIDBody("EwsId", "EwsId", id, testUser), "EwsId")
	wantEq(t, "converted id", alt.ID, id)
	wantEq(t, "converted mailbox", alt.Mailbox, testUser)
}

// TestConvertIdFolderIdentity proves a folder EwsId also round-trips through the
// identity conversion.
func TestConvertIdFolderIdentity(t *testing.T) {
	ts, _ := seededEWS(t)
	id := oxews.EncodeFolderID(0x1e)

	unauthResp, unauthBody := soapPost(t, ts, wrapRequest(convertIDBody("EwsId", "EwsId", id, testUser)), false)
	wantEq(t, "unauth ConvertId status", unauthResp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth ConvertId body", unauthBody, "AlternateId")

	alt := mustConvertOK(t, ts, convertIDBody("EwsId", "EwsId", id, testUser), "EwsId")
	wantEq(t, "folder id identity", alt.ID, id)
}

// TestConvertIdSameFormatNonEws proves a same-format conversion echoes the id for
// any valid IdFormatType.
func TestConvertIdSameFormatNonEws(t *testing.T) {
	ts, _ := seededEWS(t)
	alt := mustConvertOK(t, ts, convertIDBody("EntryId", "EntryId", "0102deadbeef", testUser), "EntryId")
	wantEq(t, "same-format EntryId", alt.ID, "0102deadbeef")
}

// TestConvertIdUnsupportedDestination proves an unknown IdFormatType returns
// ErrorUnsupportedTypeForConversion.
func TestConvertIdUnsupportedDestination(t *testing.T) {
	ts, _ := seededEWS(t)
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: 0x0d, MessageID: 1, UID: 1})
	mustConvertErr(t, ts, convertIDBody("UnknownFormat", "EwsId", id, testUser), "ErrorUnsupportedTypeForConversion")
	mustConvertErr(t, ts, convertIDBody("EwsId", "BogusSource", id, testUser), "ErrorUnsupportedTypeForConversion")
}

func convertInboxItemID(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	resp, body := soapPost(t, ts, findItemReq("inbox"), true)
	wantEq(t, "FindItem status", resp.StatusCode, http.StatusOK)
	m := itemIDRE.FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("FindItem returned no ItemId:\n%s", body)
	}
	return m[1]
}

// TestConvertIdCrossFormatAllFormats checks full chain round-trip across all
// 6 IdFormatType formats for both items and folders, validating binary MAPI
func loadTestStoreGUID(t *testing.T, dir string) mapi.GUID {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	storeGUID, err := st.StoreGUID()
	mustCloseStore(t, st)
	if err != nil {
		t.Fatal(err)
	}
	return storeGUID
}

func runConvertChain(t *testing.T, ts *httptest.Server, origID string) (finalID, entryB64 string) {
	t.Helper()
	chain := []string{"EntryId", "HexEntryId", "StoreId", "OwaId", "EwsLegacyId", "EwsId"}
	curFmt, curID := "EwsId", origID
	for _, nextFmt := range chain {
		alt := mustConvertOK(t, ts, convertIDBody(nextFmt, curFmt, curID, testUser), nextFmt)
		if nextFmt == "EntryId" {
			entryB64 = alt.ID
		}
		curFmt, curID = nextFmt, alt.ID
	}
	return curID, entryB64
}

func assertEntryIDBytes(t *testing.T, b64 string, wantLen int) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != wantLen {
		t.Fatalf("decoded EntryId len=%d err=%v, want %d", len(raw), err, wantLen)
	}
	return raw
}

// EntryID headers/GUIDs and verifying final EwsIds against live GetItem/GetFolder.
func TestConvertIdCrossFormatAllFormats(t *testing.T) {
	raw := "From: bob@hermex.test\r\nTo: " + testUser + "\r\nSubject: Convert Target\r\n\r\nbody\r\n"
	ts, dir := seededWithMessage(t, raw)
	storeGUID := loadTestStoreGUID(t, dir)

	origItemID := convertInboxItemID(t, ts)
	roundItemID, entryB64 := runConvertChain(t, ts, origItemID)
	wantEq(t, "item full round-trip EwsId", roundItemID, origItemID)

	rawEntry := assertEntryIDBytes(t, entryB64, 70)
	msgEID, err := ext.NewPull(rawEntry, 0).MessageEntryID()
	if err != nil || msgEID.EIDType != mapi.EitLTPrivateMessage || msgEID.MessageDBGUID != storeGUID {
		t.Fatalf("parsed MessageEntryID = %+v (err=%v), want EitLTPrivateMessage & storeGUID %v", msgEID, err, storeGUID)
	}
	_, itemBody := soapPost(t, ts, getItemReq(roundItemID), true)
	wantContains(t, "GetItem with converted EwsId", itemBody, "Convert Target")

	origFolderID := oxews.EncodeFolderID(int64(mapi.PrivateFIDInbox))
	roundFolderID, fldEntryB64 := runConvertChain(t, ts, origFolderID)
	wantEq(t, "folder full round-trip EwsId", roundFolderID, origFolderID)

	rawFldEntry := assertEntryIDBytes(t, fldEntryB64, 46)
	fldEID, err := ext.NewPull(rawFldEntry, 0).FolderEntryID()
	if err != nil || fldEID.EIDType != mapi.EitLTPrivateFolder || fldEID.FolderDBGUID != storeGUID {
		t.Fatalf("parsed FolderEntryID = %+v (err=%v), want EitLTPrivateFolder & storeGUID %v", fldEID, err, storeGUID)
	}
	_, fldBody := soapPost(t, ts, getFolderByID(roundFolderID), true)
	wantContains(t, "GetFolder with converted EwsId", fldBody, "Inbox")
}

// TestConvertIdCrossFormatMalformedAndLimits confirms corrupt, mismatched-GUID,
// oversized (>512 bytes), and mailbox-mismatched tokens return ErrorInvalidIdMalformed.
func TestConvertIdCrossFormatMalformedAndLimits(t *testing.T) {
	ts, _ := seededEWS(t)
	wrongEntry := make([]byte, 46)
	wrongEntry[20] = 0x01 // EitLTPrivateFolder with zero GUID != storeGUID
	oversized := base64.StdEncoding.EncodeToString(make([]byte, 513))
	mismatchedMbox := oxews.EncodeItemID(oxews.ItemID{FolderID: int64(mapi.PrivateFIDInbox), MessageID: 1, UID: 1, Mailbox: "bob@hermex.test"})

	cases := []struct{ srcFmt, dstFmt, id string }{
		{"EntryId", "EwsId", "not-valid-base64!!!"},
		{"HexEntryId", "EwsId", "zzzz"},
		{"EntryId", "EwsId", base64.StdEncoding.EncodeToString([]byte{1, 2, 3})},
		{"HexEntryId", "EwsId", hex.EncodeToString(wrongEntry)},
		{"EntryId", "EwsId", oversized},
		{"EwsId", "EntryId", "not-an-ewsid!"},
		{"EwsId", "EntryId", mismatchedMbox},
		{"StoreId", "EwsId", base64.StdEncoding.EncodeToString(append([]byte{0x09}, wrongEntry...))},
	}
	for _, tc := range cases {
		mustConvertErr(t, ts, convertIDBody(tc.dstFmt, tc.srcFmt, tc.id, testUser), "ErrorInvalidIdMalformed")
	}
}

// TestConvertIdCrossMailboxAccessControl enforces caller authorization on
// cross-mailbox ConvertId before inspecting store GUIDs or items.
func TestConvertIdCrossMailboxAccessControl(t *testing.T) {
	ts, paths := delegateServer(t)
	bobSt, err := objectstore.Open(paths["bob@hermex.test"])
	if err != nil {
		t.Fatal(err)
	}
	bobRaw := []byte("From: c@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Delegate Convert\r\n\r\nhi\r\n")
	bobInfo, err := bobSt.AppendMessage(int64(mapi.PrivateFIDInbox), bobRaw, time.Unix(1718200000, 0), 0)
	mustCloseStore(t, bobSt)
	if err != nil {
		t.Fatal(err)
	}
	bobEwsID := oxews.EncodeItemID(oxews.ItemID{
		FolderID:  int64(mapi.PrivateFIDInbox),
		MessageID: bobInfo.ID,
		UID:       bobInfo.UID,
		Mailbox:   "bob@hermex.test",
	})

	mustConvertErr(t, ts, convertIDBody("EntryId", "EwsId", bobEwsID, "bob@hermex.test"), "ErrorAccessDenied")
	mustConvertErr(t, ts, convertIDBody("EntryId", "EwsId", oxews.EncodeFolderIDFor(int64(mapi.PrivateFIDInbox), "mallory@other-org.test"), "mallory@other-org.test"), "ErrorAccessDenied")
	mustConvertErr(t, ts, convertIDBody("EntryId", "EwsId", oxews.EncodeFolderID(int64(mapi.PrivateFIDInbox)), "ghost@hermex.test"), "ErrorNonExistentMailbox")

	grantFolder(t, paths["bob@hermex.test"], int64(mapi.PrivateFIDInbox), "delegate@hermex.test", 0)
	grantFolder(t, paths["bob@hermex.test"], int64(mapi.PrivateFIDInbox), testUser, mapi.RightsReviewer)

	entryAlt := mustConvertOK(t, ts, convertIDBody("EntryId", "EwsId", bobEwsID, "bob@hermex.test"), "EntryId")
	ewsAlt := mustConvertOK(t, ts, convertIDBody("EwsId", "EntryId", entryAlt.ID, "bob@hermex.test"), "EwsId")
	wantEq(t, "delegate round-trip EwsId", ewsAlt.ID, bobEwsID)
	_, itemBody := soapPost(t, ts, getItemReq(ewsAlt.ID), true)
	wantContains(t, "delegate GetItem after ConvertId", itemBody, "Delegate Convert")
}

// TestConvertIdPublicFolder supports AlternatePublicFolderId and
// AlternatePublicFolderItemId cross-format conversions with ACL checks.
func TestConvertIdPublicFolder(t *testing.T) {
	ts, pub := seedPublicFolder(t, "SharedNotices", mapi.RightsReviewer, "From: a@hermex.test\r\nSubject: Public Notice\r\n\r\nnotice\r\n")
	st, err := pub.OpenForDomain("hermex.test")
	if err != nil {
		t.Fatal(err)
	}
	pubFID, ok, err := st.FolderByName(nil, "SharedNotices")
	if err != nil || !ok {
		mustCloseStore(t, st)
		t.Fatalf("FolderByName: ok=%v err=%v", ok, err)
	}
	noAccessFID, err := st.CreateFolder(nil, "Restricted")
	mustCloseStore(t, st)
	if err != nil {
		t.Fatal(err)
	}

	pubEwsFolder := oxews.EncodeFolderIDFor(pubFID, publicMailboxToken)
	resp, itemList := soapPost(t, ts, findItemByFolderID(pubEwsFolder), true)
	wantEq(t, "FindItem public folder HTTP", resp.StatusCode, http.StatusOK)
	m := itemIDRE.FindStringSubmatch(itemList)
	if len(m) < 2 {
		t.Fatalf("public FindItem returned no ItemId:\n%s", itemList)
	}
	pubEwsItem := m[1]

	fldEntry := mustConvertOK(t, ts, convertPublicFolderBody("HexEntryId", "EwsId", pubEwsFolder), "HexEntryId")
	fldBack := mustConvertOK(t, ts, convertPublicFolderBody("EwsId", "HexEntryId", fldEntry.FolderID), "EwsId")
	wantEq(t, "public folder round-trip", fldBack.FolderID, pubEwsFolder)

	itemEntry := mustConvertOK(t, ts, convertPublicItemBody("EntryId", "EwsId", pubEwsFolder, pubEwsItem), "EntryId")
	itemBack := mustConvertOK(t, ts, convertPublicItemBody("EwsId", "EntryId", itemEntry.FolderID, itemEntry.ItemID), "EwsId")
	wantEq(t, "public folder item FolderId round-trip", itemBack.FolderID, pubEwsFolder)
	wantEq(t, "public folder item ItemId round-trip", itemBack.ItemID, pubEwsItem)

	restrictedEws := oxews.EncodeFolderIDFor(noAccessFID, publicMailboxToken)
	mustConvertErr(t, ts, convertPublicFolderBody("EntryId", "EwsId", restrictedEws), "ErrorAccessDenied")
}

// TestConvertIdMultiple proves a batch returns one response message per source
// id in order: a same-format echo, a cross-format conversion, and a malformed id.
func TestConvertIdMultiple(t *testing.T) {
	ts, _ := seededEWS(t)
	folderID := oxews.EncodeFolderID(int64(mapi.PrivateFIDInbox))
	body := `<ConvertId xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" DestinationFormat="HexEntryId">` +
		`<SourceIds>` +
		`<t:AlternateId Format="HexEntryId" Id="ABCD" Mailbox="` + testUser + `"/>` +
		`<t:AlternateId Format="EwsId" Id="` + folderID + `" Mailbox="` + testUser + `"/>` +
		`<t:AlternateId Format="EwsId" Id="not-base64!" Mailbox="` + testUser + `"/>` +
		`</SourceIds></ConvertId>`
	httpResp, resp := soapPost(t, ts, wrapRequest(body), true)
	wantEq(t, "ConvertId batch status", httpResp.StatusCode, http.StatusOK)
	p := mustParseConvertID(t, resp)
	if len(p.Msgs) != 3 {
		t.Fatalf("got %d response messages, want 3\n%s", len(p.Msgs), resp)
	}
	wantEq(t, "first id code", p.Msgs[0].Code, "NoError")
	wantEq(t, "first id echo", p.Msgs[0].Alt.ID, "ABCD")
	wantEq(t, "second id code", p.Msgs[1].Code, "NoError")
	wantEq(t, "second id format", p.Msgs[1].Alt.Format, "HexEntryId")
	wantEq(t, "third id code", p.Msgs[2].Code, "ErrorInvalidIdMalformed")
}
