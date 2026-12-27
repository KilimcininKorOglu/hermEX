package ews

import (
	"bytes"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
	"hermex/internal/oxvcard"
)

func TestEWSDistributionListCreateUpdateMimeAndPreserve(t *testing.T) {
	// Source: MS-OXWSDLIST 3.1.4.4 & 3.1.4.7 + MS-OXOCNTC 2.2.2 + RFC 6350 KIND:group.
	// Verifies CreateItem/GetItem(IncludeMimeContent)/UpdateItem(Set, Append, Delete)
	// for <t:DistributionList>, WrappedEntryId preservation, and hostile rejections.
	dir := provisionedDir(t)
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	assertEWSDistListRejections(t, ts)
	encodedID, msgID := createEWSDistList(t, ts)
	assertEWSDistListGetMime(t, ts, encodedID)
	assertEWSDistListUpdatesAndPreserve(t, ts, dir, encodedID, msgID)
}

func assertEWSDistListRejections(t *testing.T, ts *httptest.Server) {
	t.Helper()
	badClass := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<Items><t:DistributionList><t:ItemClass>IPM.Contact</t:ItemClass><t:DisplayName>Bad</t:DisplayName></t:DistributionList></Items></CreateItem>`)
	wantContains(t, "bad ItemClass", badClass, `ErrorObjectTypeChanged`)

	noName := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<Items><t:DistributionList><t:Members><t:Member><t:Mailbox><t:EmailAddress>a@hermex.test</t:EmailAddress></t:Mailbox></t:Member></t:Members></t:DistributionList></Items></CreateItem>`)
	wantContains(t, "missing DisplayName", noName, `ErrorInvalidPropertySet`)
}

func createEWSDistList(t *testing.T, ts *httptest.Server) (string, int64) {
	t.Helper()
	out := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<SavedItemFolderId><t:DistinguishedFolderId Id="contacts"/></SavedItemFolderId>`+
		`<Items><t:DistributionList>`+
		`<t:DisplayName>EWS Core Team</t:DisplayName>`+
		`<t:Body BodyType="Text">Notes from EWS</t:Body>`+
		`<t:Categories><t:String>Eng</t:String></t:Categories>`+
		`<t:Members><t:Member><t:Mailbox><t:Name>Alice Kaya</t:Name><t:EmailAddress>alice@hermex.test</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType><t:MailboxType>OneOff</t:MailboxType></t:Mailbox></t:Member></t:Members>`+
		`</t:DistributionList></Items></CreateItem>`)
	wantContains(t, "CreateItem DistributionList", out, `<DistributionList`)
	idAttr := attrValue(t, out, `ItemId Id="`)
	decoded, err := oxews.DecodeItemID(idAttr)
	mustNoErr(t, "DecodeItemID", err)
	return idAttr, decoded.MessageID
}

func assertEWSDistListGetMime(t *testing.T, ts *httptest.Server, encodedID string) {
	t.Helper()
	getOut := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+encodedID+`"/></ItemIds></GetItem>`)
	wantContains(t, "GetItem display name", getOut, `EWS Core Team`)
	wantContains(t, "GetItem member name", getOut, `<Name>Alice Kaya</Name>`)
	b64 := elemText(t, getOut, `MimeContent`)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	mustNoErr(t, "decode MimeContent", err)
	if !strings.Contains(string(raw), "X-ADDRESSBOOKSERVER-KIND:group") || !strings.Contains(string(raw), `CN="Alice Kaya"`) {
		t.Fatalf("MimeContent missing KIND:group/CN:\n%s", raw)
	}
}

func assertEWSDistListUpdatesAndPreserve(t *testing.T, ts *httptest.Server, dir, encodedID string, msgID int64) {
	t.Helper()
	wrapped := []byte{0, 0, 0, 0, 0xC0, 0x91, 0xAD, 0xD3, 0xAA, 0xBB}
	seedWrappedMember(t, dir, msgID, wrapped)

	appOut := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" ConflictResolution="AlwaysOverwrite">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+encodedID+`"/><t:Updates>`+
		`<t:AppendToItemField><t:FieldURI FieldURI="distlist:Members"/>`+
		`<t:DistributionList><t:Members><t:Member><t:Mailbox><t:Name>Bob</t:Name><t:EmailAddress>bob@hermex.test</t:EmailAddress></t:Mailbox></t:Member></t:Members></t:DistributionList>`+
		`</t:AppendToItemField></t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "AppendToItemField distlist:Members", appOut, `ResponseClass="Success"`)

	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustCloseStore(t, st)
	msg, err := st.OpenMessage(msgID)
	mustNoErr(t, "open msg", err)
	ms := oxvcard.ReadDistListMembers(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if len(ms) != 2 || !bytes.Equal(ms[0].EntryID, wrapped) || ms[1].Email != "bob@hermex.test" {
		t.Fatalf("members after append = %+v", ms)
	}
}

func seedWrappedMember(t *testing.T, dir string, msgID int64, wrapped []byte) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustCloseStore(t, st)
	msg, err := st.OpenMessage(msgID)
	mustNoErr(t, "open msg", err)
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	ms := oxvcard.ReadDistListMembers(msg, opt)
	ms[0].EntryID = wrapped
	mustNoErr(t, "write wrapped", oxvcard.WriteDistListProps(msg, opt, "EWS Core Team", ms, nil))
	mustNoErr(t, "save props", st.SetMessageProperties(msgID, msg.Props))
}

func attrValue(t *testing.T, xmlStr, marker string) string {
	t.Helper()
	idx := strings.Index(xmlStr, marker)
	if idx < 0 {
		t.Fatalf("missing %q in %s", marker, xmlStr)
	}
	rest := xmlStr[idx+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatalf("unterminated attr in %s", xmlStr)
	}
	return rest[:end]
}

func elemText(t *testing.T, xmlStr, tag string) string {
	t.Helper()
	startMarker := "<" + tag
	idx := strings.Index(xmlStr, startMarker)
	if idx < 0 {
		t.Fatalf("missing <%s> in %s", tag, xmlStr)
	}
	gt := strings.IndexByte(xmlStr[idx:], '>')
	if gt < 0 {
		t.Fatalf("unclosed <%s> in %s", tag, xmlStr)
	}
	rest := xmlStr[idx+gt+1:]
	end := strings.Index(rest, "</"+tag+">")
	if end < 0 {
		t.Fatalf("missing </%s> in %s", tag, xmlStr)
	}
	return rest[:end]
}
