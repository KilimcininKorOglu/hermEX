package ews

import (
	"encoding/base64"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxtask"
	"hermex/internal/oxvcard"
	"hermex/internal/relay"
)

func seedMimeItems(t *testing.T, dir string) (mailID, calID, conID, taskID, embParentID string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustCloseStore(t, st)

	rawMail := []byte("From: bob@example.org\r\nTo: alice@hermex.test\r\nSubject: Plain Test\r\nMessage-ID: <plain@example.org>\r\n\r\nHello plain body.\r\n")
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), rawMail, time.Now(), 0)
	mustNoErr(t, "seed mail", err)

	ics := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\nUID:cal-mime-1@hermex.test\r\nDTSTAMP:20260501T080000Z\r\nDTSTART:20260510T090000Z\r\nDTEND:20260510T100000Z\r\nSUMMARY:MIME Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
	calMsg, err := oxcical.Import(ics, oxcical.Options{Resolver: st.GetNamedPropIDs})
	mustNoErr(t, "import ical", err)
	cID, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), calMsg)
	mustNoErr(t, "create calendar", err)

	vcf := []byte("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:vc-mime-1\r\nFN:Alan Turing\r\nN:Turing;Alan;;;\r\nEMAIL:alan@example.org\r\nEND:VCARD\r\n")
	conMsg, err := oxvcard.Import(vcf, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	mustNoErr(t, "import vcard", err)
	kID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), conMsg)
	mustNoErr(t, "create contact", err)

	tk := oxtask.New()
	tk.Subject = "Task MIME Export"
	tkProps, err := oxtask.ToProps(tk, st.GetNamedPropIDs)
	mustNoErr(t, "task props", err)
	tID, err := st.CreateMessage(int64(mapi.PrivateFIDTasks), &oxcmail.Message{Props: tkProps})
	mustNoErr(t, "create task", err)

	embBytes := []byte("From: inner@example.org\r\nSubject: Nested EML\r\n\r\nNested body.\r\n")
	outerRaw := []byte("From: sender@example.org\r\nTo: alice@hermex.test\r\nSubject: Outer With Nested\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nOuter text.\r\n--b1\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=nested.eml\r\n\r\n" + string(embBytes) + "--b1--\r\n")
	oi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), outerRaw, time.Now(), 0)
	mustNoErr(t, "seed outer mail", err)

	return oxewsEncode(int64(mapi.PrivateFIDInbox), mi.ID, mi.UID),
		oxewsEncode(int64(mapi.PrivateFIDCalendar), cID, 0),
		oxewsEncode(int64(mapi.PrivateFIDContacts), kID, 0),
		oxewsEncode(int64(mapi.PrivateFIDTasks), tID, 0),
		oxewsEncode(int64(mapi.PrivateFIDInbox), oi.ID, oi.UID)
}

func oxewsEncode(fid, mid int64, uid uint32) string {
	return oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: mid, UID: uid})
}

func TestMimeContentGetItemAcrossTypesAndEmbeddedAttachment(t *testing.T) {
	dir := provisionedDir(t)
	mailID, calID, conID, taskID, embParentID := seedMimeItems(t, dir)
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	for _, tc := range []struct{ label, id, wantDecoded string }{
		{"Message", mailID, "Hello plain body."},
		{"CalendarItem", calID, "BEGIN:VCALENDAR"},
		{"Contact", conID, "BEGIN:VCARD"},
		{"Task", taskID, "Task MIME Export"},
	} {
		out := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
			`<ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></ItemShape>`+
			`<ItemIds><t:ItemId Id="`+tc.id+`"/></ItemIds></GetItem>`)
		b64 := extractTag(t, out, "MimeContent")
		decoded, err := base64.StdEncoding.DecodeString(b64)
		mustNoErr(t, "decode MimeContent "+tc.label, err)
		wantContains(t, "MimeContent "+tc.label, string(decoded), tc.wantDecoded)
	}

	parentOut := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+embParentID+`"/></ItemIds></GetItem>`)
	afterAtt, attOK := cutAfter(parentOut, `ItemAttachment><AttachmentId Id="`)
	if !attOK {
		t.Fatalf("missing ItemAttachment AttachmentId: %s", parentOut)
	}
	attID, quoteOK := cutBefore(afterAtt, `"`)
	if !quoteOK {
		t.Fatalf("unterminated AttachmentId: %s", parentOut)
	}

	attOut := soapOK(t, ts, `<GetAttachment xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<AttachmentShape><t:IncludeMimeContent>true</t:IncludeMimeContent></AttachmentShape>`+
		`<AttachmentIds><t:AttachmentId Id="`+attID+`"/></AttachmentIds></GetAttachment>`)
	attB64 := extractTag(t, attOut, "MimeContent")
	attDecoded, err := base64.StdEncoding.DecodeString(attB64)
	mustNoErr(t, "decode ItemAttachment MimeContent", err)
	wantContains(t, "nested item MIME", string(attDecoded), "Nested body.")
}

func sampleSMIMESignedRaw() []byte {
	return []byte("From: alice@hermex.test\r\n" +
		"To: carol@external.test\r\n" +
		"Bcc: secret-blind@external.test\r\n" +
		"Subject: Signed Dispatch\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"smime-b\"\r\n" +
		"\r\n" +
		"--smime-b\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"Untouched signed payload.\r\n" +
		"--smime-b\r\n" +
		"Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\r\n" +
		"U0lHTkFUVVJF\r\n" +
		"--smime-b--\r\n")
}

func TestMimeContentSMIMESaveInboxAndSendPreservesSignature(t *testing.T) {
	dir := provisionedDir(t)
	sp, err := relay.Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	mustNoErr(t, "open relay spool", err)
	defer closeCloser(t, "relay spool", sp)

	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.Spool = sp
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rawSMIME := sampleSMIMESignedRaw()
	b64SMIME := base64.StdEncoding.EncodeToString(rawSMIME)

	saveInbox := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></SavedItemFolderId>`+
		`<Items><t:Message><t:MimeContent>`+b64SMIME+`</t:MimeContent><t:IsRead>false</t:IsRead></t:Message></Items></CreateItem>`)
	inboxMsgID := firstItemID(saveInbox)

	gotInbox := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+inboxMsgID+`"/></ItemIds></GetItem>`)
	decodedSaved, err := base64.StdEncoding.DecodeString(extractTag(t, gotInbox, "MimeContent"))
	mustNoErr(t, "decode saved SMIME", err)
	wantEq(t, "verbatim PrSmimeOriginal roundtrip", string(decodedSaved), string(rawSMIME))

	sendOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SendAndSaveCopy">`+
		`<Items><t:Message><t:MimeContent>`+b64SMIME+`</t:MimeContent></t:Message></Items></CreateItem>`)
	sentMsgID := firstItemID(sendOut)
	if sentMsgID == "" {
		t.Fatalf("missing sent copy ItemId: %s", sendOut)
	}

	due, err := sp.Claim(time.Now().Add(time.Minute), 10)
	mustNoErr(t, "spool claim", err)
	wantEq(t, "spooled message count", len(due), 2)
	for _, msg := range due {
		wantNotContains(t, "Bcc stripped on wire", string(msg.Body), "secret-blind@external.test")
		wantContains(t, "S/MIME body intact on wire", string(msg.Body), "Untouched signed payload.\r\n--smime-b\r\nContent-Type: application/pkcs7-signature")
	}
}

func TestMimeContentCalendarContactDraftAndTaskCompliance(t *testing.T) {
	ts := newTestServer(t)

	ical := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\nUID:ical-create-1\r\nDTSTAMP:20260601T080000Z\r\nDTSTART:20260610T100000Z\r\nDTEND:20260610T110000Z\r\nSUMMARY:Imported Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	calOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" SendMeetingInvitations="SendToNone">`+
		`<Items><t:CalendarItem><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte(ical))+`</t:MimeContent></t:CalendarItem></Items></CreateItem>`)
	calID := firstItemID(calOut)

	icalUpd := strings.ReplaceAll(ical, "Imported Event", "Updated Imported Event")
	soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" SendMeetingInvitationsOrCancellations="SendToNone">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+calID+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="item:MimeContent"/><t:CalendarItem><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte(icalUpd))+`</t:MimeContent></t:CalendarItem></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	gotCal := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+calID+`"/></ItemIds></GetItem>`)
	wantContains(t, "updated iCal subject", gotCal, "Updated Imported Event")

	vcf := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:vcard-1\r\nFN:Linus Torvalds\r\nN:Torvalds;Linus;;;\r\nEMAIL:linus@example.org\r\nEND:VCARD\r\n"
	conOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<Items><t:Contact><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte(vcf))+`</t:MimeContent><t:JobTitle>Maintainer</t:JobTitle></t:Contact></Items></CreateItem>`)
	conID := firstItemID(conOut)
	gotCon := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+conID+`"/></ItemIds></GetItem>`)
	wantContains(t, "vCard DisplayName", gotCon, "Linus Torvalds")
	wantContains(t, "XML overlay JobTitle", gotCon, "Maintainer")

	vcfUpd := strings.ReplaceAll(vcf, "Linus Torvalds", "Linus B. Torvalds")
	soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemChanges><t:ItemChange><t:ItemId Id="`+conID+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="item:MimeContent"/><t:Contact><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte(vcfUpd))+`</t:MimeContent></t:Contact></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	gotCon2 := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+conID+`"/></ItemIds></GetItem>`)
	wantContains(t, "updated vCard name", gotCon2, "Linus B. Torvalds")

	taskOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><Items><t:Task>`+
		`<t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte("Subject: T\r\n\r\nB"))+"</t:MimeContent></t:Task></Items></CreateItem>")
	wantContains(t, "Task MimeContent refused", taskOut, "ErrorUnsupportedMimeConversion")

	createdTaskID := firstItemID(soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><Items><t:Task><t:Subject>Normal Task</t:Subject></t:Task></Items></CreateItem>`))
	updTaskOut := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemChanges><t:ItemChange><t:ItemId Id="`+createdTaskID+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="item:MimeContent"/><t:Task><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte("Subject: T\r\n\r\nB"))+"</t:MimeContent></t:Task></t:SetItemField>"+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "Task UpdateItem MimeContent refused", updTaskOut, "ErrorUnsupportedMimeConversion")

	draftID := firstItemID(soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<Items><t:Message><t:Subject>Old Draft</t:Subject><t:Body BodyType="Text">Part1</t:Body></t:Message></Items></CreateItem>`))
	updDraft := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemChanges><t:ItemChange><t:ItemId Id="`+draftID+`"/><t:Updates>`+
		`<t:AppendToItemField><t:FieldURI FieldURI="item:Body"/><t:Message><t:Body BodyType="Text"> Part2</t:Body></t:Message></t:AppendToItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	draftID2 := firstItemID(updDraft)
	gotDraft := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+draftID2+`"/></ItemIds></GetItem>`)
	wantContains(t, "draft body appended", gotDraft, "Part1 Part2")

	newDraftRaw := base64.StdEncoding.EncodeToString([]byte("From: alice@hermex.test\r\nTo: carol@external.test\r\nSubject: Replaced Draft\r\n\r\nFresh MIME Body"))
	updDraftMime := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemChanges><t:ItemChange><t:ItemId Id="`+draftID2+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="item:MimeContent"/><t:Message><t:MimeContent>`+newDraftRaw+`</t:MimeContent></t:Message></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	draftID3 := firstItemID(updDraftMime)
	gotDraft2 := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+draftID3+`"/></ItemIds></GetItem>`)
	wantContains(t, "draft replaced by MimeContent", gotDraft2, "Replaced Draft")
}

func TestMimeContentHostileAndInvalidErrors(t *testing.T) {
	dir := provisionedDir(t)
	sp, err := relay.Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	mustNoErr(t, "open relay spool", err)
	defer closeCloser(t, "relay spool", sp)

	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.Spool = sp
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	forged := base64.StdEncoding.EncodeToString([]byte("From: boss@hermex.test\r\nTo: carol@external.test\r\nSubject: Spoof\r\n\r\nBody"))
	spoofOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SendOnly">`+
		`<Items><t:Message><t:MimeContent>`+forged+`</t:MimeContent></t:Message></Items></CreateItem>`)
	wantContains(t, "forged MIME From denied", spoofOut, "ErrorSendAsDenied")

	mismatch := base64.StdEncoding.EncodeToString([]byte("From: bob@hermex.test\r\nTo: carol@external.test\r\nSubject: Mismatch\r\n\r\nBody"))
	mismatchOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SendAndSaveCopy">`+
		`<Items><t:Message><t:MimeContent>`+mismatch+`</t:MimeContent><t:From><t:Mailbox><t:EmailAddress>alice@hermex.test</t:EmailAddress></t:Mailbox></t:From></t:Message></Items></CreateItem>`)
	wantContains(t, "XML/MIME From mismatch denied", mismatchOut, "ErrorSendAsDenied")

	badB64 := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<Items><t:Message><t:MimeContent>!!!not-base64!!!</t:MimeContent></t:Message></Items></CreateItem>`)
	wantContains(t, "invalid base64 rejected", badB64, "ErrorMimeContentInvalidBase64String")

	badMime := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SaveOnly">`+
		`<Items><t:Message><t:MimeContent>`+base64.StdEncoding.EncodeToString([]byte("not a valid rfc5322 message"))+"</t:MimeContent></t:Message></Items></CreateItem>")
	wantContains(t, "malformed MIME rejected", badMime, "ErrorMimeContentConversionFailed")

	sentRaw := base64.StdEncoding.EncodeToString([]byte("From: alice@hermex.test\r\nTo: carol@external.test\r\nSubject: Sent\r\n\r\nHi"))
	sentID := firstItemID(soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" MessageDisposition="SendAndSaveCopy">`+
		`<Items><t:Message><t:MimeContent>`+sentRaw+`</t:MimeContent></t:Message></Items></CreateItem>`))
	updSent := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemChanges><t:ItemChange><t:ItemId Id="`+sentID+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="item:MimeContent"/><t:Message><t:MimeContent>`+sentRaw+`</t:MimeContent></t:Message></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "UpdateItem MimeContent on sent item denied", updSent, "ErrorInvalidPropertyUpdateSentMessage")
}
