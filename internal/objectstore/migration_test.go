package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func TestEnsureMigrationFolderAndRejections(t *testing.T) {
	st := openSeededStore(t)

	for _, invalid := range [][]string{nil, {}, {""}, {"."}, {".."}, {"A", ".."}} {
		if _, err := st.EnsureMigrationFolder(invalid, "", ""); err == nil {
			t.Errorf("EnsureMigrationFolder(%v) succeeded, want error", invalid)
		}
	}

	inboxID, err := st.EnsureMigrationFolder([]string{"Inbox"}, "", "")
	mustNoErr(t, "inbox mapping", err)
	wantEq(t, "inbox fid", inboxID, int64(mapi.PrivateFIDInbox))

	sentID, err := st.EnsureMigrationFolder([]string{"CustomSent"}, `\Sent`, "")
	mustNoErr(t, "special-use sent", err)
	wantEq(t, "sent fid", sentID, int64(mapi.PrivateFIDSentItems))

	archID, err := st.EnsureMigrationFolder([]string{"Archive"}, "", "")
	mustNoErr(t, "archive mapping", err)
	wantEq(t, "archive fid", archID, int64(mapi.PrivateFIDArchive))

	nestedID, err := st.EnsureMigrationFolder([]string{"Projects", "2026"}, "", mapi.ContainerClassNote)
	mustNoErr(t, "nested mail folder", err)
	againID, err := st.EnsureMigrationFolder([]string{"Projects", "2026"}, "", mapi.ContainerClassNote)
	mustNoErr(t, "nested idempotent", err)
	wantEq(t, "same nested fid", againID, nestedID)

	isMail, err := st.IsMailFolder(nestedID)
	mustNoErr(t, "nested IsMailFolder", err)
	wantEq(t, "nested is mail", isMail, true)

	calMail, err := st.IsMailFolder(int64(mapi.PrivateFIDCalendar))
	mustNoErr(t, "calendar IsMailFolder", err)
	wantEq(t, "calendar is not mail", calMail, false)
}

func TestFolderDedupKeysAndImportMAPIMessage(t *testing.T) {
	st := openSeededStore(t)

	rawMail := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Migrated\r\nMessage-ID: <Mig-One@Hermex.Test>\r\n\r\nBody\r\n")
	msg, err := oxcmail.Import(rawMail, st.ExportOptions())
	mustNoErr(t, "import mail", err)

	eid, err := st.ImportMAPIMessage(int64(mapi.PrivateFIDInbox), msg, time.Unix(1700000000, 0), FlagSeen|FlagFlagged)
	mustNoErr(t, "ImportMAPIMessage mail", err)
	if eid <= 0 {
		t.Fatalf("eid = %d, want > 0", eid)
	}

	uid, ok, err := st.MessageUIDByID(int64(mapi.PrivateFIDInbox), eid)
	mustNoErr(t, "MessageUIDByID", err)
	wantEq(t, "indexed mail found", ok, true)
	rawServed, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), uid)
	mustNoErr(t, "GetMessageRaw", err)
	if len(rawServed) == 0 {
		t.Fatal("empty raw served bytes")
	}

	keys, err := st.FolderDedupKeys(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "FolderDedupKeys", err)
	wantEq(t, "normalized message-id key present", keys["msgid:mig-one@hermex.test"], true)

	// PIM item must store cleanly without creating IMAP index rows.
	contact := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
			{Tag: mapi.PrSubject, Value: "Jane Doe"},
			{Tag: mapi.PrDisplayName, Value: "Jane Doe"},
		},
	}
	ceid, err := st.ImportMAPIMessage(int64(mapi.PrivateFIDContacts), contact, time.Unix(1700000000, 0), 0)
	mustNoErr(t, "ImportMAPIMessage contact", err)
	_, cok, merr := st.MessageUIDByID(int64(mapi.PrivateFIDContacts), ceid)
	mustNoErr(t, "MessageUIDByID contacts", merr)
	if cok {
		t.Fatal("PIM contact should not be indexed in imapindex")
	}
	pimKeys, err := st.FolderDedupKeys(int64(mapi.PrivateFIDContacts))
	mustNoErr(t, "FolderDedupKeys contacts", err)
	wantEq(t, "PIM contact dedup key present", pimKeys["pim:ipm.contact|Jane Doe|Jane Doe"], true)
	mailDirs, err := st.MailFolderIDs()
	mustNoErr(t, "MailFolderIDs", err)
	for _, fp := range mailDirs {
		if fp.ID == int64(mapi.PrivateFIDContacts) {
			t.Fatalf("MailFolderIDs included Contacts folder: %+v", fp)
		}
	}
}
