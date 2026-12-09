package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func openSeededMailboxDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSendAndRelayRecordsSenderAutocomplete(t *testing.T) {
	senderBox, rcptBox := openSeededMailboxDir(t), openSeededMailboxDir(t)
	accounts := directory.StaticAccounts{
		"alice@hermex.test": {Password: "p", MailboxPath: senderBox},
		"bob@hermex.test":   {Password: "p", MailboxPath: rcptBox},
	}
	raw := []byte("From: alice@hermex.test\r\nTo: Bob Example <bob@hermex.test>\r\nSubject: Hi\r\nMessage-ID: <ac1@hermex.test>\r\n\r\nhello\r\n")
	if unres, keep, err := SendAndRelay(accounts, nil, "alice@hermex.test", []string{"bob@hermex.test"}, raw, time.Now()); err != nil || !keep || len(unres) != 0 {
		t.Fatalf("SendAndRelay = (%v, %v, %v)", unres, keep, err)
	}
	st, err := objectstore.OpenExisting(senderBox)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := st.GetAutocomplete()
	if cErr := st.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	if err != nil || len(entries) != 1 || entries[0].Email != "bob@hermex.test" || entries[0].DisplayName != "Bob Example" {
		t.Fatalf("GetAutocomplete = (%+v, %v)", entries, err)
	}
}
