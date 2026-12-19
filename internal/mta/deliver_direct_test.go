package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestDeliverDirectBypassesAntiBECAndFilesInInbox(t *testing.T) {
	mbox := t.TempDir()
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: "x", MailboxPath: mbox},
	}
	raw := []byte("From: \"CEO Spoof\" <ceo@lookalike.example>\r\nTo: alice@hermex.test\r\nSubject: Simulation Test\r\nX-Hermex-Simulation: " + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "\r\n\r\nBody\r\n")
	unres, err := DeliverDirect(accs, "", []string{"alice@hermex.test", "missing@hermex.test"}, raw, time.Now())
	if err != nil {
		t.Fatalf("DeliverDirect: %v", err)
	}
	if len(unres) != 1 || unres[0] != "missing@hermex.test" {
		t.Fatalf("unresolved = %v, want [missing@hermex.test]", unres)
	}
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("inbox msgs = %d, err=%v", len(msgs), err)
	}
}
