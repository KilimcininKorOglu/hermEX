package mta

import (
	"bytes"
	"path/filepath"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

func TestSubaddressDeliveryHeadersAndFolder(t *testing.T) {
	aliceMbox := filepath.Join(t.TempDir(), "alice")
	accounts := directory.StaticAccounts{
		"alice@local": {Password: "pw", MailboxPath: aliceMbox},
	}

	s := &session{accounts: accounts}
	mustNoErr(t, "MAIL FROM", s.Mail("sender@remote", smtp.MailParams{}))
	mustNoErr(t, "RCPT", s.Rcpt("alice+shopping@local", smtp.RcptParams{}))
	mustNoErr(t, "DATA", s.Data(bytes.NewReader([]byte("Subject: Order Update\r\n\r\nYour item has shipped.\r\n"))))

	// Verify the message landed in INBOX.
	msgs := inboxMessages(t, aliceMbox)
	wantEq(t, "inbox message count", len(msgs), 1)

	raw := inboxRaw(t, aliceMbox, 1)

	// Verify Delivered-To header is present with tagged address.
	if !bytes.Contains(raw, []byte("Delivered-To: alice+shopping@local\r\n")) {
		t.Errorf("delivered message does not have Delivered-To: alice+shopping@local:\n%s", raw)
	}

	// Verify X-Original-To header is present with tagged address.
	if !bytes.Contains(raw, []byte("X-Original-To: alice+shopping@local\r\n")) {
		t.Errorf("delivered message does not have X-Original-To: alice+shopping@local:\n%s", raw)
	}
}

func TestSubaddressDeliveryRuleRouting(t *testing.T) {
	aliceMbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}

	targetFolder, err := st.CreateFolder(nil, "Shopping")
	if err != nil {
		st.Close()
		t.Fatal(err)
	}

	rule := objectstore.Rule{
		FolderID:  int64(mapi.PrivateFIDInbox),
		Name:      "ShoppingFilter",
		State:     mapi.RuleStateEnabled,
		Condition: objectstore.RuleHeaderContains("X-Original-To: alice+shopping@local"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMoveAction(targetFolder)}},
	}
	if _, err := st.AddRule(rule); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	accounts := directory.StaticAccounts{
		"alice@local": {Password: "pw", MailboxPath: aliceMbox},
	}

	s := &session{accounts: accounts}
	mustNoErr(t, "MAIL FROM", s.Mail("sender@remote", smtp.MailParams{}))
	mustNoErr(t, "RCPT", s.Rcpt("alice+shopping@local", smtp.RcptParams{}))
	mustNoErr(t, "DATA", s.Data(bytes.NewReader([]byte("Subject: Promo\r\n\r\nSave 20%.\r\n"))))

	// Reopen store and check messages in target folder.
	st2, err := objectstore.Open(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	movedMsgs, err := st2.ListMessages(targetFolder)
	if err != nil {
		t.Fatal(err)
	}
	wantEq(t, "messages moved to Shopping folder by rule", len(movedMsgs), 1)

	inboxMsgs, err := st2.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	wantEq(t, "inbox messages after move", len(inboxMsgs), 0)
}
