package mta

import (
	"bytes"
	"path/filepath"
	"strings"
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
		mustClose(t, st)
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
		mustClose(t, st)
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
	t.Cleanup(func() { mustClose(t, st2) })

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

type plusToggledAccounts struct {
	directory.StaticAccounts
	plusEnabled bool
}

func (p plusToggledAccounts) Resolve(address string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(address))
	if acc, ok := p.StaticAccounts[norm]; ok {
		return acc.MailboxPath, true
	}
	if !p.plusEnabled {
		return "", false
	}
	return p.StaticAccounts.Resolve(address)
}

func TestSubaddressDeliveryDisabledRejects(t *testing.T) {
	aliceMbox := filepath.Join(t.TempDir(), "alice")
	staticAccs := directory.StaticAccounts{
		"alice@local": {Password: "pw", MailboxPath: aliceMbox},
	}

	// When plus addressing is disabled, user+tag@local is not resolved and refused.
	disabledAccs := plusToggledAccounts{StaticAccounts: staticAccs, plusEnabled: false}
	sDisabled := &session{accounts: disabledAccs}
	mustNoErr(t, "MAIL FROM", sDisabled.Mail("sender@remote", smtp.MailParams{}))
	errDisabled := sDisabled.Rcpt("alice+shopping@local", smtp.RcptParams{})
	if errDisabled == nil {
		t.Fatal("RCPT to alice+shopping@local succeeded when plus addressing is disabled; want refusal")
	}

	// When plus addressing is enabled, user+tag@local resolves and is accepted.
	enabledAccs := plusToggledAccounts{StaticAccounts: staticAccs, plusEnabled: true}
	sEnabled := &session{accounts: enabledAccs}
	mustNoErr(t, "MAIL FROM", sEnabled.Mail("sender@remote", smtp.MailParams{}))
	mustNoErr(t, "RCPT", sEnabled.Rcpt("alice+shopping@local", smtp.RcptParams{}))
}
