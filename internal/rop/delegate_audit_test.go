package rop

import (
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type auditROPAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditROPAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func TestDelegateAudit(t *testing.T) {
	ownerDir := provisionedDir(t)
	bossDir := provisionedDir(t)
	deniedDir := provisionedDir(t)
	setDelegateList(t, bossDir, []string{"delegate@hermex.test"})
	bst, err := objectstore.Open(bossDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := bst.SetSendOnBehalf([]string{"delegate@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, bst)

	accs := &auditROPAccounts{
		StaticAccounts: directory.StaticAccounts{
			"delegate@hermex.test": {MailboxPath: ownerDir},
			"boss@hermex.test":     {MailboxPath: bossDir},
			"stranger@hermex.test": {MailboxPath: deniedDir},
		},
	}
	sess := NewSession(ownerDir, accs, "delegate@hermex.test")
	defer sess.Close()

	// Delegate logon success.
	dispatchOK(t, sess, delegateLogonRequest(0, 0x01, userDNFor("boss@hermex.test")), ropLogon, "DelegateLogon", 0xFFFFFFFF)
	// Undesignated logon denied.
	resp := dispatchOn(sess, delegateLogonRequest(0, 0x01, userDNFor("stranger@hermex.test")), 0xFFFFFFFF)
	if len(resp) == 0 {
		t.Fatal("expected ROP denial response")
	}

	// SendOnBehalf / denied ownerSubmitIdentity.
	repr, snd := sess.ownerSubmitIdentity(mapi.PropertyValues{
		{Tag: mapi.PrSentRepresentingSmtpAddress, Value: "boss@hermex.test"},
	})
	if repr != "boss@hermex.test" || snd != "delegate@hermex.test" {
		t.Fatalf("unexpected on-behalf identity: %s / %s", repr, snd)
	}
	r2, s2 := sess.ownerSubmitIdentity(mapi.PropertyValues{
		{Tag: mapi.PrSentRepresentingSmtpAddress, Value: "stranger@hermex.test"},
	})
	if r2 != "delegate@hermex.test" || s2 != "delegate@hermex.test" {
		t.Fatalf("expected fallback to caller on denial: %s / %s", r2, s2)
	}

	assertROPAudit(t, accs.events, "mailbox.delegate_open", directory.AuditOutcomeSuccess, "boss@hermex.test")
	assertROPAudit(t, accs.events, "mailbox.delegate_open", directory.AuditOutcomeDenied, "stranger@hermex.test")
	assertROPAudit(t, accs.events, "mailbox.send_on_behalf", directory.AuditOutcomeSuccess, "boss@hermex.test")
	assertROPAudit(t, accs.events, "mailbox.send_as", directory.AuditOutcomeDenied, "stranger@hermex.test")
}

func assertROPAudit(t *testing.T, events []directory.AuditEvent, action, outcome, target string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceMAPI && ev.Action == action && ev.Outcome == outcome && ev.Target == target {
			return
		}
	}
	t.Fatalf("missing ROP audit (%s, %s, %s) in %+v", action, outcome, target, events)
}
