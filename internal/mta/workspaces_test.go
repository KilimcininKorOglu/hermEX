package mta

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/smtp"
)

type workspaceAccounts struct {
	directory.StaticAccounts
	copies map[string][]string
	err    error
}

func (w workspaceAccounts) WorkspaceCopyRecipients(address string) ([]string, error) {
	if w.err != nil {
		return nil, w.err
	}
	return w.copies[strings.ToLower(strings.TrimSpace(address))], nil
}

func TestWorkspaceCopyToMembersSubmission(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	alice := filepath.Join(dir, "alice")
	bob := filepath.Join(dir, "bob")
	carol := filepath.Join(dir, "carol")
	accs := workspaceAccounts{
		StaticAccounts: directory.StaticAccounts{
			"acme@ws.test":  {MailboxPath: ws, Shared: true},
			"alice@ws.test": {MailboxPath: alice},
			"bob@ws.test":   {MailboxPath: bob},
			"carol@ws.test": {MailboxPath: carol},
		},
		copies: map[string][]string{
			"acme@ws.test": {"alice@ws.test", "bob@ws.test", "missing@ws.test"},
		},
	}
	unresolved, err := DeliverAndRelay(accs, nil, "alice@ws.test", []string{"acme@ws.test"}, fwdRaw, time.Now())
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("DeliverAndRelay = (%v, %v)", unresolved, err)
	}
	if n := inboxCount(t, ws); n != 1 {
		t.Errorf("workspace inbox = %d, want 1", n)
	}
	if n := inboxCount(t, alice); n != 0 {
		t.Errorf("sender alice inbox = %d, want 0 (sender skipped)", n)
	}
	if n := inboxCount(t, bob); n != 1 {
		t.Errorf("member bob inbox = %d, want 1", n)
	}
	if n := inboxCount(t, carol); n != 0 {
		t.Errorf("non-member carol inbox = %d, want 0", n)
	}
}

func TestWorkspaceCopyToMembersInboundAndDisabled(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	alice := filepath.Join(dir, "alice")
	bob := filepath.Join(dir, "bob")
	accs := workspaceAccounts{
		StaticAccounts: directory.StaticAccounts{
			"acme@ws.test":  {MailboxPath: ws, Shared: true},
			"alice@ws.test": {MailboxPath: alice},
			"bob@ws.test":   {MailboxPath: bob},
		},
		copies: map[string][]string{
			"acme@ws.test": {"alice@ws.test", "bob@ws.test"},
		},
	}
	sess := &session{accounts: accs, from: "alice@ws.test"}
	if err := sess.Rcpt("acme@ws.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt: %v", err)
	}
	if len(sess.targets) != 2 {
		t.Fatalf("targets = %+v, want 2 (workspace + bob)", sess.targets)
	}
	accs.copies = nil
	sessOff := &session{accounts: accs, from: "ext@remote.test"}
	if err := sessOff.Rcpt("acme@ws.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt disabled: %v", err)
	}
	if len(sessOff.targets) != 1 {
		t.Fatalf("targets disabled = %+v, want 1 (workspace only)", sessOff.targets)
	}
}
