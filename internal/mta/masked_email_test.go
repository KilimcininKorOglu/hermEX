package mta

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/smtp"
)

type maskedMTADir struct {
	directory.StaticAccounts
	states   map[string]string
	catchAll string
	stateErr error
	recorded []string
}

func (m *maskedMTADir) ResolveCatchAll(string) (string, bool) {
	if m.catchAll == "" {
		return "", false
	}
	return m.catchAll, true
}

func (m *maskedMTADir) MaskedEmailState(addr string) (string, bool, error) {
	if m.stateErr != nil {
		return "", false, m.stateErr
	}
	st, ok := m.states[strings.ToLower(strings.TrimSpace(addr))]
	return st, ok, nil
}

func (m *maskedMTADir) RecordMaskedEmailMessage(addr string, _ int64) error {
	if st, ok := m.states[strings.ToLower(strings.TrimSpace(addr))]; ok && (st == directory.MaskedEmailStatePending || st == directory.MaskedEmailStateEnabled) {
		m.recorded = append(m.recorded, strings.ToLower(strings.TrimSpace(addr)))
		m.states[strings.ToLower(strings.TrimSpace(addr))] = directory.MaskedEmailStateEnabled
	}
	return nil
}

func TestMaskedEmailMTARejectsMutedAndDeletedBeforeCatchAll(t *testing.T) {
	catchDir := t.TempDir()
	inboxDir := t.TempDir()
	dir := &maskedMTADir{
		StaticAccounts: directory.StaticAccounts{
			"alice@mask.test":    {MailboxPath: inboxDir},
			"active.1@mask.test": {MailboxPath: inboxDir},
			"catchall@mask.test": {MailboxPath: catchDir},
		},
		states: map[string]string{
			"active.1@mask.test":  directory.MaskedEmailStatePending,
			"muted.1@mask.test":   directory.MaskedEmailStateDisabled,
			"deleted.1@mask.test": directory.MaskedEmailStateDeleted,
		},
		catchAll: catchDir,
	}
	assertPermReject(t, dir, "muted.1@mask.test")
	assertPermReject(t, dir, "deleted.1@mask.test")

	sess := &session{accounts: dir, from: "ext@sender.example"}
	if err := sess.Rcpt("active.1@mask.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("active masked Rcpt failed: %v", err)
	}
	if err := sess.Rcpt("unknown@mask.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("catch-all unknown Rcpt failed: %v", err)
	}
	dir.stateErr = errors.New("db down")
	var tempErr *smtp.TempError
	if err := sess.Rcpt("muted.1@mask.test", smtp.RcptParams{}); !errors.As(err, &tempErr) {
		t.Fatalf("DB failure err = %v, want *smtp.TempError", err)
	}
	dir.stateErr = nil
	if _, err := Deliver(dir, "ext@sender.example", []string{"active.1@mask.test"}, []byte("From: ext@sender.example\r\nTo: active.1@mask.test\r\nSubject: Hi\r\n\r\nBody\r\n"), time.Now()); err != nil {
		t.Fatalf("Deliver to active masked email: %v", err)
	}
	if len(dir.recorded) != 1 || dir.recorded[0] != "active.1@mask.test" {
		t.Fatalf("recorded deliveries = %v, want [active.1@mask.test]", dir.recorded)
	}
}

func assertPermReject(t *testing.T, dir *maskedMTADir, addr string) {
	t.Helper()
	sess := &session{accounts: dir, from: "ext@sender.example"}
	err := sess.Rcpt(addr, smtp.RcptParams{})
	var perm *smtp.PermError
	if !errors.As(err, &perm) || !strings.Contains(perm.Message, "5.1.1") {
		t.Fatalf("Rcpt(%s) = %v, want PermError 5.1.1", addr, err)
	}
}
