package mta

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

type aliasAntiBECDir struct {
	*fakeAntiBECDir
	aliases []directory.DomainAlias
}

func (a *aliasAntiBECDir) ListDomainAliases() ([]directory.DomainAlias, error) {
	return a.aliases, nil
}

func TestInternalDomainsForScopeIncludesActiveDomainAliases(t *testing.T) {
	base := newFakeAntiBECDir(directory.AntiBECActionTag, directory.AntiBECActionQuarantine)
	dir := &aliasAntiBECDir{
		fakeAntiBECDir: base,
		aliases: []directory.DomainAlias{
			{ID: 1, AliasDomain: "alias.acme.com", TargetDomainID: 1, Status: 0},
			{ID: 2, AliasDomain: "paused.acme.com", TargetDomainID: 1, Status: 1},
			{ID: 3, AliasDomain: "alias.other.com", TargetDomainID: 3, Status: 0},
		},
	}
	got, err := internalDomainsForScope(dir, 1, 10)
	if err != nil {
		t.Fatalf("internalDomainsForScope: %v", err)
	}
	if !slices.Contains(got, "alias.acme.com") {
		t.Fatalf("internalDomainsForScope missing active alias domain: %v", got)
	}
	if slices.Contains(got, "paused.acme.com") {
		t.Fatalf("internalDomainsForScope leaked suspended alias domain: %v", got)
	}
	if slices.Contains(got, "alias.other.com") {
		t.Fatalf("internalDomainsForScope leaked foreign org alias domain: %v", got)
	}
}

type aliasMTADir struct {
	directory.StaticAccounts
	idents       map[string][]string
	localDomains map[string]bool
	lists        map[string][]string
}

func (d aliasMTADir) Identities(user string) ([]string, error) {
	return d.idents[user], nil
}

func (d aliasMTADir) IsLocalDomain(domain string) (bool, error) {
	return d.localDomains[domain], nil
}

func (d aliasMTADir) ExpandMList(listAddr, from string) ([]string, directory.MListResult, error) {
	members, ok := d.lists[listAddr]
	if !ok {
		return nil, directory.MListNone, nil
	}
	return members, directory.MListOK, nil
}

func TestSMTPSessionDomainAliasSendAsForgeAndDynamicList(t *testing.T) {
	aliceDir := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	accounts := aliasMTADir{
		StaticAccounts: directory.StaticAccounts{
			"alice@primary.test": {MailboxPath: aliceDir},
			"alice@alias.test":   {MailboxPath: aliceDir},
		},
		idents:       map[string][]string{"alice@primary.test": {"alice@primary.test", "alice@alias.test"}},
		localDomains: map[string]bool{"primary.test": true, "alias.test": true},
		lists:        map[string][]string{"eng@alias.test": {"alice@primary.test"}},
	}
	// Authenticated Send-As with alias identity succeeds; without it fails 550 5.7.1.
	assertSMTPAliasSendAsAndForge(t, accounts)
	assertSMTPAliasDynamicListDelivery(t, accounts, aliceDir)
}

func assertSMTPAliasSendAsAndForge(t *testing.T, accounts aliasMTADir) {
	t.Helper()
	authSess := &session{accounts: accounts, authUser: "alice@primary.test"}
	if err := authSess.Mail("alice@alias.test", smtp.MailParams{}); err != nil {
		t.Fatalf("authorized alias MAIL FROM failed: %v", err)
	}
	denyAccounts := accounts
	denyAccounts.idents = map[string][]string{"alice@primary.test": {"alice@primary.test"}}
	denySess := &session{accounts: denyAccounts, authUser: "alice@primary.test"}
	assertSMTPPermError(t, "disallowed alias Send-As", denySess.Mail("alice@alias.test", smtp.MailParams{}))
	unauth := &session{accounts: accounts}
	assertSMTPPermError(t, "forged unauthenticated @alias.test", unauth.Mail("forged@alias.test", smtp.MailParams{}))
}

func assertSMTPPermError(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded", label)
	}
	if _, ok := errors.AsType[*smtp.PermError](err); !ok {
		t.Fatalf("%s err = %T (%v), want *smtp.PermError", label, err, err)
	}
}

func assertSMTPAliasDynamicListDelivery(t *testing.T, accounts aliasMTADir, aliceDir string) {
	t.Helper()
	dlSess := &session{accounts: accounts}
	if err := dlSess.Mail("sender@external.example", smtp.MailParams{}); err != nil {
		t.Fatalf("external MAIL FROM failed: %v", err)
	}
	if err := dlSess.Rcpt("eng@alias.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("dynamic list alias RCPT failed: %v", err)
	}
	msg := []byte("From: sender@external.example\r\nTo: eng@alias.test\r\nSubject: DynAlias\r\n\r\nHello\r\n")
	if err := dlSess.Data(bytes.NewReader(msg)); err != nil {
		t.Fatalf("dynamic list alias DATA failed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(aliceDir, "objects.sqlite3")); statErr != nil {
		t.Fatalf("expected mailbox store at %s: %v", aliceDir, statErr)
	}
}
