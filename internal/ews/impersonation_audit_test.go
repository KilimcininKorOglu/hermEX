package ews

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type auditEWSAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditEWSAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func (a *auditEWSAccounts) DomainScope(domain string) (int64, int64, bool, error) {
	if strings.EqualFold(domain, "hermex.test") {
		return 5, 2, true, nil
	}
	return 0, 0, false, nil
}

func TestImpersonationAudit(t *testing.T) {
	callerDir := provisionedDir(t)
	targetDir := provisionedDir(t)
	mustCloseStore(t, mustOpenStore(t, callerDir))
	mustCloseStore(t, mustOpenStore(t, targetDir))

	accs := &auditEWSAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:                {Password: testPass, MailboxPath: callerDir, Impersonate: true},
			impersonationTargetAddr: {Password: "pw", MailboxPath: targetDir},
			"noimp@hermex.test":     {Password: testPass, MailboxPath: callerDir, Impersonate: false},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	resp, body := soapPost(t, ts, impersonatedEnvelope(impersonationTargetAddr, findInboxChildren()), true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("impersonation status = %d: %s", resp.StatusCode, body)
	}

	reqDenied, err := http.NewRequest(http.MethodPost, ts.URL+"/EWS/Exchange.asmx",
		strings.NewReader(impersonatedEnvelope(impersonationTargetAddr, findInboxChildren())))
	if err != nil {
		t.Fatal(err)
	}
	reqDenied.SetBasicAuth("noimp@hermex.test", testPass)
	deniedResp, dErr := http.DefaultClient.Do(reqDenied)
	if dErr != nil {
		t.Fatal(dErr)
	}
	if err := deniedResp.Body.Close(); err != nil {
		t.Fatal(err)
	}

	assertEWSAudit(t, accs.events, testUser, directory.AuditOutcomeSuccess, impersonationTargetAddr)
	assertEWSAudit(t, accs.events, "noimp@hermex.test", directory.AuditOutcomeDenied, impersonationTargetAddr)
}

func mustOpenStore(t *testing.T, dir string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func assertEWSAudit(t *testing.T, events []directory.AuditEvent, actor, outcome, target string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceEWS && ev.Action == "mailbox.impersonate" &&
			ev.Actor == actor && ev.Outcome == outcome && ev.Target == target && ev.DomainID == 5 {
			return
		}
	}
	t.Fatalf("missing EWS audit (%s, %s, %s) in %+v", actor, outcome, target, events)
}
