package expgrants

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeStore struct {
	settings     directory.ExpiringGrantSettings
	preRows      []directory.ExpiringGrant
	dueRows      []directory.ExpiringGrant
	localDomains map[string]bool
	users        map[string]directory.UserDetail
	cleared      []string
	preNotified  []int64
	expiredIDs   []int64
	expiredNotif map[int64]bool
	errorIDs     []int64
	clearErr     error
}

func (f *fakeStore) GetExpiringGrantSettings() (directory.ExpiringGrantSettings, error) {
	return f.settings, nil
}
func (f *fakeStore) ListPreExpiryWarningGrants(nowUnix, windowEndUnix int64, limit int) ([]directory.ExpiringGrant, error) {
	return f.preRows, nil
}
func (f *fakeStore) ListDueExpiringGrants(nowUnix int64, limit int) ([]directory.ExpiringGrant, error) {
	return f.dueRows, nil
}
func (f *fakeStore) MarkExpiringGrantPreNotified(id, whenUnix int64) error {
	f.preNotified = append(f.preNotified, id)
	return nil
}
func (f *fakeStore) MarkExpiringGrantExpired(id, whenUnix int64, notified bool) error {
	f.expiredIDs = append(f.expiredIDs, id)
	if f.expiredNotif == nil {
		f.expiredNotif = map[int64]bool{}
	}
	f.expiredNotif[id] = notified
	return nil
}
func (f *fakeStore) MarkExpiringGrantError(id, whenUnix int64, msg string) error {
	f.errorIDs = append(f.errorIDs, id)
	return nil
}
func (f *fakeStore) ClearForwardIfMatches(username, target string, expectedExpiry int64) (bool, error) {
	if f.clearErr != nil {
		return false, f.clearErr
	}
	f.cleared = append(f.cleared, username+"->"+target)
	return true, nil
}
func (f *fakeStore) GetUser(username string) (directory.UserDetail, bool, error) {
	u, ok := f.users[strings.ToLower(username)]
	return u, ok, nil
}
func (f *fakeStore) IsLocalDomain(domain string) (bool, error) {
	return f.localDomains[strings.ToLower(domain)], nil
}

type fakeMailbox struct {
	delegates []string
	sendAs    []string
	onBehalf  []string
	access    map[string]objectstore.DelegateAccess
	settings  objectstore.DelegateSettings
}

func (m *fakeMailbox) GetDelegates(string) ([]string, error) { return slices.Clone(m.delegates), nil }
func (m *fakeMailbox) SetDelegates(_ string, l []string) error {
	m.delegates = slices.Clone(l)
	return nil
}
func (m *fakeMailbox) SetDelegateAccess(_ string, g string, a objectstore.DelegateAccess) error {
	if m.access == nil {
		m.access = map[string]objectstore.DelegateAccess{}
	}
	m.access[strings.ToLower(g)] = a
	return nil
}
func (m *fakeMailbox) GetDelegateSettings(string) (objectstore.DelegateSettings, error) {
	return m.settings, nil
}
func (m *fakeMailbox) SetDelegateSettings(_ string, ds objectstore.DelegateSettings) error {
	m.settings = ds
	return nil
}
func (m *fakeMailbox) GetSendAs(string) ([]string, error)       { return slices.Clone(m.sendAs), nil }
func (m *fakeMailbox) SetSendAs(_ string, l []string) error     { m.sendAs = slices.Clone(l); return nil }
func (m *fakeMailbox) GetSendOnBehalf(string) ([]string, error) { return slices.Clone(m.onBehalf), nil }
func (m *fakeMailbox) SetSendOnBehalf(_ string, l []string) error {
	m.onBehalf = slices.Clone(l)
	return nil
}

func TestRunSweepPreExpiryAndExpiration(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &fakeStore{
		settings:     directory.DefaultExpiringGrantSettings(),
		localDomains: map[string]bool{"hermex.test": true},
		users:        map[string]directory.UserDetail{"alice@hermex.test": {Maildir: "/mail/alice"}},
		preRows: []directory.ExpiringGrant{
			{ID: 1, OwnerUsername: "alice@hermex.test", GrantType: directory.GrantTypeForward, Target: "ext@outside.org", ExpiresAt: now.Unix() + 3600, CreatedBy: "admin@hermex.test"},
		},
		dueRows: []directory.ExpiringGrant{
			{ID: 2, OwnerUsername: "alice@hermex.test", GrantType: directory.GrantTypeDelegate, Target: "bob@hermex.test", ExpiresAt: now.Unix() - 10, CreatedBy: "admin@hermex.test"},
			{ID: 3, OwnerUsername: "alice@hermex.test", GrantType: directory.GrantTypeSendAs, Target: "bob@hermex.test", ExpiresAt: now.Unix() - 10},
		},
	}
	mb := &fakeMailbox{
		delegates: []string{"bob@hermex.test", "carol@hermex.test"},
		sendAs:    []string{"bob@hermex.test"},
		settings:  objectstore.DelegateSettings{Flags: map[string]objectstore.DelegateFlags{"bob@hermex.test": {ViewPrivateItems: true}}},
	}
	var sent []string
	var rawMails []string
	rep, err := RunSweep(context.Background(), Deps{
		Store: st, Mailbox: mb, FromAddr: "notifications@mail.hermex.test",
		FromForRecipient: func(rcpt string) string { return `"Hermes Mail" <notifications@hermex.test>` },
		SendMail: func(_ context.Context, to string, raw []byte) error {
			sent = append(sent, to)
			rawMails = append(rawMails, string(raw))
			return nil
		},
	}, now, 50)
	if err != nil {
		t.Fatalf("RunSweep: %v", err)
	}
	if len(rawMails) == 0 || !strings.Contains(rawMails[0], `From: "Hermes Mail" <notifications@hermex.test>`) || !strings.Contains(rawMails[0], "Message-ID: <expgrant-") || strings.Contains(rawMails[0], ">>") {
		t.Fatalf("unexpected notification headers: %v", rawMails)
	}
	if rep.PreNotified != 1 || rep.Expired != 2 || rep.Failed != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	assertSweepResults(t, sent, mb)
}

func assertSweepResults(t *testing.T, sent []string, mb *fakeMailbox) {
	t.Helper()
	if slices.Contains(sent, "ext@outside.org") {
		t.Fatalf("external forward target must not receive internal security notice: %v", sent)
	}
	if slices.Contains(mb.delegates, "bob@hermex.test") || !slices.Contains(mb.delegates, "carol@hermex.test") {
		t.Fatalf("unexpected delegates after sweep: %v", mb.delegates)
	}
	if mb.access["bob@hermex.test"] != objectstore.DelegateNoAccess {
		t.Fatalf("delegate folder access was not cleared")
	}
	if _, still := mb.settings.Flags["bob@hermex.test"]; still {
		t.Fatalf("delegate settings flag was not cleared")
	}
	if len(mb.sendAs) != 0 {
		t.Fatalf("expired send_as grant remained: %v", mb.sendAs)
	}
}

func TestRunSweepClearFailureKeepsGrantActiveForRetry(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &fakeStore{
		settings: directory.DefaultExpiringGrantSettings(),
		clearErr: errors.New("db unavailable"),
		dueRows: []directory.ExpiringGrant{
			{ID: 9, OwnerUsername: "alice@hermex.test", GrantType: directory.GrantTypeForward, Target: "bob@hermex.test", ExpiresAt: now.Unix() - 1},
		},
	}
	rep, err := RunSweep(context.Background(), Deps{Store: st}, now, 10)
	if err != nil {
		t.Fatalf("RunSweep returned fatal error: %v", err)
	}
	if rep.Failed != 1 || rep.Expired != 0 || len(st.expiredIDs) != 0 || len(st.errorIDs) != 1 {
		t.Fatalf("expected failed retry state, got rep=%+v expired=%v errors=%v", rep, st.expiredIDs, st.errorIDs)
	}
}
