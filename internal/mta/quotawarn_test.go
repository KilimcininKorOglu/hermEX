package mta

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeQuotaWarnDir struct {
	users    []directory.UserInfo
	maildirs map[string]string
	states   map[string]directory.QuotaWarningState
	policy   directory.EffectiveQuotaWarningPolicy
	hasPol   bool
	events   []directory.WebhookEvent
	brand    directory.DomainBranding
	tpl      directory.SystemEmailTemplate
	hasTpl   bool
}

func (f *fakeQuotaWarnDir) ListUsers() ([]directory.UserInfo, error) { return f.users, nil }
func (f *fakeQuotaWarnDir) Resolve(addr string) (string, bool) {
	m, ok := f.maildirs[addr]
	return m, ok
}
func (f *fakeQuotaWarnDir) GetEffectiveDomainBranding(string) (directory.DomainBranding, bool, error) {
	return f.brand, !f.brand.Empty(), nil
}
func (f *fakeQuotaWarnDir) ResolveSystemEmailTemplate(_, _, _ string) (directory.SystemEmailTemplate, bool, error) {
	return f.tpl, f.hasTpl, nil
}
func (f *fakeQuotaWarnDir) GetQuotaWarningState(email string) (directory.QuotaWarningState, bool, error) {
	st, ok := f.states[email]
	return st, ok, nil
}
func (f *fakeQuotaWarnDir) RecordQuotaWarningSent(email string, used, limit int64, pct int, at time.Time) error {
	return f.RecordQuotaWarningTierSent(email, directory.AddressDomain(email), used, limit, pct, pct, false, at)
}
func (f *fakeQuotaWarnDir) RecordQuotaWarningTierSent(email, dom string, used, limit int64, pct, tier int, adminNotified bool, at time.Time) error {
	if f.states == nil {
		f.states = map[string]directory.QuotaWarningState{}
	}
	cur := f.states[email]
	cur.UserEmail = email
	cur.DomainName = dom
	cur.LastWarnedAt = at.Unix()
	cur.LastUsedBytes = used
	cur.LastLimitBytes = limit
	cur.LastPercent = pct
	cur.LastThresholdPct = tier
	if adminNotified {
		cur.LastAdminWarnedAt = at.Unix()
		cur.LastAdminThresholdPct = tier
	}
	cur.WarnCount++
	f.states[email] = cur
	return nil
}
func (f *fakeQuotaWarnDir) ResolveQuotaWarningPolicy(string) (directory.EffectiveQuotaWarningPolicy, error) {
	if f.hasPol {
		return f.policy, nil
	}
	return directory.EffectiveQuotaWarningPolicy{
		ScopeType: directory.BrandingScopeGlobal, Enabled: true,
		Thresholds: []int{80, 90, 95}, CooldownHours: 24,
		NotifyAdmin: false, AdminThresholdPct: 95,
	}, nil
}
func (f *fakeQuotaWarnDir) EmitWebhookEvent(ev directory.WebhookEvent) {
	f.events = append(f.events, ev)
}
func (f *fakeQuotaWarnDir) ClearQuotaWarningState(email string) error {
	delete(f.states, email)
	return nil
}

func TestQuotaWarningThresholdCooldownAndClear(t *testing.T) {
	maildir := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(maildir)
	mustNoErr(t, "Open", err)
	raw := append([]byte("From: a@x\r\nTo: alice@acme.test\r\nSubject: big\r\n\r\n"), bytes.Repeat([]byte("a"), 90*1024)...)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1750000000, 0), 0)
	mustNoErr(t, "AppendMessage", err)
	mustNoErr(t, "SetQuota", st.SetQuota(objectstore.QuotaLimits{StorageKB: 100}))
	mustClose(t, st)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := &fakeQuotaWarnDir{
		users:    []directory.UserInfo{{Username: "alice@acme.test", Status: directory.UserStatusActive}},
		maildirs: map[string]string{"alice@acme.test": maildir},
		brand:    directory.DomainBranding{AppName: "Acme Mail", PrimaryColor: "#0f766e"},
	}
	runner := &QuotaWarningRunner{
		Dir:           dir,
		Hostname:      "mail.acme.test",
		BaseURL:       "https://mail.acme.test",
		ThresholdPct:  85,
		CooldownHours: 24,
		Now:           func() time.Time { return now },
	}

	if got := runner.Run(); got != 1 {
		t.Fatalf("first Run() sent = %d, want 1", got)
	}
	if got := runner.Run(); got != 0 {
		t.Fatalf("cooldown Run() sent = %d, want 0", got)
	}
	rawMsg := inboxRaw(t, maildir, 2)
	if !strings.Contains(string(rawMsg), "Acme Mail") || !strings.Contains(string(rawMsg), "Auto-Submitted: auto-generated") {
		t.Fatalf("unexpected quota warning message: %s", string(rawMsg))
	}

	// Dropping below threshold clears state so a later spike warns again.
	st, err = objectstore.OpenExisting(maildir)
	mustNoErr(t, "OpenExisting raise quota", err)
	mustNoErr(t, "raise quota", st.SetQuota(objectstore.QuotaLimits{StorageKB: 500}))
	mustClose(t, st)
	if got := runner.Run(); got != 0 {
		t.Fatalf("under-threshold Run() sent = %d, want 0", got)
	}
	if _, found, qErr := dir.GetQuotaWarningState("alice@acme.test"); qErr != nil || found {
		t.Fatalf("expected quota warning state to clear below threshold (found=%t err=%v)", found, qErr)
	}
}

func TestQuotaWarningMultiTierEscalationAndAdminNotice(t *testing.T) {
	maildir := filepath.Join(t.TempDir(), "alice-esc")
	st, err := objectstore.Open(maildir)
	mustNoErr(t, "Open", err)
	raw := append([]byte("From: a@x\r\nTo: alice@acme.test\r\nSubject: base\r\n\r\n"), bytes.Repeat([]byte("a"), 82*1024)...)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1750000000, 0), 0)
	mustNoErr(t, "AppendMessage", err)
	mustNoErr(t, "SetQuota 100KB", st.SetQuota(objectstore.QuotaLimits{StorageKB: 100}))
	mustClose(t, st)

	var adminTo []string
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := &fakeQuotaWarnDir{
		users:    []directory.UserInfo{{Username: "alice@acme.test", Status: directory.UserStatusActive}},
		maildirs: map[string]string{"alice@acme.test": maildir},
		hasPol:   true,
		policy: directory.EffectiveQuotaWarningPolicy{
			ScopeType: directory.BrandingScopeDomain, Enabled: true,
			Thresholds: []int{80, 90, 95}, CooldownHours: 24,
			NotifyAdmin: true, AdminThresholdPct: 95, AdminEmail: "ops@acme.test",
		},
	}
	runner := &QuotaWarningRunner{
		Dir: dir, Hostname: "mail.acme.test", BaseURL: "https://mail.acme.test",
		AdminDeliver: func(to string, _ []byte, _ time.Time) error {
			adminTo = append(adminTo, to)
			return nil
		},
		Now: func() time.Time { return now },
	}

	assertQuotaTierSequence(t, maildir, runner, dir, &adminTo)
}

func assertQuotaTierSequence(t *testing.T, maildir string, runner *QuotaWarningRunner, dir *fakeQuotaWarnDir, adminTo *[]string) {
	t.Helper()
	assertQuotaInitialTierAndCooldown(t, runner, dir)
	assertQuotaEscalationAndClear(t, maildir, runner, dir, adminTo)
}

func assertQuotaInitialTierAndCooldown(t *testing.T, runner *QuotaWarningRunner, dir *fakeQuotaWarnDir) {
	t.Helper()
	s1 := runner.RunWithStats()
	if s1.Warned != 1 || s1.AdminNotified != 0 || dir.states["alice@acme.test"].LastThresholdPct != 80 {
		t.Fatalf("tier 80 stats=%+v state=%+v", s1, dir.states["alice@acme.test"])
	}
	if sSame := runner.RunWithStats(); sSame.Warned != 0 {
		t.Fatalf("same tier inside cooldown sent=%d, want 0", sSame.Warned)
	}
}

func assertQuotaEscalationAndClear(t *testing.T, maildir string, runner *QuotaWarningRunner, dir *fakeQuotaWarnDir, adminTo *[]string) {
	t.Helper()
	assertQuotaTierEscalation(t, maildir, runner, dir, adminTo)
	assertQuotaCleared(t, maildir, runner, dir)
}

func assertQuotaTierEscalation(t *testing.T, maildir string, runner *QuotaWarningRunner, dir *fakeQuotaWarnDir, adminTo *[]string) {
	t.Helper()
	setTestQuotaKB(t, maildir, 90)
	if s2 := runner.RunWithStats(); s2.Warned != 1 || s2.AdminNotified != 0 || dir.states["alice@acme.test"].LastThresholdPct != 90 {
		t.Fatalf("tier 90 stats=%+v state=%+v", s2, dir.states["alice@acme.test"])
	}
	setTestQuotaKB(t, maildir, 84)
	s3 := runner.RunWithStats()
	if s3.Warned != 1 || s3.AdminNotified != 1 || len(*adminTo) != 1 || (*adminTo)[0] != "ops@acme.test" {
		t.Fatalf("tier 95 stats=%+v adminTo=%v", s3, *adminTo)
	}
}

func assertQuotaCleared(t *testing.T, maildir string, runner *QuotaWarningRunner, dir *fakeQuotaWarnDir) {
	t.Helper()
	setTestQuotaKB(t, maildir, 500)
	s4 := runner.RunWithStats()
	if s4.Cleared != 1 || len(dir.events) == 0 || dir.events[len(dir.events)-1].EventType != directory.WebhookEventMailboxQuotaCleared {
		t.Fatalf("clear stats=%+v events=%+v", s4, dir.events)
	}
}

func setTestQuotaKB(t *testing.T, maildir string, storageKB uint32) {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	mustNoErr(t, "OpenExisting quota", err)
	mustNoErr(t, "SetQuota", st.SetQuota(objectstore.QuotaLimits{StorageKB: storageKB}))
	mustClose(t, st)
}

type tplDigestDir struct {
	*fakeDigestDir
	brand directory.DomainBranding
	tpl   directory.SystemEmailTemplate
	hasT  bool
}

func (d tplDigestDir) GetEffectiveDomainBranding(string) (directory.DomainBranding, bool, error) {
	return d.brand, !d.brand.Empty(), nil
}
func (d tplDigestDir) ResolveSystemEmailTemplate(_, _, _ string) (directory.SystemEmailTemplate, bool, error) {
	return d.tpl, d.hasT, nil
}

func TestDigestUsesBrandedHTMLTemplate(t *testing.T) {
	maildir := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(maildir)
	mustNoErr(t, "Open", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: spam@evil.test\r\nSubject: <script>bad()</script>\r\n\r\nhi"), time.Unix(1750000000, 0), 0)
	mustNoErr(t, "AppendMessage junk", err)
	mustClose(t, st)

	dir := tplDigestDir{
		fakeDigestDir: &fakeDigestDir{
			users:     []directory.UserInfo{{Username: "alice@hermex.test"}},
			maildirs:  map[string]string{"alice@hermex.test": maildir},
			watermark: map[string]uint32{},
		},
		brand: directory.DomainBranding{AppName: "Acme Safe Mail"},
	}
	runner := newDigestRunner(dir)
	if sent := runner.Run(); sent != 1 {
		t.Fatalf("sent = %d, want 1", sent)
	}
	raw := string(inboxRaw(t, maildir, 1))
	_, htmlPart, ok := strings.Cut(raw, "Content-Type: text/html; charset=utf-8")
	if !ok || !strings.Contains(raw, "multipart/alternative") || !strings.Contains(htmlPart, "Acme Safe Mail") || strings.Contains(htmlPart, "<script>bad()</script>") || !strings.Contains(htmlPart, "&lt;script&gt;bad()&lt;/script&gt;") {
		t.Fatalf("unexpected branded digest: %s", raw)
	}
}
