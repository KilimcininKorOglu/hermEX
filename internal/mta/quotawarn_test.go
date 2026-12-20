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
func (f *fakeQuotaWarnDir) ResolveSystemEmailTemplate(_, _ string) (directory.SystemEmailTemplate, bool, error) {
	return f.tpl, f.hasTpl, nil
}
func (f *fakeQuotaWarnDir) GetQuotaWarningState(email string) (directory.QuotaWarningState, bool, error) {
	st, ok := f.states[email]
	return st, ok, nil
}
func (f *fakeQuotaWarnDir) RecordQuotaWarningSent(email string, used, limit int64, pct int, at time.Time) error {
	if f.states == nil {
		f.states = map[string]directory.QuotaWarningState{}
	}
	cur := f.states[email]
	cur.UserEmail = email
	cur.LastWarnedAt = at.Unix()
	cur.LastUsedBytes = used
	cur.LastLimitBytes = limit
	cur.LastPercent = pct
	cur.WarnCount++
	f.states[email] = cur
	return nil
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

type tplDigestDir struct {
	*fakeDigestDir
	brand directory.DomainBranding
	tpl   directory.SystemEmailTemplate
	hasT  bool
}

func (d tplDigestDir) GetEffectiveDomainBranding(string) (directory.DomainBranding, bool, error) {
	return d.brand, !d.brand.Empty(), nil
}
func (d tplDigestDir) ResolveSystemEmailTemplate(_, _ string) (directory.SystemEmailTemplate, bool, error) {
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
