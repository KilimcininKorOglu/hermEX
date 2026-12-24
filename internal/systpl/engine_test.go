package systpl

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubTplDir struct {
	brand   directory.DomainBranding
	tpl     directory.SystemEmailTemplate
	hasT    bool
	prefs   map[string]directory.UserPrefs
	byLang  map[string]directory.SystemEmailTemplate
	lastErr error
}

func (s stubTplDir) GetEffectiveDomainBranding(string) (directory.DomainBranding, bool, error) {
	return s.brand, !s.brand.Empty(), nil
}

func (s stubTplDir) ResolveSystemEmailTemplate(_, _, lang string) (directory.SystemEmailTemplate, bool, error) {
	if s.lastErr != nil {
		return directory.SystemEmailTemplate{}, false, s.lastErr
	}
	if s.byLang != nil {
		if tpl, ok := s.byLang[lang]; ok {
			return tpl, true, nil
		}
		if tpl, ok := s.byLang[""]; ok {
			return tpl, true, nil
		}
	}
	return s.tpl, s.hasT, nil
}

func (s stubTplDir) GetUserPrefs(email string) (directory.UserPrefs, bool, error) {
	p, ok := s.prefs[email]
	return p, ok, nil
}

var _ directory.UserPrefsStore = stubTplDir{}

func (s stubTplDir) SetUserPrefs(string, directory.UserPrefsUpdate) (bool, error) { return true, nil }

func TestValidateTemplateRejectsUnsafeHTML(t *testing.T) {
	cases := []struct {
		name string
		html string
	}{
		{"script tag", `<p>Hi</p><script>alert(1)</script>`},
		{"event handler", `<img src="https://example.com/a.png" onerror="alert(1)">`},
		{"javascript href", `<a href="javascript:alert(1)">Click</a>`},
		{"iframe tag", `<iframe src="https://evil.example"></iframe>`},
		{"syntax error", `<p>{{.Missing</p>`},
	}
	for i := range cases {
		tc := cases[i]
		if err := ValidateTemplate(directory.SystemTemplateWelcome, "Hi", tc.html, "Hi"); !errors.Is(err, ErrUnsafeTemplate) {
			t.Errorf("%s: err = %v, want ErrUnsafeTemplate", tc.name, err)
		}
	}
	if err := ValidateTemplate(directory.SystemTemplateOOF, "Bad\r\nSubject", "<p>ok</p>", "ok"); !errors.Is(err, ErrUnsafeTemplate) {
		t.Fatalf("newline subject err = %v, want ErrUnsafeTemplate", err)
	}
}

func assertOOFAndMultipart(t *testing.T, dir stubTplDir, now time.Time) {
	t.Helper()
	oof, ok, err := RenderOOF(dir, "alice@acme.test", "bob@x.test", "Re: Hi", "Back soon <script>evil()</script>", now)
	if err != nil || !ok {
		t.Fatalf("RenderOOF: ok=%t err=%v", ok, err)
	}
	if strings.Contains(oof.HTML, "<script>") || !strings.Contains(oof.HTML, "Acme Mail") {
		t.Fatalf("unexpected OOF HTML: %s", oof.HTML)
	}
	rawOOF, err := BuildMultipartEmail("alice@acme.test", "bob@x.test", oof.Subject, oof.Text, oof.HTML, "auto-replied", "<m1@x>", now)
	if err != nil {
		t.Fatalf("BuildMultipartEmail: %v", err)
	}
	if !strings.Contains(string(rawOOF), "Auto-Submitted: auto-replied") || !strings.Contains(string(rawOOF), "multipart/alternative") {
		t.Fatalf("missing multipart or Auto-Submitted header: %s", string(rawOOF))
	}
}

func assertQuarantineWelcomeQuota(t *testing.T, dir stubTplDir, now time.Time) {
	t.Helper()
	qOut, ok, err := RenderQuarantine(dir, "alice@acme.test", []QuarantineItem{{
		Subject: `<img src=x onerror=alert(1)>`, Sender: "spam@evil.test", Date: now.Format(dateLayout), ReleaseURL: "https://mail.acme.test/q?t=1",
	}}, now.Add(time.Hour), now, "https://mail.acme.test")
	if err != nil || !ok || strings.Contains(qOut.HTML, "<img src=x onerror=") {
		t.Fatalf("RenderQuarantine failed: ok=%t err=%v html=%s", ok, err, qOut.HTML)
	}
	wOut, ok, err := RenderWelcome(dir, "alice@acme.test", "Alice", "https://mail.acme.test", now)
	if err != nil || !ok || !strings.Contains(wOut.HTML, "https://acme.test/privacy") {
		t.Fatalf("RenderWelcome failed: ok=%t err=%v html=%s", ok, err, wOut.HTML)
	}
	assertQuotaWarningRendering(t, dir, now)
}

func assertQuotaWarningRendering(t *testing.T, dir stubTplDir, now time.Time) {
	t.Helper()
	qwOut, ok, err := RenderQuotaWarning(dir, "alice@acme.test", "Alice", "https://mail.acme.test", "warning", 900*1024*1024, 1000*1024*1024, 90, 90, now)
	if err != nil || !ok || !strings.Contains(qwOut.Subject, "90%") || !strings.Contains(qwOut.HTML, "https://mail.acme.test/storage") || !strings.Contains(qwOut.HTML, "high") {
		t.Fatalf("RenderQuotaWarning failed: ok=%t err=%v subj=%s html=%s", ok, err, qwOut.Subject, qwOut.HTML)
	}
	critOut, ok, err := RenderQuotaWarning(dir, "alice@acme.test", "Alice", "https://mail.acme.test", "warning", 960*1024*1024, 1000*1024*1024, 96, 95, now)
	if err != nil || !ok || !strings.Contains(critOut.HTML, "critical") {
		t.Fatalf("RenderQuotaWarning critical failed: ok=%t err=%v html=%s", ok, err, critOut.HTML)
	}
}

func TestRenderAllKindsEscapesUntrustedData(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := stubTplDir{
		brand: directory.DomainBranding{
			AppName:      "Acme Mail",
			PrimaryColor: "#0f766e",
			PrivacyURL:   "https://acme.test/privacy",
			TermsURL:     "https://acme.test/terms",
		},
	}
	assertOOFAndMultipart(t, dir, now)
	assertQuarantineWelcomeQuota(t, dir, now)
}

func TestRenderSecurityAlertLocalizedAndMessageID(t *testing.T) {
	// Source: user security alert UX and RFC 5322 spec (TR/EN human labels, local TZ + UTC, clickable link, clean Message-ID without trailing '>').
	now := time.Date(2026, 12, 24, 16, 37, 29, 0, time.UTC)
	dir := stubTplDir{brand: directory.DomainBranding{AppName: "HermesDNS Mail", PrimaryColor: "#4f46e5"}}
	trOut, ok, err := RenderSecurityAlert(dir, SecurityAlertInput{
		UserEmail: "postmaster@hermesdns.com", Protocol: "eas", AuthMethod: "password",
		ClientIP: "217.131.99.49", Location: "public", Device: "Client", UserAgent: "curl/8.23.0",
		Reason: "new_device", EventTime: now, BaseURL: "https://mail.hermesdns.com",
		Lang: "tr", Timezone: "Europe/Istanbul",
	})
	if err != nil || !ok {
		t.Fatalf("RenderSecurityAlert(tr): ok=%t err=%v", ok, err)
	}
	assertTRSecurityAlertContent(t, trOut)
	raw, err := BuildMultipartEmail(`"HermesDNS Mail" <notifications@hermesdns.com>`, "postmaster@hermesdns.com", trOut.Subject, trOut.Text, trOut.HTML, "auto-generated", "", now)
	if err != nil {
		t.Fatalf("BuildMultipartEmail: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, ">>") || !strings.Contains(s, "@hermesdns.com>") || !strings.Contains(s, "Auto-Submitted: auto-generated") || !strings.Contains(s, "Date:") {
		t.Fatalf("unexpected headers in security alert raw mail:\n%s", s)
	}
}

func assertTRSecurityAlertContent(t *testing.T, out RenderedEmail) {
	t.Helper()
	wantSubject := "Güvenlik uyarısı: Yeni cihazdan giriş (ActiveSync (EAS))"
	if out.Subject != wantSubject {
		t.Fatalf("TR security alert subject = %q, want %q", out.Subject, wantSubject)
	}
	for _, bad := range []string{"new_device", "Location: public", "Device: Client"} {
		if strings.Contains(out.Subject, bad) || strings.Contains(out.Text, bad) || strings.Contains(out.HTML, bad) {
			t.Fatalf("raw internal token %q leaked in alert:\nsubj=%s\ntext=%s", bad, out.Subject, out.Text)
		}
	}
	for _, want := range []string{"Yeni cihazdan giriş", "ActiveSync (EAS)", "Şifre", "Konum bilinmiyor", "curl", "24.12.2026 19:37:29", "16:37:29 UTC", "https://mail.hermesdns.com/settings"} {
		if !strings.Contains(out.HTML, want) || !strings.Contains(out.Text, want) {
			t.Fatalf("missing %q in TR security alert:\ntext=%s", want, out.Text)
		}
	}
}

func TestAllKindsBuiltInTurkishDefaultsAndLangValidation(t *testing.T) {
	// Source: user requested built-in Turkish templates for all 5 system email kinds,
	// automatic recipient language resolution, and rejection of unsupported language codes.
	now := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	dir := stubTplDir{
		brand: directory.DomainBranding{AppName: "HermesDNS", PrimaryColor: "#4f46e5", PrivacyURL: "https://example.com/privacy"},
		prefs: map[string]directory.UserPrefs{"tr@example.com": {Lang: "tr"}},
	}
	assertTurkishSystemTemplates(t, dir, now)
	if err := ValidateTemplateForLang(directory.SystemTemplateWelcome, "de", "Hi", "<p>Hi</p>", "Hi"); !errors.Is(err, ErrUnsafeTemplate) {
		t.Fatalf("unsupported lang err = %v, want ErrUnsafeTemplate", err)
	}
	prevTR, err := Preview(dir, "example.com", directory.SystemTemplateSecurityAlert, "tr", "", "", "")
	if err != nil || !strings.Contains(prevTR.Subject, "Güvenlik uyarısı:") || !strings.Contains(prevTR.Subject, "Yeni cihazdan giriş") || !strings.Contains(prevTR.HTML, "Gizlilik") {
		t.Fatalf("TR preview mismatch: err=%v subj=%q", err, prevTR.Subject)
	}
}

func assertRenderedContains(t *testing.T, label string, out RenderedEmail, ok bool, err error, wantSubj, wantHTML string) {
	t.Helper()
	if err != nil || !ok || !strings.Contains(out.Subject, wantSubj) || !strings.Contains(out.HTML, wantHTML) {
		t.Fatalf("%s failed: ok=%t err=%v subj=%q html=%s", label, ok, err, out.Subject, out.HTML)
	}
}

func assertTurkishSystemTemplates(t *testing.T, dir stubTplDir, now time.Time) {
	t.Helper()
	oof, ok, err := RenderOOF(dir, "tr@example.com", "bob@x.test", "Re: Test", "İzinliyim", now)
	assertRenderedContains(t, "TR OOF", oof, ok, err, "Re: Test", "Otomatik Yanıt")
	assertRenderedContains(t, "TR OOF footer", oof, ok, err, "", "Gizlilik")
	qOut, ok, err := RenderQuarantine(dir, "tr@example.com", []QuarantineItem{{Subject: "S", Sender: "x@y.test", Date: "d", ReleaseURL: "https://example.com/r"}}, now.Add(time.Hour), now, "https://example.com")
	assertRenderedContains(t, "TR quarantine", qOut, ok, err, "Karantina özeti", "Kurtar")
	wOut, ok, err := RenderWelcome(dir, "tr@example.com", "Ayşe", "https://example.com", now)
	assertRenderedContains(t, "TR welcome", wOut, ok, err, "hoş geldiniz", "Webmail'i Aç")
	qwOut, ok, err := RenderQuotaWarning(dir, "tr@example.com", "Ayşe", "https://example.com", "warning", 950*1024*1024, 1000*1024*1024, 95, 95, now)
	assertRenderedContains(t, "TR quota warning", qwOut, ok, err, "depolama uyarısı", "kritik")
}
