package systpl

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubTplDir struct {
	brand directory.DomainBranding
	tpl   directory.SystemEmailTemplate
	hasT  bool
}

func (s stubTplDir) GetEffectiveDomainBranding(string) (directory.DomainBranding, bool, error) {
	return s.brand, !s.brand.Empty(), nil
}

func (s stubTplDir) ResolveSystemEmailTemplate(_, _ string) (directory.SystemEmailTemplate, bool, error) {
	return s.tpl, s.hasT, nil
}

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
