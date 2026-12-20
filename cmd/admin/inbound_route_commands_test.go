package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestInboundRouteCLIFlagsAndRedaction(t *testing.T) {
	r := directory.InboundRoute{
		Secret: "whsec_secret", AuthHeader: "Authorization: Bearer tok", CustomHeaders: "X-A: 1",
		SkipSpam: true, Enabled: true,
	}
	flags := []string{
		"--mode=consume", "--template=jira_issue", `--template-config={"project_key":"SUP"}`,
		"--attach=signed_url", "--skip-spam=off", "--priority=20", "--max-attempts=7",
		"--require-attachment=on", "--stop=true", "--allow-internal=off",
	}
	for _, f := range flags {
		if err := applyInboundRouteFlag(f, &r); err != nil {
			t.Fatalf("applyInboundRouteFlag(%q): %v", f, err)
		}
	}
	assertInboundRouteFlagsApplied(t, r)
	if err := applyInboundRouteFlag("--bogus=1", &r); err == nil {
		t.Fatal("expected error on unknown flag")
	}
	assertInboundRouteRedacted(t, redactCLIInboundRoute(r))
}

func assertInboundRouteFlagsApplied(t *testing.T, r directory.InboundRoute) {
	t.Helper()
	if r.DeliveryMode != "consume" || r.Template != "jira_issue" || r.AttachmentMode != "signed_url" {
		t.Fatalf("unexpected route strings: %+v", r)
	}
	if r.SkipSpam || !r.RequireAttachment || !r.StopProcessing || r.Priority != 20 || r.MaxAttempts != 7 {
		t.Fatalf("unexpected route flags: %+v", r)
	}
}

func assertInboundRouteRedacted(t *testing.T, redacted directory.InboundRoute) {
	t.Helper()
	if redacted.Secret != "" || redacted.AuthHeader != "" || redacted.CustomHeaders != "" {
		t.Fatalf("expected secrets redacted: %+v", redacted)
	}
	if !redacted.SecretSet || !redacted.AuthHeaderSet || !redacted.CustomHeadersSet {
		t.Fatalf("expected *Set flags preserved: %+v", redacted)
	}
}
