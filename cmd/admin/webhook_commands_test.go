package main

import (
	"testing"

	"hermex/internal/directory"
)

func mustApplyWebhookFlags(t *testing.T, opts *webhookCLIOpts, flags []string) {
	t.Helper()
	for _, f := range flags {
		if err := applyWebhookFlag(f, opts); err != nil {
			t.Fatalf("applyWebhookFlag(%q): %v", f, err)
		}
	}
}

func assertWebhookCLIOptsPopulated(t *testing.T, opts webhookCLIOpts) {
	t.Helper()
	if opts.sub.Name != "SIEM" {
		t.Fatalf("unexpected Name: %q", opts.sub.Name)
	}
	if opts.sub.ScopeType != "domain" || opts.domainRef != "hermesdns.com" {
		t.Fatalf("unexpected scope/domain: %s / %s", opts.sub.ScopeType, opts.domainRef)
	}
	if len(opts.sub.Events) != 3 || !opts.sub.IncludeSubject || opts.sub.MaxAttempts != 7 {
		t.Fatalf("unexpected events/flags: %+v", opts.sub)
	}
}

func TestApplyWebhookFlagAndValidation(t *testing.T) {
	opts := webhookCLIOpts{
		sub: directory.WebhookSubscription{
			ScopeType:   directory.WebhookScopeGlobal,
			Enabled:     true,
			MaxAttempts: directory.DefaultWebhookMaxAttempts,
		},
	}
	mustApplyWebhookFlags(t, &opts, []string{
		"--name=SIEM",
		"--scope=domain",
		"--domain=hermesdns.com",
		"--url=https://siem.example.com/ingest",
		"--events=mail.bounced, dlp.violation, directory.user.*",
		"--secret=whsec_YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=",
		"--headers=Authorization: Bearer tok",
		"--enabled=true",
		"--allow-internal=false",
		"--include-subject=true",
		"--max-attempts=7",
	})
	assertWebhookCLIOptsPopulated(t, opts)
	redacted := redactWebhookCLI(opts.sub)
	if redacted.Secret != "" || !redacted.SecretSet {
		t.Fatalf("expected redacted secret with SecretSet=true, got %+v", redacted)
	}
	if redacted.CustomHeaders != "" || !redacted.CustomHeadersSet {
		t.Fatalf("expected redacted headers with CustomHeadersSet=true, got %+v", redacted)
	}
	if err := applyWebhookFlag("--bogus=1", &opts); err == nil {
		t.Fatalf("expected error for unknown webhook flag")
	}
}

func TestApplyDeliveryFilterFlag(t *testing.T) {
	flt := directory.WebhookDeliveryFilter{All: true, Limit: 50}
	for _, arg := range []string{"--subscription-id=12", "--status=dead_letter", "--event-type=mail.bounced", "--limit=25"} {
		if err := applyDeliveryFilterFlag(arg, &flt); err != nil {
			t.Fatalf("applyDeliveryFilterFlag(%q): %v", arg, err)
		}
	}
	if flt.SubscriptionID != 12 || flt.Status != "dead_letter" || flt.EventType != "mail.bounced" || flt.Limit != 25 {
		t.Fatalf("unexpected filter: %+v", flt)
	}
	if err := applyDeliveryFilterFlag("--unknown=1", &flt); err == nil {
		t.Fatalf("expected error on unknown delivery filter flag")
	}
}
