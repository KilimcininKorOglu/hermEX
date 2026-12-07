package main

import (
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestApplyCalendarSharingFlagsValid(t *testing.T) {
	base := directory.DefaultCalendarSharingSettings()
	got, err := applyCalendarSharingFlags([]string{
		"--subscriptions-enabled=off",
		"--min-refresh=120",
		"--default-refresh=600",
		"--max-bytes=1048576",
		"--max-subs-per-user=3",
		"--allow-internal=on",
		"--public-enabled=off",
		"--public-max-detail=limited",
		"--public-max-links=2",
	}, base)
	if err != nil {
		t.Fatalf("applyCalendarSharingFlags: %v", err)
	}
	want := directory.CalendarSharingSettings{
		SubscriptionsEnabled:       false,
		SubscriptionMinRefreshSec:  120,
		SubscriptionDefaultRefresh: 600,
		SubscriptionMaxBytes:       1048576,
		SubscriptionMaxPerUser:     3,
		SubscriptionAllowInternal:  true,
		PublicSharingEnabled:       false,
		PublicMaxDetailLevel:       directory.CalendarDetailLimited,
		PublicMaxLinksPerUser:      2,
	}
	if got != want {
		t.Fatalf("flags mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestApplyCalendarSharingFlagsRejectsInvalid(t *testing.T) {
	base := directory.DefaultCalendarSharingSettings()
	cases := [][]string{
		{"--subscriptions-enabled=maybe"},
		{"--min-refresh=abc"},
		{"--public-max-detail=secret"},
		{"--bogus=1"},
	}
	for i := range cases {
		if _, err := applyCalendarSharingFlags(cases[i], base); err == nil {
			t.Errorf("expected error for %v", cases[i])
		}
	}
}

func TestParsePositiveCLIID(t *testing.T) {
	if id, err := parsePositiveCLIID("42"); err != nil || id != 42 {
		t.Fatalf("parsePositiveCLIID(42) = %d, %v", id, err)
	}
	for _, bad := range []string{"0", "-5", "abc", ""} {
		if _, err := parsePositiveCLIID(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestCalendarSharingCLICommandsRoundTrip(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "cli.test", "--max-users=10")
	env.capture(runCreateUser, "create-user", "alice@cli.test", "StrongPass!123", "--name=Alice CLI")
	env.capture(runCalendarSharingSettings, "calendar-sharing-settings", "--public-max-detail=limited", "--max-subs-per-user=4")
	out := env.capture(runCalendarSharingSettings, "calendar-sharing-settings")
	if !strings.Contains(out, `"public_max_detail_level": "limited"`) {
		t.Fatalf("unexpected settings output: %s", out)
	}

	subID, err := env.dir.CreateCalendarSubscription(directory.CalendarSubscription{
		UserEmail: "alice@cli.test",
		Name:      "Holiday",
		URL:       "https://calendar.example.test/hol.ics",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("CreateCalendarSubscription: %v", err)
	}
	subsOut := env.capture(runCalendarSubscriptions, "calendar-subscriptions", "list")
	if !strings.Contains(subsOut, "Holiday") {
		t.Fatalf("expected Holiday in subscriptions list: %s", subsOut)
	}
	delOut := env.capture(runCalendarSubscriptions, "calendar-subscriptions", "delete", strconv.FormatInt(subID, 10))
	if !strings.Contains(delOut, "deleted subscription") {
		t.Fatalf("unexpected delete output: %s", delOut)
	}

	link, err := env.dir.CreateCalendarPublicLink(directory.CalendarPublicLink{
		UserEmail:   "alice@cli.test",
		CalendarID:  "calendar",
		Label:       "Public",
		DetailLevel: directory.CalendarDetailLimited,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("CreateCalendarPublicLink: %v", err)
	}
	linksOut := env.capture(runCalendarPublicLinks, "calendar-public-links", "list")
	if !strings.Contains(linksOut, link.TokenPrefix) || strings.Contains(linksOut, link.Token) {
		t.Fatalf("links list must include token_prefix without full token: %s", linksOut)
	}
	revOut := env.capture(runCalendarPublicLinks, "calendar-public-links", "revoke", strconv.FormatInt(link.ID, 10))
	if !strings.Contains(revOut, "revoked public link") {
		t.Fatalf("unexpected revoke output: %s", revOut)
	}
}
