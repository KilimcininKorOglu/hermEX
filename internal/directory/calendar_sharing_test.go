package directory

import (
	"testing"
)

func TestNormalizeSubscriptionURL(t *testing.T) {
	urlTests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "webcal://example.com/cal.ics", want: "https://example.com/cal.ics"},
		{in: "webcals://example.com/team.ics?x=1", want: "https://example.com/team.ics?x=1"},
		{in: "https://example.com/a.ics", want: "https://example.com/a.ics"},
		{in: "http://example.com/a.ics", want: "http://example.com/a.ics"},
		{in: "ftp://example.com/a.ics", wantErr: true},
		{in: "javascript:alert(1)", wantErr: true},
		{in: "", wantErr: true},
	}
	for i := range urlTests {
		tc := urlTests[i]
		got, err := NormalizeSubscriptionURL(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeSubscriptionURL(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("NormalizeSubscriptionURL(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestCalendarDetailLevelHelpers(t *testing.T) {
	validCases := []struct {
		level string
		want  bool
	}{
		{CalendarDetailAvailability, true},
		{CalendarDetailLimited, true},
		{CalendarDetailFull, true},
		{"other", false},
	}
	for i := range validCases {
		if ValidCalendarDetailLevel(validCases[i].level) != validCases[i].want {
			t.Fatalf("ValidCalendarDetailLevel(%q) mismatch", validCases[i].level)
		}
	}
	if DetailLevelRank(CalendarDetailAvailability) >= DetailLevelRank(CalendarDetailLimited) {
		t.Fatal("availability rank should be below limited")
	}
	if DetailLevelRank(CalendarDetailLimited) >= DetailLevelRank(CalendarDetailFull) {
		t.Fatal("limited rank should be below full")
	}
}

func TestCalendarSharingSettingsAndPolicies(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil test db")
	}

	got, found, err := d.GetCalendarSharingSettings()
	mustNoErr(t, "get default sharing settings", err)
	wantEq(t, "unset row found", found, false)
	wantEq(t, "default sub enabled", got.SubscriptionsEnabled, true)
	wantEq(t, "default max detail", got.PublicMaxDetailLevel, CalendarDetailFull)

	want := CalendarSharingSettings{
		SubscriptionsEnabled:       false,
		SubscriptionMinRefreshSec:  600,
		SubscriptionDefaultRefresh: 1800,
		SubscriptionMaxBytes:       1024 * 1024,
		SubscriptionMaxPerUser:     5,
		SubscriptionAllowInternal:  true,
		PublicSharingEnabled:       true,
		PublicMaxDetailLevel:       CalendarDetailLimited,
		PublicMaxLinksPerUser:      3,
	}
	mustNoErr(t, "set valid sharing settings", d.SetCalendarSharingSettings(want))

	got, found, err = d.GetCalendarSharingSettings()
	mustNoErr(t, "get stored sharing settings", err)
	wantEq(t, "stored row found", found, true)
	wantEq(t, "sub enabled", got.SubscriptionsEnabled, want.SubscriptionsEnabled)
	wantEq(t, "min refresh", got.SubscriptionMinRefreshSec, want.SubscriptionMinRefreshSec)
	wantEq(t, "default refresh", got.SubscriptionDefaultRefresh, want.SubscriptionDefaultRefresh)
	wantEq(t, "max bytes", got.SubscriptionMaxBytes, want.SubscriptionMaxBytes)
	wantEq(t, "max per user", got.SubscriptionMaxPerUser, want.SubscriptionMaxPerUser)
	wantEq(t, "allow internal", got.SubscriptionAllowInternal, want.SubscriptionAllowInternal)
	wantEq(t, "public detail", got.PublicMaxDetailLevel, want.PublicMaxDetailLevel)
	wantEq(t, "max links", got.PublicMaxLinksPerUser, want.PublicMaxLinksPerUser)

	badDetail := want
	badDetail.PublicMaxDetailLevel = "secret"
	wantErr(t, "reject bad detail level", d.SetCalendarSharingSettings(badDetail))

	badRefresh := want
	badRefresh.SubscriptionMinRefreshSec = 10
	wantErr(t, "reject sub-minute refresh floor", d.SetCalendarSharingSettings(badRefresh))
}

func TestCalendarSubscriptionsLifecycleAndCascade(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil test db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "alice@hermex.test", "secret-pw1")
	seedUser(t, d, root, "bob@hermex.test", "secret-pw2")

	id1, err := d.CreateCalendarSubscription(CalendarSubscription{
		UserEmail:          "alice@hermex.test",
		Name:               "Team Holidays",
		URL:                "webcal://example.com/holidays.ics",
		Color:              "#10B981",
		Enabled:            true,
		RefreshIntervalSec: 900,
		NextSyncAt:         100,
	})
	mustNoErr(t, "create sub 1", err)
	if id1 <= 0 {
		t.Fatalf("unexpected sub id %d", id1)
	}

	mustNoErr(t, "update sub sync cache", d.UpdateCalendarSubscriptionSync(id1, CalendarSubscriptionSyncUpdate{
		ETag:         `"v1"`,
		LastModified: "Wed, 01 Jan 2025 00:00:00 GMT",
		LastSyncAt:   100,
		NextSyncAt:   1000,
		LastStatus:   "ok",
		EventCount:   3,
		CachedICS:    []byte("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"),
	}))

	// Ownership isolation: bob cannot read or update alice's subscription.
	bobSub, bobFound, err := d.GetCalendarSubscription(id1, "bob@hermex.test")
	mustNoErr(t, "bob lookup sub", err)
	wantEq(t, "bob isolation", bobFound, false)
	wantEq(t, "bob empty id", bobSub.ID, int64(0))

	bobUpdated, err := d.UpdateCalendarSubscriptionConfig(id1, "bob@hermex.test", "Hijack", "#000000", false, 600)
	mustNoErr(t, "bob update attempt", err)
	wantEq(t, "bob update refused", bobUpdated, false)

	// Conditional sync preserves existing cache when KeepCache=true.
	mustNoErr(t, "update 304 keeps cache", d.UpdateCalendarSubscriptionSync(id1, CalendarSubscriptionSyncUpdate{
		ETag:       `"v1"`,
		LastSyncAt: 1005,
		NextSyncAt: 1905,
		LastStatus: "not_modified",
		KeepCache:  true,
	}))
	sub, found, err := d.GetCalendarSubscription(id1, "alice@hermex.test")
	mustNoErr(t, "get alice sub", err)
	wantEq(t, "sub found", found, true)
	wantEq(t, "url normalized", sub.URL, "https://example.com/holidays.ics")
	wantEq(t, "color lower", sub.Color, "#10b981")
	wantEq(t, "cached ics preserved", string(sub.CachedICS), "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")

	due, err := d.ListDueCalendarSubscriptions(2000, 10)
	mustNoErr(t, "list due subs", err)
	wantEq(t, "due count", len(due), 1)

	adminList, err := d.AdminListCalendarSubscriptions(50)
	mustNoErr(t, "admin list subs", err)
	wantEq(t, "admin list count", len(adminList), 1)

	deleted, err := d.DeleteUser("alice@hermex.test", false)
	mustNoErr(t, "delete user alice", err)
	wantEq(t, "alice deleted", deleted, true)

	afterDelete, err := d.AdminListCalendarSubscriptions(50)
	mustNoErr(t, "admin list after cascade", err)
	wantEq(t, "orphan subs left", len(afterDelete), 0)
}

func TestCalendarPublicLinksLifecycleAndIsolation(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil test db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "alice@hermex.test", "secret-pw1")
	seedUser(t, d, root, "bob@hermex.test", "secret-pw2")

	created, err := d.CreateCalendarPublicLink(CalendarPublicLink{
		UserEmail:   "alice@hermex.test",
		CalendarID:  "primary",
		Label:       "Guest View",
		DetailLevel: CalendarDetailLimited,
		Enabled:     true,
		ExpiresAt:   4102444800,
	})
	mustNoErr(t, "create public link", err)
	if len(created.Token) < 32 {
		t.Fatalf("expected >= 32 char token, got %d", len(created.Token))
	}

	byToken, found, err := d.GetCalendarPublicLinkByToken(created.Token)
	mustNoErr(t, "lookup by token", err)
	wantEq(t, "token found", found, true)
	wantEq(t, "owner email", byToken.UserEmail, "alice@hermex.test")

	mustNoErr(t, "touch link", d.TouchCalendarPublicLink(created.ID, 123456))
	byToken2, found2, err := d.GetCalendarPublicLinkByToken(created.Token)
	mustNoErr(t, "re-read after touch", err)
	wantEq(t, "re-read found", found2, true)
	wantEq(t, "access count incremented", byToken2.AccessCount, int64(1))

	// Bob cannot update or rotate Alice's link.
	bobRot, bobRotFound, err := d.RotateCalendarPublicLinkToken(created.ID, "bob@hermex.test")
	mustNoErr(t, "bob rotate attempt", err)
	wantEq(t, "bob rotate refused", bobRotFound, false)
	wantEq(t, "bob rotate empty token", bobRot.Token, "")

	rotated, rotOK, err := d.RotateCalendarPublicLinkToken(created.ID, "alice@hermex.test")
	mustNoErr(t, "alice rotate token", err)
	wantEq(t, "alice rotate ok", rotOK, true)
	if rotated.Token == created.Token {
		t.Fatal("expected rotated token to differ from original")
	}
	oldLink, oldFound, err := d.GetCalendarPublicLinkByToken(created.Token)
	mustNoErr(t, "old token invalidation", err)
	wantEq(t, "old token removed", oldFound, false)
	wantEq(t, "old link empty id", oldLink.ID, int64(0))

	// Admin listing must mask secret tokens.
	adminLinks, err := d.AdminListCalendarPublicLinks(50)
	mustNoErr(t, "admin list public links", err)
	wantEq(t, "admin link count", len(adminLinks), 1)
	wantEq(t, "admin masked full token", adminLinks[0].Token, "")
	wantEq(t, "admin prefix set", len(adminLinks[0].TokenPrefix) > 0, true)

	ok, err := d.UpdateCalendarPublicLink(created.ID, "alice@hermex.test", "Updated", CalendarDetailFull, false, 0)
	mustNoErr(t, "update link", err)
	wantEq(t, "update link ok", ok, true)

	delOK, err := d.DeleteCalendarPublicLink(created.ID, "alice@hermex.test")
	mustNoErr(t, "delete public link", err)
	wantEq(t, "delete ok", delOK, true)
}
