package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestCalendarSharingAdminRESTRBACAndValidation(t *testing.T) {
	domAdmin := &fakeDir{
		authOK:          true,
		uid:             9,
		roles:           []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
		calendarSharing: directory.DefaultCalendarSharingSettings(),
	}
	tsDom := adminServer(t, domAdmin)
	domSession, domCSRF := loginCookies(t, tsDom)

	respDom := authedReq(t, tsDom, http.MethodGet, "/admin/calendar-sharing", domSession, domCSRF, "")
	closeBody(t, respDom.Body)
	if respDom.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin GET /admin/calendar-sharing = %d, want 403", respDom.StatusCode)
	}

	roAdmin := &fakeDir{
		authOK:          true,
		uid:             8,
		perms:           []directory.Permission{{Name: directory.PermSystemAdminRO}},
		calendarSharing: directory.DefaultCalendarSharingSettings(),
	}
	tsRO := adminServer(t, roAdmin)
	roSession, roCSRF := loginCookies(t, tsRO)
	respRO := authedReq(t, tsRO, http.MethodGet, "/admin/calendar-sharing", roSession, roCSRF, "")
	closeBody(t, respRO.Body)
	if respRO.StatusCode != http.StatusOK {
		t.Fatalf("readonly sysadmin GET /admin/calendar-sharing = %d, want 200", respRO.StatusCode)
	}
	respROWrite := authedReq(t, tsRO, http.MethodPut, "/admin/calendar-sharing", roSession, roCSRF, `{"public_max_detail_level":"limited"}`)
	closeBody(t, respROWrite.Body)
	if respROWrite.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly sysadmin PUT /admin/calendar-sharing = %d, want 403", respROWrite.StatusCode)
	}

	sysDir := &fakeDir{
		authOK:               true,
		uid:                  7,
		roles:                []directory.AdminRole{{Role: directory.AdminSystem}},
		calendarSharing:      directory.DefaultCalendarSharingSettings(),
		calendarSharingFound: true,
	}
	ts := adminServer(t, sysDir)
	session, csrf := loginCookies(t, ts)

	badResp := authedReq(t, ts, http.MethodPut, "/admin/calendar-sharing", session, csrf, `{"public_max_detail_level":"bogus"}`)
	closeBody(t, badResp.Body)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid detail level = %d, want 400", badResp.StatusCode)
	}

	okResp := authedReq(t, ts, http.MethodPut, "/admin/calendar-sharing", session, csrf, `{"public_max_detail_level":"limited","subscription_max_per_user":5}`)
	body := wantBody(t, okResp, http.StatusOK, "PUT /admin/calendar-sharing")
	var got directory.CalendarSharingSettings
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if got.PublicMaxDetailLevel != directory.CalendarDetailLimited || got.SubscriptionMaxPerUser != 5 || !got.SubscriptionsEnabled {
		t.Fatalf("partial merge failed: %+v", got)
	}
}

func TestCalendarSharingAdminSubscriptionsAndLinks(t *testing.T) {
	d := &fakeDir{
		authOK:               true,
		uid:                  7,
		roles:                []directory.AdminRole{{Role: directory.AdminSystem}},
		calendarSharing:      directory.DefaultCalendarSharingSettings(),
		calendarSharingFound: true,
		calendarSubscriptions: []directory.CalendarSubscription{
			{ID: 11, UserEmail: "alice@acme.test", Name: "Team", URL: "https://example.test/team.ics", LastStatus: "ok", EventCount: 3},
		},
		calendarPublicLinks: []directory.CalendarPublicLink{
			{ID: 22, UserEmail: "alice@acme.test", CalendarID: "calendar", Label: "Guest", Token: "secret-should-not-leak", TokenPrefix: "secret-s", DetailLevel: "limited", Enabled: true},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	subsBody := wantBody(t, authedReq(t, ts, http.MethodGet, "/admin/calendar/subscriptions", session, csrf, ""), http.StatusOK, "list subs")
	if !strings.Contains(subsBody, `"Team"`) {
		t.Fatalf("missing Team subscription: %s", subsBody)
	}

	linksBody := wantBody(t, authedReq(t, ts, http.MethodGet, "/admin/calendar/public-links", session, csrf, ""), http.StatusOK, "list links")
	if strings.Contains(linksBody, "secret-should-not-leak") || !strings.Contains(linksBody, `"secret-s"`) {
		t.Fatalf("public link token leak or missing prefix: %s", linksBody)
	}

	notFoundSub := authedReq(t, ts, http.MethodDelete, "/admin/calendar/subscriptions/999", session, csrf, "")
	closeBody(t, notFoundSub.Body)
	if notFoundSub.StatusCode != http.StatusNotFound {
		t.Fatalf("missing sub delete = %d, want 404", notFoundSub.StatusCode)
	}

	wantBody(t, authedReq(t, ts, http.MethodDelete, "/admin/calendar/subscriptions/11", session, csrf, ""), http.StatusOK, "delete sub")
	wantBody(t, authedReq(t, ts, http.MethodDelete, "/admin/calendar/public-links/22", session, csrf, ""), http.StatusOK, "revoke link")
	if len(d.calendarSubscriptions) != 0 || len(d.calendarPublicLinks) != 0 {
		t.Fatalf("expected empty lists after delete/revoke, got subs=%d links=%d", len(d.calendarSubscriptions), len(d.calendarPublicLinks))
	}
}

func TestCalendarSharingUIPanelSaveAndActions(t *testing.T) {
	d := &fakeDir{
		authOK:               true,
		uid:                  7,
		roles:                []directory.AdminRole{{Role: directory.AdminSystem}},
		calendarSharing:      directory.DefaultCalendarSharingSettings(),
		calendarSharingFound: true,
		calendarSubscriptions: []directory.CalendarSubscription{
			{ID: 5, UserEmail: "alice@acme.test", Name: "Ext", URL: "https://example.test/ext.ics", LastStatus: "ok"},
		},
		calendarPublicLinks: []directory.CalendarPublicLink{
			{ID: 6, UserEmail: "alice@acme.test", Label: "Public", TokenPrefix: "tok12345", DetailLevel: "availability"},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/limits", session), http.StatusOK, "limits page")
	wantContains(t, page, `/admin/ui/limits/calendar-sharing`, "calendar sharing form missing")
	wantContains(t, page, `tok12345...`, "public link token prefix missing")

	form := url.Values{
		"subscriptions_enabled":            {"1"},
		"subscription_min_refresh_sec":     {"180"},
		"subscription_default_refresh_sec": {"900"},
		"subscription_max_mb":              {"8"},
		"subscription_max_per_user":        {"7"},
		"public_sharing_enabled":           {"1"},
		"public_max_detail_level":          {"limited"},
		"public_max_links_per_user":        {"4"},
	}
	req := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/limits/calendar-sharing", bytes.NewBufferString(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(csrfHeader, csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "ui save calendar sharing")
	savedHTML := wantBody(t, resp, http.StatusOK, "ui save")
	wantContains(t, savedHTML, "Calendar sharing settings saved.", "save confirmation missing")
	if d.calendarSharing.PublicMaxDetailLevel != directory.CalendarDetailLimited || d.calendarSharing.SubscriptionMaxBytes != 8<<20 {
		t.Fatalf("saved UI settings mismatch: %+v", d.calendarSharing)
	}
}
