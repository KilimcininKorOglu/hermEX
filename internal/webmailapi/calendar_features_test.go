package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

type fakeCalSharingDir struct {
	directory.StaticAccounts
	mu       sync.Mutex
	policy   directory.CalendarSharingSettings
	nextSub  int64
	subs     map[int64]directory.CalendarSubscription
	nextPub  int64
	pubs     map[int64]directory.CalendarPublicLink
	pubTok   map[string]int64
	timezone string
}

func newFakeCalSharingDir(accs directory.StaticAccounts, tz string) *fakeCalSharingDir {
	return &fakeCalSharingDir{
		StaticAccounts: accs,
		policy:         directory.DefaultCalendarSharingSettings(),
		subs:           map[int64]directory.CalendarSubscription{},
		pubs:           map[int64]directory.CalendarPublicLink{},
		pubTok:         map[string]int64{},
		timezone:       tz,
	}
}

func (f *fakeCalSharingDir) GetUser(user string) (directory.UserDetail, bool, error) {
	acct, ok := f.StaticAccounts[user]
	if !ok {
		return directory.UserDetail{}, false, nil
	}
	return directory.UserDetail{Username: user, Timezone: f.timezone, Maildir: acct.MailboxPath}, true, nil
}

func (f *fakeCalSharingDir) GetCalendarSharingSettings() (directory.CalendarSharingSettings, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policy, true, nil
}

func (f *fakeCalSharingDir) CreateCalendarSubscription(sub directory.CalendarSubscription) (int64, error) {
	u, err := directory.NormalizeSubscriptionURL(sub.URL)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextSub++
	sub.ID = f.nextSub
	sub.URL = u
	f.subs[sub.ID] = sub
	return sub.ID, nil
}

func (f *fakeCalSharingDir) ListCalendarSubscriptions(userEmail string, includeCache bool) ([]directory.CalendarSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.CalendarSubscription
	for id := int64(1); id <= f.nextSub; id++ {
		s, ok := f.subs[id]
		if !ok || !strings.EqualFold(s.UserEmail, userEmail) {
			continue
		}
		if !includeCache {
			s.CachedICS = nil
		}
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeCalSharingDir) GetCalendarSubscription(id int64, userEmail string) (directory.CalendarSubscription, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok || (userEmail != "" && !strings.EqualFold(s.UserEmail, userEmail)) {
		return directory.CalendarSubscription{}, false, nil
	}
	return s, true, nil
}

func (f *fakeCalSharingDir) UpdateCalendarSubscriptionConfig(id int64, userEmail, name, color string, enabled bool, refreshSec int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok || !strings.EqualFold(s.UserEmail, userEmail) {
		return false, nil
	}
	s.Name, s.Color, s.Enabled, s.RefreshIntervalSec = name, color, enabled, refreshSec
	f.subs[id] = s
	return true, nil
}

func (f *fakeCalSharingDir) UpdateCalendarSubscriptionSync(id int64, u directory.CalendarSubscriptionSyncUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok {
		return nil
	}
	s.ETag, s.LastModified, s.LastSyncAt, s.NextSyncAt = u.ETag, u.LastModified, u.LastSyncAt, u.NextSyncAt
	s.LastStatus, s.LastError = u.LastStatus, u.LastError
	if !u.KeepCache {
		s.EventCount = u.EventCount
		s.CachedICS = append([]byte(nil), u.CachedICS...)
	}
	f.subs[id] = s
	return nil
}

func hasMaskedPrivateAndPublic(events []struct {
	UID        string `json:"uid"`
	Subject    string `json:"subject"`
	BusyStatus string `json:"busyStatus"`
	IsPrivate  bool   `json:"isPrivate"`
}) bool {
	var sawPublic, sawPriv bool
	for i := range events {
		ev := events[i]
		if ev.Subject == "Public Workshop" && ev.BusyStatus != "" && !ev.IsPrivate {
			sawPublic = true
		}
		if ev.IsPrivate && ev.Subject == "" {
			sawPriv = true
		}
	}
	return sawPublic && sawPriv
}

func (f *fakeCalSharingDir) DeleteCalendarSubscription(id int64, userEmail string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok || !strings.EqualFold(s.UserEmail, userEmail) {
		return false, nil
	}
	delete(f.subs, id)
	return true, nil
}

func (f *fakeCalSharingDir) ListDueCalendarSubscriptions(nowUnix int64, limit int) ([]directory.CalendarSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.CalendarSubscription
	for id := int64(1); id <= f.nextSub && len(out) < limit; id++ {
		s, ok := f.subs[id]
		if ok && s.Enabled && s.NextSyncAt <= nowUnix {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeCalSharingDir) CreateCalendarPublicLink(link directory.CalendarPublicLink) (directory.CalendarPublicLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextPub++
	link.ID = f.nextPub
	link.Token = "pubtok-" + strings.Repeat("a", 20) + string(rune('0'+f.nextPub))
	link.TokenPrefix = link.Token[:8]
	link.CreatedAt = time.Now().Unix()
	f.pubs[link.ID] = link
	f.pubTok[link.Token] = link.ID
	return link, nil
}

func (f *fakeCalSharingDir) GetCalendarPublicLinkByID(id int64, userEmail string) (directory.CalendarPublicLink, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.pubs[id]
	if !ok || !strings.EqualFold(l.UserEmail, userEmail) {
		return directory.CalendarPublicLink{}, false, nil
	}
	return l, true, nil
}

func (f *fakeCalSharingDir) GetCalendarPublicLinkByToken(token string) (directory.CalendarPublicLink, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.pubTok[token]
	if !ok {
		return directory.CalendarPublicLink{}, false, nil
	}
	l, ok := f.pubs[id]
	return l, ok, nil
}

func (f *fakeCalSharingDir) ListCalendarPublicLinks(userEmail string) ([]directory.CalendarPublicLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.CalendarPublicLink
	for id := int64(1); id <= f.nextPub; id++ {
		if l, ok := f.pubs[id]; ok && strings.EqualFold(l.UserEmail, userEmail) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (f *fakeCalSharingDir) UpdateCalendarPublicLink(id int64, userEmail, label, detailLevel string, enabled bool, expiresAt int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.pubs[id]
	if !ok || !strings.EqualFold(l.UserEmail, userEmail) {
		return false, nil
	}
	l.Label, l.DetailLevel, l.Enabled, l.ExpiresAt = label, detailLevel, enabled, expiresAt
	f.pubs[id] = l
	return true, nil
}

func (f *fakeCalSharingDir) RotateCalendarPublicLinkToken(id int64, userEmail string) (directory.CalendarPublicLink, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.pubs[id]
	if !ok || !strings.EqualFold(l.UserEmail, userEmail) {
		return directory.CalendarPublicLink{}, false, nil
	}
	delete(f.pubTok, l.Token)
	l.Token = l.Token + "-rot"
	l.TokenPrefix = l.Token[:8]
	f.pubs[id] = l
	f.pubTok[l.Token] = l.ID
	return l, true, nil
}

func (f *fakeCalSharingDir) TouchCalendarPublicLink(id int64, atUnix int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.pubs[id]; ok {
		l.AccessCount++
		l.LastAccessedAt = atUnix
		f.pubs[id] = l
	}
	return nil
}

func (f *fakeCalSharingDir) DeleteCalendarPublicLink(id int64, userEmail string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.pubs[id]
	if !ok || (userEmail != "" && !strings.EqualFold(l.UserEmail, userEmail)) {
		return false, nil
	}
	delete(f.pubTok, l.Token)
	delete(f.pubs, id)
	return true, nil
}

func newTestCalServer(t *testing.T, tz string) (*Server, *fakeCalSharingDir, string, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	accs := directory.StaticAccounts{"alice@hermex.test": {MailboxPath: mbox}}
	dir := newFakeCalSharingDir(accs, tz)
	secret := []byte("cal-features-test-secret")
	srv := NewServer(dir, dir, nil, "mail.hermex.test", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, dir, mbox, doReq
}

func assertCalendarSettingsRange(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder, wantStart, wantEnd, wantDays int) {
	t.Helper()
	rec := doReq(http.MethodGet, "/api/v1/calendar/settings", "")
	wantStatus(t, "get settings", rec, http.StatusOK)
	var cs calendarSettingsJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &cs); err != nil {
		t.Fatal(err)
	}
	if cs.WorkDayStart != wantStart || cs.WorkDayEnd != wantEnd || (wantDays > 0 && len(cs.WorkDays) != wantDays) {
		t.Fatalf("calendar settings = %+v, want %d..%d days=%d", cs, wantStart, wantEnd, wantDays)
	}
}

func TestCalendarSettingsSyncsWorkHoursFAIAndHydrates(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "Europe/Istanbul")
	if srv == nil || dir == nil {
		t.Fatal("nil test server")
	}
	rec := doReq(http.MethodPut, "/api/v1/calendar/settings", `{"workDayStart":8,"workDayEnd":17,"workDays":[1,2,3,4]}`)
	wantStatus(t, "put calendar settings", rec, http.StatusOK)
	assertFAIStoredWorkHours(t, mbox)
	clearStoredWebmailSettings(t, mbox)
	assertCalendarSettingsRange(t, doReq, 8, 17, 4)
}

func TestCalendarWorkHoursFAIPrecedence(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "Europe/Istanbul")
	if srv == nil || dir == nil {
		t.Fatal("nil test server")
	}
	wantStatus(t, "put settings", doReq(http.MethodPut, "/api/v1/calendar/settings", `{"workDayStart":8,"workDayEnd":17,"workDays":[1,2,3,4,5]}`), http.StatusOK)
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	wh := oxcfg.DefaultWorkHours()
	wh.StartMinute, wh.EndMinute = 600, 1140
	if err := st.SetWorkHours(wh); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	assertCalendarSettingsRange(t, doReq, 10, 19, 0)
}

func TestSignatureOWASyncAndAutocompleteDirectory(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "Europe/Istanbul")
	if srv == nil || dir == nil {
		t.Fatal("nil test server")
	}
	wantStatus(t, "post sig", doReq(http.MethodPost, "/api/v1/signatures", `{"name":"Default","body":"<p>Webmail</p>","is_html":true}`), http.StatusOK)
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetOWASignature(oxcfg.OWASignature{HTML: "<p>Updated OWA</p>", AutoAddOnNew: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAutocompleteRecipients([]oxcfg.AutocompleteEntry{{DisplayName: "Ext Contact", Email: "ext@partner.example"}}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	assertWebmailSigAndDir(t, doReq)
}

func assertWebmailSigAndDir(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	sigRec := doReq(http.MethodGet, "/api/v1/signature", "")
	wantStatus(t, "get signature", sigRec, http.StatusOK)
	var sigPayload map[string]string
	if err := json.Unmarshal(sigRec.Body.Bytes(), &sigPayload); err != nil {
		t.Fatal(err)
	}
	if sigPayload["signature"] != "<p>Updated OWA</p>" {
		t.Fatalf("expected OWA FAI signature in response, got %+v", sigPayload)
	}
	dirRec := doReq(http.MethodGet, "/api/v1/directory?q=ext", "")
	wantStatus(t, "get directory", dirRec, http.StatusOK)
	if !strings.Contains(dirRec.Body.String(), "ext@partner.example") {
		t.Fatalf("expected Autocomplete entry in /api/v1/directory, got %s", dirRec.Body.String())
	}
}

func assertFAIStoredWorkHours(t *testing.T, mbox string) {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	wh, found, err := st.GetWorkHours()
	mustClose(t, st)
	if err != nil || !found {
		t.Fatalf("expected WorkHours FAI stored: found=%v err=%v", found, err)
	}
	if wh.StartMinute != 480 || wh.EndMinute != 1020 || len(wh.WorkDays) != 4 || wh.TimeZone.BiasMinutes != -180 {
		t.Fatalf("unexpected FAI WorkHours: %+v", wh)
	}
}

func clearStoredWebmailSettings(t *testing.T, mbox string) {
	t.Helper()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	var clearProps mapi.PropertyValues
	clearProps.Set(mapi.PrWebmailSettings, "{}")
	if err := st.SetStoreProperties(clearProps); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
}

func TestFreeBusyEnrichedAndFindTime(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "UTC")
	if srv == nil || dir == nil {
		t.Fatal("nil server")
	}
	day := time.Date(2026, 6, 19, 0, 0, 0, 0, time.UTC)
	seedBusyBlock(t, mbox, day.Add(9*time.Hour), day.Add(10*time.Hour), mapi.BusyBusy)
	seedBusyBlock(t, mbox, day.Add(10*time.Hour), day.Add(11*time.Hour), mapi.BusyOOF)

	assertEnrichedFreeBusy(t, doReq, day)
	assertFindTimeSuggestion(t, doReq, day)
}

func assertEnrichedFreeBusy(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder, day time.Time) {
	t.Helper()
	q := url.Values{
		"users": {"alice@hermex.test,missing@hermex.test"},
		"start": {day.Add(8 * time.Hour).Format(time.RFC3339)},
		"end":   {day.Add(12 * time.Hour).Format(time.RFC3339)},
	}
	fbRec := doReq(http.MethodGet, "/api/v1/calendar/freebusy?"+q.Encode(), "")
	wantStatus(t, "enriched freebusy", fbRec, http.StatusOK)
	var fbResp struct {
		FreeBusy []freeBusyJSON `json:"freeBusy"`
	}
	if err := json.Unmarshal(fbRec.Body.Bytes(), &fbResp); err != nil {
		t.Fatal(err)
	}
	if len(fbResp.FreeBusy) != 2 || fbResp.FreeBusy[0].Status != "ok" || fbResp.FreeBusy[1].Status != "not_found" {
		t.Fatalf("unexpected statuses: %+v", fbResp.FreeBusy)
	}
	if fbResp.FreeBusy[0].WorkingHours == nil || fbResp.FreeBusy[0].Busy[1].BusyType != "oof" {
		t.Fatalf("expected workingHours and oof busyType: %+v", fbResp.FreeBusy[0])
	}
}

func assertFindTimeSuggestion(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder, day time.Time) {
	t.Helper()
	ftQ := url.Values{
		"users":    {"alice@hermex.test"},
		"start":    {day.Add(9 * time.Hour).Format(time.RFC3339)},
		"end":      {day.Add(12 * time.Hour).Format(time.RFC3339)},
		"duration": {"60"},
	}
	ftRec := doReq(http.MethodGet, "/api/v1/calendar/find-time?"+ftQ.Encode(), "")
	wantStatus(t, "find-time", ftRec, http.StatusOK)
	var ftResp struct {
		Suggestions []timeSuggestionJSON `json:"suggestions"`
	}
	if err := json.Unmarshal(ftRec.Body.Bytes(), &ftResp); err != nil {
		t.Fatal(err)
	}
	if len(ftResp.Suggestions) == 0 || !ftResp.Suggestions[0].AllFree {
		t.Fatalf("expected top all-free suggestion at 11:00Z, got %+v", ftResp.Suggestions)
	}
	if !strings.HasPrefix(ftResp.Suggestions[0].Start, "2026-06-19T11:00:00Z") {
		t.Fatalf("expected 11:00Z first free slot, got %s", ftResp.Suggestions[0].Start)
	}
}

func TestCalendarICSImportModesAndExport(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "UTC")
	if srv == nil || dir == nil || mbox == "" {
		t.Fatal("nil harness")
	}
	ics1 := strings.Join([]string{
		"BEGIN:VCALENDAR", "VERSION:2.0",
		"BEGIN:VEVENT", "UID:imp-uid-1", "SEQUENCE:1",
		"DTSTART:20260710T100000Z", "DTEND:20260710T110000Z",
		"SUMMARY:Initial Review", "END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"

	mustImportCall(t, doReq, icsImportRequest{ICS: ics1, Mode: "skip", DryRun: true}, "import dry-run", 1, 0, 0)
	mustImportCall(t, doReq, icsImportRequest{ICS: ics1, Mode: "skip", DryRun: false}, "import create", 1, 0, 0)
	mustImportCall(t, doReq, icsImportRequest{ICS: ics1, Mode: "skip", DryRun: false}, "import skip", 0, 0, 1)

	ics2 := strings.ReplaceAll(strings.ReplaceAll(ics1, "SEQUENCE:1", "SEQUENCE:2"), "Initial Review", "Updated Review")
	mustImportCall(t, doReq, icsImportRequest{ICS: ics2, Mode: "update"}, "import update seq 2", 0, 1, 0)

	icsOld := strings.ReplaceAll(ics1, "SEQUENCE:1", "SEQUENCE:0")
	mustImportCall(t, doReq, icsImportRequest{ICS: icsOld, Mode: "update"}, "import stale seq skip", 0, 0, 1)
	mustImportCall(t, doReq, icsImportRequest{ICS: ics1, Mode: "duplicate"}, "import duplicate", 1, 0, 0)

	expRec := doReq(http.MethodGet, "/api/v1/calendar/calendars/calendar/ics", "")
	wantStatus(t, "export calendar ics", expRec, http.StatusOK)
	if !strings.Contains(expRec.Body.String(), "SUMMARY:Updated Review") {
		t.Fatalf("exported calendar missing updated event: %s", expRec.Body.String())
	}
}

func mustImportCall(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder, req icsImportRequest, label string, c, u, sk int) {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := doReq(http.MethodPost, "/api/v1/calendar/import", string(payload))
	wantStatus(t, label, rec, http.StatusOK)
	assertImportCounts(t, rec.Body.Bytes(), c, u, sk)
}

func assertImportCounts(t *testing.T, raw []byte, wantCreate, wantUpdate, wantSkip int) {
	t.Helper()
	var res icsImportResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Created != wantCreate || res.Updated != wantUpdate || res.Skipped != wantSkip {
		t.Fatalf("import counts = (c=%d u=%d s=%d), want (c=%d u=%d s=%d)",
			res.Created, res.Updated, res.Skipped, wantCreate, wantUpdate, wantSkip)
	}
}

func TestCalendarSubscriptionsSSRFAndConditional304Sync(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "UTC")
	if mbox == "" {
		t.Fatal("empty mbox")
	}

	// Reject loopback URL when internal access is disallowed.
	badSub := doReq(http.MethodPost, "/api/v1/calendar/subscriptions", `{"name":"Local","url":"http://127.0.0.1:9999/a.ics"}`)
	wantStatus(t, "reject loopback ssrf sub", badSub, http.StatusBadRequest)

	dir.policy.SubscriptionAllowInternal = true
	srv.pushAllowInternal = true
	feedSrv := newTestICSFeedServer(t)

	createBody, marshalErr := json.Marshal(subCreateReq{Name: "Holidays", URL: feedSrv.URL + "/cal.ics", Color: "#10b981"})
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	crRec := doReq(http.MethodPost, "/api/v1/calendar/subscriptions", string(createBody))
	wantStatus(t, "create subscription", crRec, http.StatusCreated)
	created := mustDecodeSub(t, crRec.Body.Bytes())
	if created.LastStatus != "ok" || created.EventCount != 1 {
		t.Fatalf("expected initial sync ok with 1 event, got %+v", created)
	}

	assertSub304AndListedEvents(t, doReq, created.ID)

	dir.policy.SubscriptionAllowInternal = false
	srv.pushAllowInternal = false
	hopClient := newSubscriptionHTTPClient(false)
	if hopResp, rErr := hopClient.Get(feedSrv.URL + "/redirect-internal"); rErr == nil || hopResp != nil {
		t.Fatal("expected ssrf redirect block")
	}
}

func newTestICSFeedServer(t *testing.T) *httptest.Server {
	t.Helper()
	feedBody := strings.Join([]string{
		"BEGIN:VCALENDAR", "VERSION:2.0",
		"BEGIN:VEVENT", "UID:sub-ev-1",
		"DTSTART:20260715T120000Z", "DTEND:20260715T130000Z",
		"SUMMARY:Company Holiday", "END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-internal" {
			http.Redirect(w, r, "http://127.0.0.1:1/bad", http.StatusFound)
			return
		}
		if r.Header.Get("If-None-Match") == `"etag-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"etag-1"`)
		w.WriteHeader(http.StatusOK)
		if n, writeErr := w.Write([]byte(feedBody)); writeErr != nil && n == 0 {
			t.Logf("write feed: %v", writeErr)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func mustDecodeSub(t *testing.T, raw []byte) subJSON {
	t.Helper()
	var s subJSON
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func assertSub304AndListedEvents(t *testing.T, doReq func(string, string, string) *httptest.ResponseRecorder, subID int64) {
	t.Helper()
	syncRec := doReq(http.MethodPost, "/api/v1/calendar/subscriptions/"+int64Str(subID)+"/sync", "")
	wantStatus(t, "manual sync 304", syncRec, http.StatusOK)
	synced := mustDecodeSub(t, syncRec.Body.Bytes())
	if synced.LastStatus != "not_modified" || synced.EventCount != 1 {
		t.Fatalf("expected 304 not_modified keeping 1 event, got %+v", synced)
	}
	evRec := doReq(http.MethodGet, "/api/v1/calendar/events?start=2026-07-01T00:00:00Z&end=2026-07-31T00:00:00Z", "")
	wantStatus(t, "list events with subscription", evRec, http.StatusOK)
	if !strings.Contains(evRec.Body.String(), "Company Holiday") || !strings.Contains(evRec.Body.String(), `"readOnly":true`) {
		t.Fatalf("expected read-only subscription event in listing: %s", evRec.Body.String())
	}
}

func TestPublicCalendarSharePrivacyAndTokenLifecycle(t *testing.T) {
	srv, dir, mbox, doReq := newTestCalServer(t, "Europe/Istanbul")
	if dir == nil {
		t.Fatal("nil dir")
	}

	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	seedPublicAndPrivateCalEvents(t, st)
	mustClose(t, st)

	// Create full-detail link.
	crRec := doReq(http.MethodPost, "/api/v1/calendar/public-links", `{"calendarId":"calendar","label":"Guest","detailLevel":"full"}`)
	wantStatus(t, "create public link", crRec, http.StatusCreated)
	var created publicLinkJSON
	if err := json.Unmarshal(crRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated guest JSON request succeeds, shows public title, and MASKS private event!
	assertPublicGuestJSON(t, srv, created.Token)

	// Guest .ics feed supports ETag + 304 and also scrubs private event.
	icsReq := httptest.NewRequest(http.MethodGet, "/cal/public/"+created.Token+".ics", nil)
	icsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(icsRec, icsReq)
	wantStatus(t, "guest ics feed", icsRec, http.StatusOK)
	if !strings.Contains(icsRec.Body.String(), "Public Workshop") || strings.Contains(icsRec.Body.String(), "Secret Medical") {
		t.Fatalf("guest ics privacy violation: %s", icsRec.Body.String())
	}
	etag := icsRec.Header().Get("ETag")
	ics304Req := httptest.NewRequest(http.MethodGet, "/cal/public/"+created.Token+".ics", nil)
	ics304Req.Header.Set("If-None-Match", etag)
	ics304Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ics304Rec, ics304Req)
	wantStatus(t, "guest ics 304", ics304Rec, http.StatusNotModified)

	// Rotate token invalidates previous token.
	rotRec := doReq(http.MethodPost, "/api/v1/calendar/public-links/"+int64Str(created.ID)+"/rotate", "")
	wantStatus(t, "rotate public link", rotRec, http.StatusOK)
	oldGuest := httptest.NewRequest(http.MethodGet, "/api/v1/public/calendar/"+created.Token, nil)
	oldRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldRec, oldGuest)
	wantStatus(t, "old token 404 after rotate", oldRec, http.StatusNotFound)
}

func assertPublicGuestJSON(t *testing.T, srv *Server, token string) {
	t.Helper()
	guestReq := httptest.NewRequest(http.MethodGet, "/api/v1/public/calendar/"+token, nil)
	guestRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(guestRec, guestReq)
	wantStatus(t, "guest public calendar json", guestRec, http.StatusOK)
	body := guestRec.Body.String()
	if !strings.Contains(body, "Public Workshop") || strings.Contains(body, "Secret Medical") || strings.Contains(body, "Secret Clinic") {
		t.Fatalf("unexpected guest public json privacy/visibility: %s", body)
	}
	var guestPayload struct {
		Events []struct {
			UID        string `json:"uid"`
			Subject    string `json:"subject"`
			BusyStatus string `json:"busyStatus"`
			IsPrivate  bool   `json:"isPrivate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(guestRec.Body.Bytes(), &guestPayload); err != nil {
		t.Fatalf("unmarshal guest public json: %v", err)
	}
	if !hasMaskedPrivateAndPublic(guestPayload.Events) {
		t.Fatalf("expected camelCase isPrivate masked item and public item, got: %s", body)
	}
}

func seedPublicAndPrivateCalEvents(t *testing.T, st *objectstore.Store) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Hour)
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameBusyStatus,
		mapi.NameAppointmentLocation,
		mapi.NameICalUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	tag := func(i int, typ mapi.PropType) mapi.PropTag { return mapi.MakeTag(ids[i], typ) }
	pubProps := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: "Public Workshop"},
		{Tag: tag(0, mapi.PtSysTime), Value: mapi.UnixToNTTime(now.Add(24 * time.Hour))},
		{Tag: tag(1, mapi.PtSysTime), Value: mapi.UnixToNTTime(now.Add(25 * time.Hour))},
		{Tag: tag(2, mapi.PtLong), Value: int32(mapi.BusyBusy)},
		{Tag: tag(3, mapi.PtUnicode), Value: "Hall A"},
		{Tag: tag(4, mapi.PtUnicode), Value: "pub-ev-1"},
	}
	privProps := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: "Secret Medical"},
		{Tag: mapi.PrSensitivity, Value: int32(2)},
		{Tag: tag(0, mapi.PtSysTime), Value: mapi.UnixToNTTime(now.Add(26 * time.Hour))},
		{Tag: tag(1, mapi.PtSysTime), Value: mapi.UnixToNTTime(now.Add(27 * time.Hour))},
		{Tag: tag(2, mapi.PtLong), Value: int32(mapi.BusyBusy)},
		{Tag: tag(3, mapi.PtUnicode), Value: "Secret Clinic"},
		{Tag: tag(4, mapi.PtUnicode), Value: "priv-ev-1"},
	}
	for _, props := range []mapi.PropertyValues{pubProps, privProps} {
		msgID, cErr := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
		if cErr != nil || msgID <= 0 {
			t.Fatalf("CreateMessage seeded event: id=%d err=%v", msgID, cErr)
		}
	}
}

func int64Str(v int64) string {
	return string(bytes.TrimSpace([]byte(json.Number(stringInt(v)))))
}

func stringInt(v int64) string {
	b := []byte{}
	if v == 0 {
		return "0"
	}
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
