package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/holidays"
	"hermex/internal/objectstore"
)

type holidayFakeStore struct {
	*fakeCalSharingDir
	packs  map[string]holidays.Pack
	events map[string][]holidays.Event
	domDef map[string]bool
	prefs  map[string]struct {
		enabled bool
		color   string
	}
}

func newHolidayFakeStore(base *fakeCalSharingDir) *holidayFakeStore {
	trEvs, ok := holidays.BuiltinEvents("TR", 2026, 2026)
	if !ok {
		panic("missing TR events")
	}
	return &holidayFakeStore{
		fakeCalSharingDir: base,
		packs: map[string]holidays.Pack{
			"TR": {Code: "TR", Name: "Turkey Public Holidays", Timezone: "Europe/Istanbul", DefaultColor: "#e11d48", Source: holidays.SourceBuiltin, Enabled: true, Version: 1, EventCount: len(trEvs)},
		},
		events: map[string][]holidays.Event{"TR": trEvs},
		domDef: map[string]bool{"TR": true},
		prefs: map[string]struct {
			enabled bool
			color   string
		}{},
	}
}

func (f *holidayFakeStore) EffectiveHolidayPacksForUser(_ string) ([]directory.UserHolidayPack, error) {
	out := make([]directory.UserHolidayPack, 0, len(f.packs))
	for code, p := range f.packs {
		if !p.Enabled {
			continue
		}
		isDef := f.domDef[code]
		pref, has := f.prefs[code]
		sub := isDef
		if has {
			sub = pref.enabled
		}
		color := p.DefaultColor
		if pref.color != "" {
			color = pref.color
		}
		out = append(out, directory.UserHolidayPack{Pack: p, Subscribed: sub, IsDefault: isDef, HasUserSet: has, Color: color})
	}
	return out, nil
}

func (f *holidayFakeStore) GetHolidayPack(code string) (holidays.Pack, bool, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return holidays.Pack{}, false, err
	}
	p, ok := f.packs[norm]
	return p, ok, nil
}

func (f *holidayFakeStore) ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return nil, err
	}
	evs := f.events[norm]
	out := make([]holidays.Event, 0, len(evs))
	for _, ev := range evs {
		if startDate != "" && endDate != "" && (ev.EndDate <= startDate || ev.StartDate >= endDate) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (f *holidayFakeStore) SetUserHolidaySubscription(_, code string, enabled bool, color string) error {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return err
	}
	f.prefs[norm] = struct {
		enabled bool
		color   string
	}{enabled: enabled, color: color}
	return nil
}

func newHolidayTestServer(t *testing.T) (*Server, func(method, path, body string, auth bool) *httptest.ResponseRecorder) {
	t.Helper()
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	accs := directory.StaticAccounts{"alice@hermex.test": {MailboxPath: mbox}}
	hdir := newHolidayFakeStore(newFakeCalSharingDir(accs, "Europe/Istanbul"))
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := NewServer(hdir, hdir, nil, "mail.hermex.test", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if auth {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, doReq
}

func TestWebmailHolidayPacksEventsAndICS(t *testing.T) {
	srv, doReq := newHolidayTestServer(t)
	if srv == nil {
		t.Fatal("nil server")
	}
	unauth := doReq(http.MethodGet, "/api/v1/calendar/holidays/packs", "", false)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth packs = %d, want 401", unauth.Code)
	}

	listRec := doReq(http.MethodGet, "/api/v1/calendar/holidays/packs", "", true)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"isDefault":true`) {
		t.Fatalf("list packs = %d %s", listRec.Code, listRec.Body.String())
	}
	assertHolidayEventsOverlay(t, doReq)
	assertHolidayOverrideAndICS(t, doReq)
}

func assertHolidayEventsOverlay(t *testing.T, doReq func(method, path, body string, auth bool) *httptest.ResponseRecorder) {
	t.Helper()
	evRec := doReq(http.MethodGet, "/api/v1/calendar/events?start=2026-04-01T00:00:00Z&end=2026-05-01T00:00:00Z", "", true)
	var evResp struct {
		Events []eventJSON `json:"events"`
	}
	if err := json.Unmarshal(evRec.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	foundTR := false
	for _, ev := range evResp.Events {
		if ev.HolidayCode == "TR" && ev.ReadOnly && ev.BusyStatus != nil && *ev.BusyStatus == 0 {
			foundTR = true
		}
	}
	if !foundTR {
		t.Fatalf("expected TR read-only free holiday event, got: %s", evRec.Body.String())
	}
}

func assertHolidayOverrideAndICS(t *testing.T, doReq func(method, path, body string, auth bool) *httptest.ResponseRecorder) {
	t.Helper()
	hideRec := doReq(http.MethodPut, "/api/v1/calendar/holidays/subscriptions", `{"code":"TR","enabled":false}`, true)
	if hideRec.Code != http.StatusOK || !strings.Contains(hideRec.Body.String(), `"subscribed":false`) {
		t.Fatalf("hide TR = %d %s", hideRec.Code, hideRec.Body.String())
	}
	badRec := doReq(http.MethodPut, "/api/v1/calendar/holidays/subscriptions", `{"code":"../tr","enabled":true}`, true)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid code = %d, want 400", badRec.Code)
	}
	icsRec := doReq(http.MethodGet, "/api/v1/calendar/holidays/packs/TR/ics", "", true)
	if icsRec.Code != http.StatusOK || !strings.Contains(icsRec.Body.String(), "TRANSP:TRANSPARENT") {
		t.Fatalf("ICS download = %d %s", icsRec.Code, icsRec.Body.String())
	}
}
