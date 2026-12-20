package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

type fakeRoomKioskDir struct {
	policy   directory.RoomKioskSettings
	configs  map[string]directory.RoomKioskConfig
	checkins map[string]directory.RoomMeetingCheckin
	catalog  map[int64]directory.CateringCatalogItem
	requests map[int64]directory.RoomServiceRequest
	nextID   int64
	rooms    map[string]string
	galRooms []directory.GALEntry
}

func newFakeRoomKioskDir(roomEmail, roomDir string) *fakeRoomKioskDir {
	return &fakeRoomKioskDir{
		policy:   directory.DefaultRoomKioskSettings(),
		configs:  map[string]directory.RoomKioskConfig{},
		checkins: map[string]directory.RoomMeetingCheckin{},
		catalog:  map[int64]directory.CateringCatalogItem{},
		requests: map[int64]directory.RoomServiceRequest{},
		nextID:   1,
		rooms:    map[string]string{roomEmail: roomDir},
		galRooms: []directory.GALEntry{{Address: roomEmail, DisplayName: "Boardroom", DisplayType: 7, Capacity: 12}},
	}
}

func (f *fakeRoomKioskDir) Authenticate(_, _ string) (string, bool) { return "", false }
func (f *fakeRoomKioskDir) Resolve(addr string) (string, bool) {
	p, ok := f.rooms[addr]
	return p, ok
}
func (f *fakeRoomKioskDir) ListRooms(_ string) ([]directory.GALEntry, error) {
	return f.galRooms, nil
}
func (f *fakeRoomKioskDir) ListAllRooms() ([]directory.GALEntry, error) {
	return f.galRooms, nil
}
func (f *fakeRoomKioskDir) GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error) {
	return f.policy, true, nil
}
func (f *fakeRoomKioskDir) GetRoomKioskConfig(roomEmail string) (directory.RoomKioskConfig, bool, error) {
	c, ok := f.configs[roomEmail]
	return c, ok, nil
}
func (f *fakeRoomKioskDir) GetRoomKioskConfigBySlug(slug string) (directory.RoomKioskConfig, bool, error) {
	for _, c := range f.configs {
		if c.Slug == slug {
			return c, true, nil
		}
	}
	return directory.RoomKioskConfig{}, false, nil
}
func (f *fakeRoomKioskDir) ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error) {
	out := make([]directory.RoomKioskConfig, 0, len(f.configs))
	for _, c := range f.configs {
		out = append(out, c)
	}
	return out, nil
}
func (f *fakeRoomKioskDir) UpsertRoomMeetingCheckin(rec directory.RoomMeetingCheckin) (directory.RoomMeetingCheckin, error) {
	key := rec.RoomEmail + "|" + rec.ICalUID + "|" + time.Unix(rec.OccurrenceStart, 0).UTC().Format(time.RFC3339)
	rec.ID = f.nextID
	f.nextID++
	f.checkins[key] = rec
	return rec, nil
}
func (f *fakeRoomKioskDir) GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (directory.RoomMeetingCheckin, bool, error) {
	key := roomEmail + "|" + icalUID + "|" + time.Unix(occStart, 0).UTC().Format(time.RFC3339)
	rec, ok := f.checkins[key]
	return rec, ok, nil
}
func (f *fakeRoomKioskDir) ListRoomMeetingCheckins(roomEmail string, _ int) ([]directory.RoomMeetingCheckin, error) {
	out := []directory.RoomMeetingCheckin{}
	for _, rec := range f.checkins {
		if roomEmail == "" || rec.RoomEmail == roomEmail {
			out = append(out, rec)
		}
	}
	return out, nil
}
func (f *fakeRoomKioskDir) TryClaimRoomAutoRelease(rec directory.RoomMeetingCheckin) (bool, error) {
	key := rec.RoomEmail + "|" + rec.ICalUID + "|" + time.Unix(rec.OccurrenceStart, 0).UTC().Format(time.RFC3339)
	if _, exists := f.checkins[key]; exists {
		return false, nil
	}
	rec.Status = directory.RoomCheckinStatusReleased
	f.checkins[key] = rec
	return true, nil
}
func (f *fakeRoomKioskDir) ListCateringCatalogItems(_ int64, activeOnly bool) ([]directory.CateringCatalogItem, error) {
	out := []directory.CateringCatalogItem{}
	for _, it := range f.catalog {
		if !activeOnly || it.Active {
			out = append(out, it)
		}
	}
	return out, nil
}
func (f *fakeRoomKioskDir) GetCateringCatalogItem(id int64) (directory.CateringCatalogItem, bool, error) {
	it, ok := f.catalog[id]
	return it, ok, nil
}
func (f *fakeRoomKioskDir) CreateRoomServiceRequest(req directory.RoomServiceRequest) (int64, error) {
	id := f.nextID
	f.nextID++
	req.ID = id
	f.requests[id] = req
	return id, nil
}
func (f *fakeRoomKioskDir) GetRoomServiceRequest(id int64) (directory.RoomServiceRequest, bool, error) {
	r, ok := f.requests[id]
	return r, ok, nil
}
func (f *fakeRoomKioskDir) ListRoomServiceRequests(roomEmail, requesterEmail, status string, _ int) ([]directory.RoomServiceRequest, error) {
	out := []directory.RoomServiceRequest{}
	for _, r := range f.requests {
		if roomEmail != "" && r.RoomEmail != roomEmail {
			continue
		}
		if requesterEmail != "" && r.RequesterEmail != requesterEmail {
			continue
		}
		if status != "" && r.Status != status {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeRoomKioskDir) UpdateRoomServiceRequestStatus(id int64, status string) (bool, error) {
	r, ok := f.requests[id]
	if !ok {
		return false, nil
	}
	r.Status = status
	f.requests[id] = r
	return true, nil
}
func (f *fakeRoomKioskDir) AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) ([]directory.RoomServiceRequest, error) {
	out := []directory.RoomServiceRequest{}
	for id, r := range f.requests {
		if r.RoomEmail == roomEmail && r.ICalUID == icalUID && r.OccurrenceStart == occStart && r.Status == directory.RoomServiceStatusRequested {
			r.Status = directory.RoomServiceStatusAutoCancelled
			f.requests[id] = r
			out = append(out, r)
		}
	}
	return out, nil
}

func seedPrivateKioskStore(t *testing.T) string {
	t.Helper()
	roomDir := filepath.Join(t.TempDir(), "boardroom")
	st, err := objectstore.Open(roomDir)
	if err != nil {
		t.Fatalf("open room store: %v", err)
	}
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:kiosk-priv-1\r\n" +
		"DTSTART:" + time.Now().UTC().Add(3*time.Hour).Format("20060102T150405Z") + "\r\n" +
		"DTEND:" + time.Now().UTC().Add(4*time.Hour).Format("20060102T150405Z") + "\r\n" +
		"SUMMARY:Confidential Deal\r\nCLASS:PRIVATE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	msg, err := oxcical.Import([]byte(ics), oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	msg.Props.Set(mapi.PrSensitivity, int32(2))
	if _, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), msg); err != nil {
		t.Fatalf("create event: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return roomDir
}

func pairKioskCookie(t *testing.T, h http.Handler, slug, tok string) *http.Cookie {
	t.Helper()
	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/v1/public/rooms/"+slug+"/display", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth display status = %d, want 401", unauth.Code)
	}
	sessReq := httptest.NewRequest(http.MethodPost, "/api/v1/public/rooms/"+slug+"/session", bytes.NewBufferString(`{"token":"`+tok+`"}`))
	sessRec := httptest.NewRecorder()
	h.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK {
		t.Fatalf("session status = %d body=%s", sessRec.Code, sessRec.Body.String())
	}
	cookies := sessRec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != kioskCookieName || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly kiosk cookie, got %+v", cookies)
	}
	return cookies[0]
}

func kioskCookieReq(h http.Handler, ck *http.Cookie, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.AddCookie(ck)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRoomKioskAuthPINRotationAndWorkflow(t *testing.T) {
	roomDir := seedPrivateKioskStore(t)
	pinHash, err := directory.HashRoomKioskPIN("1234")
	if err != nil {
		t.Fatalf("hash pin: %v", err)
	}
	fk := newFakeRoomKioskDir("boardroom@hermex.test", roomDir)
	fk.configs["boardroom@hermex.test"] = directory.RoomKioskConfig{
		RoomEmail: "boardroom@hermex.test", Slug: "boardroom", KioskToken: "tok-initial-64hex",
		KioskEnabled: true, HasPIN: true, PINHash: pinHash, CheckinRequired: true, HidePrivateSubjects: true,
	}
	fk.catalog[1] = directory.CateringCatalogItem{ID: 1, Name: "Tea Service", Active: true}
	srv := NewServer(fk, fk, nil, "mail.hermex.test", []byte("0123456789abcdef0123456789abcdef"), "", false)
	h := srv.Handler()
	ck := pairKioskCookie(t, h, "boardroom", "tok-initial-64hex")

	dispRec := kioskCookieReq(h, ck, http.MethodGet, "/api/v1/public/rooms/boardroom/display", "")
	if dispRec.Code != http.StatusOK || bytes.Contains(dispRec.Body.Bytes(), []byte("Confidential Deal")) {
		t.Fatalf("display unexpected status=%d body=%s", dispRec.Code, dispRec.Body.String())
	}
	if rec := kioskCookieReq(h, ck, http.MethodPost, "/api/v1/public/rooms/boardroom/book-now", `{"pin":"9999","durationMinutes":15}`); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong PIN status = %d, want 403", rec.Code)
	}
	if rec := kioskCookieReq(h, ck, http.MethodPost, "/api/v1/public/rooms/boardroom/book-now", `{"pin":"1234","durationMinutes":15,"subject":"Adhoc"}`); rec.Code != http.StatusCreated {
		t.Fatalf("book-now status = %d body=%s", rec.Code, rec.Body.String())
	}
	cfg := fk.configs["boardroom@hermex.test"]
	cfg.KioskToken = "tok-rotated-new"
	fk.configs["boardroom@hermex.test"] = cfg
	if rec := kioskCookieReq(h, ck, http.MethodGet, "/api/v1/public/rooms/boardroom/display", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("rotated token stale cookie status = %d, want 401", rec.Code)
	}
}

func TestRoomServiceRequestOwnershipEnforced(t *testing.T) {
	roomDir := filepath.Join(t.TempDir(), "boardroom")
	fk := newFakeRoomKioskDir("boardroom@hermex.test", roomDir)
	fk.catalog[1] = directory.CateringCatalogItem{ID: 1, Name: "Water Bottles", Active: true}
	fk.requests[10] = directory.RoomServiceRequest{
		ID:             10,
		RoomEmail:      "boardroom@hermex.test",
		RequesterEmail: "alice@hermex.test",
		RequestType:    directory.RoomServiceTypeCatering,
		ItemName:       "Water Bottles",
		Quantity:       4,
		Status:         directory.RoomServiceStatusRequested,
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := NewServer(fk, fk, nil, "mail.hermex.test", secret, "", false)
	h := srv.Handler()

	tok, err := mintToken(secret, sessionClaims{Email: "bob@hermex.test", Mailbox: roomDir, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rooms/service-requests/10/cancel", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user cancel status = %d, want 403", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
}
