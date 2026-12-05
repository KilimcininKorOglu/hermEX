package webmailapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// failingProfileDir is a directory whose profile writes fail, the way a database
// outage or a refused value does.
type failingProfileDir struct {
	directory.StaticAccounts
	propsErr, localeErr error
}

func (f failingProfileDir) SetUserProperties(string, map[uint32]string) (bool, error) {
	return false, f.propsErr
}

func (f failingProfileDir) SetUserLocale(string, string, string) (bool, error) {
	return false, f.localeErr
}

// unreadableLocaleDir answers the forced-change gate's read (the first) with
// an unflagged account and every later locale read with an error, and records
// any locale write it receives.
type unreadableLocaleDir struct {
	directory.StaticAccounts
	wrote *bool
	reads *int
}

func (u unreadableLocaleDir) GetUser(string) (directory.UserDetail, bool, error) {
	*u.reads++
	if *u.reads == 1 {
		return directory.UserDetail{}, true, nil
	}
	return directory.UserDetail{}, false, errors.New("db down")
}

func (u unreadableLocaleDir) SetUserLocale(string, string, string) (bool, error) {
	*u.wrote = true
	return true, nil
}

// TestProfileLocaleReadFailure proves a locale the directory could not read is
// neither written back empty nor hidden: a timezone-only change would otherwise
// store the unread language as "", and the profile read would show "follow the
// device" with no trace of the failure.
func TestProfileLocaleReadFailure(t *testing.T) {
	sink := withSink(t)
	mbox := filepath.Join(t.TempDir(), "alice")
	secret := []byte("profile-locale-secret")
	accounts := directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: mbox}}
	wrote, reads := false, 0
	srv := NewServer(unreadableLocaleDir{StaticAccounts: accounts, wrote: &wrote, reads: &reads}, accounts, nil, "mail.hermex.test", secret, "", false)

	if rec := putProfile(t, srv, secret, mbox, `{"timezone":"Europe/Istanbul"}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("PUT timezone with an unreadable locale = %d, want 500", rec.Code)
	}
	if wrote {
		t.Error("the locale was written although the stored language could not be read")
	}
	tz, locale := srv.userLocale("alice@hermex.test")
	if tz != "" || locale != "" {
		t.Errorf("an unreadable locale answered %q/%q, want nothing claimed", tz, locale)
	}
	if _, ok := sink.find("profile-locale-read"); !ok {
		t.Error("a failed locale read left no trace")
	}
}

// putProfile sends PUT /api/v1/profile as alice, whose mailbox is mbox.
func putProfile(t *testing.T, srv *Server, secret []byte, mbox, body string) *httptest.ResponseRecorder {
	t.Helper()
	token, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/profile", strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// TestProfilePhoneticDisplayNameRoundTrip verifies PUT and GET /api/v1/profile
// persist phonetic_display_name to PidTagAddressBookPhoneticDisplayName.
func TestProfilePhoneticDisplayNameRoundTrip(t *testing.T) {
	dir := &recordingProfileDir{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: filepath.Join(t.TempDir(), "alice")}},
		props:          map[uint32]string{},
	}
	secret := []byte("profile-phonetic-secret")
	srv := NewServer(dir, dir.StaticAccounts, nil, "mail.hermex.test", secret, "", false)
	rec := putProfile(t, srv, secret, dir.StaticAccounts["alice@hermex.test"].MailboxPath, `{"phonetic_display_name":"Arisu"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT profile = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if dir.props[0x8C92001F] != "Arisu" {
		t.Errorf("stored 0x8C92001F = %q, want Arisu", dir.props[0x8C92001F])
	}
}

type recordingProfileDir struct {
	directory.StaticAccounts
	props map[uint32]string
}

func (r *recordingProfileDir) GetUserProperties(string) (map[uint32]string, error) {
	return r.props, nil
}

func (r *recordingProfileDir) SetUserProperties(username string, updates map[uint32]string) (bool, error) {
	if username == "" {
		return false, errors.New("empty username")
	}
	for k, v := range updates {
		if strings.TrimSpace(v) == "" {
			delete(r.props, k)
			continue
		}
		r.props[k] = v
	}
	return true, nil
}

// TestProfileSaveReportsAFailedWrite proves a profile change that was not stored
// is not answered as saved. Each field family has its own store (directory
// properties, the users row, the mailbox settings blob), and a failure in any of
// them must reach the user as an error, not a 200 carrying the old values.
func TestProfileSaveReportsAFailedWrite(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	secret := []byte("profile-write-secret")
	accounts := directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: mbox}}
	dir := failingProfileDir{StaticAccounts: accounts, propsErr: errors.New("db down"), localeErr: errors.New("db down")}
	srv := NewServer(dir, accounts, nil, "mail.hermex.test", secret, "", false)

	for _, body := range []string{`{"display_name":"Alice"}`, `{"timezone":"Europe/Istanbul"}`} {
		if rec := putProfile(t, srv, secret, mbox, body); rec.Code != http.StatusInternalServerError {
			t.Errorf("PUT %s with a failing directory = %d, want 500", body, rec.Code)
		}
	}
	// A value the directory refuses is the caller's mistake, not a server fault.
	refused := failingProfileDir{StaticAccounts: accounts, localeErr: directory.ErrInvalidPref}
	refusing := NewServer(refused, accounts, nil, "mail.hermex.test", secret, "", false)
	if rec := putProfile(t, refusing, secret, mbox, `{"timezone":"Mars/Olympus"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("PUT a refused timezone = %d, want 400", rec.Code)
	}
	if rec := putProfile(t, refusing, secret, mbox, `{`); rec.Code != http.StatusBadRequest {
		t.Errorf("PUT a body that is not JSON = %d, want 400", rec.Code)
	}
	// The onboarded flag lives in the mailbox; a missing mailbox cannot hold it.
	gone := filepath.Join(t.TempDir(), "missing")
	if rec := putProfile(t, srv, secret, gone, `{"onboarded":true}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("PUT onboarded without a mailbox = %d, want 500", rec.Code)
	}
}

func TestProfileAndDirectoryOfficeRoundTrip(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	dir := &recordingProfileDir{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: mbox}},
		props:          map[uint32]string{},
	}
	secret := []byte("profile-office-secret")
	srv := NewServer(dir, dir.StaticAccounts, nil, "mail.hermex.test", secret, "", false)

	if rec := putProfile(t, srv, secret, mbox, `{"office":"Istanbul HQ"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"office":"Istanbul HQ"`) {
		t.Fatalf("PUT office = %d (%s)", rec.Code, rec.Body.String())
	}
	if dir.props[uint32(mapi.PrOfficeLocation)] != "Istanbul HQ" {
		t.Fatalf("stored PrOfficeLocation = %q, want Istanbul HQ", dir.props[uint32(mapi.PrOfficeLocation)])
	}
	// Partial update without office keeps stored PrOfficeLocation intact.
	if rec := putProfile(t, srv, secret, mbox, `{"title":"Lead"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"office":"Istanbul HQ"`) {
		t.Fatalf("partial PUT dropped office: %d (%s)", rec.Code, rec.Body.String())
	}
	// Explicit empty office clears PrOfficeLocation.
	if rec := putProfile(t, srv, secret, mbox, `{"office":""}`); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"office"`) {
		t.Fatalf("clear office = %d (%s)", rec.Code, rec.Body.String())
	}
}
