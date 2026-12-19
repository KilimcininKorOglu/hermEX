package webmailapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeStructuredCardStore struct {
	directory.StaticAccounts
	settings directory.StructuredCardSettings
	found    bool
}

func (f *fakeStructuredCardStore) Authenticate(user, password string) (string, bool) {
	if password == "" {
		return "", false
	}
	return f.Resolve(user)
}

func (f *fakeStructuredCardStore) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}

func (f *fakeStructuredCardStore) GetStructuredCardSettings() (directory.StructuredCardSettings, bool, error) {
	if !f.found {
		return directory.DefaultStructuredCardSettings(), false, nil
	}
	return f.settings, true, nil
}

func seedCardMail(t *testing.T, dir string, fid int64, extraHdrs string, htmlBody string) string {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer closeStore(st)
	raw := "From: airline@carrier.example\r\nTo: alice@acme.test\r\nSubject: Flight\r\n" +
		extraHdrs +
		"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + htmlBody
	info, err := st.AppendMessage(fid, []byte(raw), time.Now().UTC(), 0)
	mustNoErr(t, "append card mail", err)
	return slugOf(fid) + ":" + strconv.FormatUint(uint64(info.UID), 10)
}

const sampleFlightHTML = `<html><head><script type="application/ld+json">{
	"@context":"https://schema.org","@type":"FlightReservation",
	"reservationNumber":"PNR-777",
	"checkinUrl":"https://carrier.example/checkin",
	"reservationFor":{"@type":"Flight","flightNumber":"TK101","departureAirport":{"iataCode":"IST"},"arrivalAirport":{"iataCode":"AMS"},"departureTime":"2026-12-24T10:00:00Z"}
}</script></head><body><p>Flight details</p></body></html>`

func TestStructuredCardsExtractionAndGuards(t *testing.T) {
	aliceDir := t.TempDir()
	inboxID := seedCardMail(t, aliceDir, int64(mapi.PrivateFIDInbox), "X-Hermex-External: true\r\n", sampleFlightHTML)
	spamID := seedCardMail(t, aliceDir, int64(mapi.PrivateFIDJunk), "", sampleFlightHTML)
	becID := seedCardMail(t, aliceDir, int64(mapi.PrivateFIDInbox), "X-Hermex-BEC-Alert: vip_impersonation\r\n", sampleFlightHTML)

	store := &fakeStructuredCardStore{
		StaticAccounts: directory.StaticAccounts{"alice@acme.test": {MailboxPath: aliceDir}},
		settings:       directory.DefaultStructuredCardSettings(),
		found:          true,
	}
	secret := []byte("structured-card-test-secret-32by")
	srv := NewServer(store, store, nil, "mail.acme.test", secret, "", false)

	assertCardExtractedUnverified(t, srv, secret, aliceDir, inboxID)
	assertCardSuppressed(t, srv, secret, aliceDir, spamID, "spam")
	assertCardSuppressed(t, srv, secret, aliceDir, becID, "bec")

	store.settings.RequireAuthPass = true
	assertCardSuppressed(t, srv, secret, aliceDir, inboxID, "require_auth_pass")

	store.settings.RequireAuthPass = false
	store.settings.AllowExternalActions = false
	assertCardActionsDisabled(t, srv, secret, aliceDir, inboxID)

	store.settings.AllowExternalActions = true
	setShowCardsPref(t, aliceDir, false)
	assertCardSuppressed(t, srv, secret, aliceDir, inboxID, "user_pref_off")
}

func fetchDetail(t *testing.T, srv *Server, secret []byte, aliceDir, msgID string) mailDetailJSON {
	t.Helper()
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodGet, "/api/v1/mail/message?id="+msgID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET message %s = %d: %s", msgID, rec.Code, rec.Body.String())
	}
	var out mailDetailJSON
	mustNoErr(t, "decode detail", json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

func assertCardExtractedUnverified(t *testing.T, srv *Server, secret []byte, aliceDir, msgID string) {
	t.Helper()
	d := fetchDetail(t, srv, secret, aliceDir, msgID)
	if d.StructuredCards == nil || len(d.StructuredCards.Cards) != 1 {
		t.Fatalf("expected 1 structured card, got %+v", d.StructuredCards)
	}
	if d.StructuredCards.AuthVerified {
		t.Fatal("expected unverified external sender flagged authVerified=false")
	}
	if d.StructuredCards.Cards[0].Code != "PNR-777" || len(d.StructuredCards.Cards[0].Actions) != 1 {
		t.Fatalf("unexpected flight card: %+v", d.StructuredCards.Cards[0])
	}
}

func assertCardSuppressed(t *testing.T, srv *Server, secret []byte, aliceDir, msgID, reason string) {
	t.Helper()
	d := fetchDetail(t, srv, secret, aliceDir, msgID)
	if d.StructuredCards != nil {
		t.Fatalf("expected card suppressed for %s, got %+v", reason, d.StructuredCards)
	}
}

func assertCardActionsDisabled(t *testing.T, srv *Server, secret []byte, aliceDir, msgID string) {
	t.Helper()
	d := fetchDetail(t, srv, secret, aliceDir, msgID)
	if d.StructuredCards == nil || len(d.StructuredCards.Cards) != 1 || len(d.StructuredCards.Cards[0].Actions) != 0 {
		t.Fatalf("expected external actions stripped, got %+v", d.StructuredCards)
	}
}

func setShowCardsPref(t *testing.T, dir string, enabled bool) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open existing store", err)
	defer closeStore(st)
	raw, err := json.Marshal(map[string]json.RawMessage{
		"webmailPreferences": json.RawMessage(`{"showStructuredCards":` + strconv.FormatBool(enabled) + `}`),
	})
	mustNoErr(t, "marshal prefs", err)
	var props mapi.PropertyValues
	props.Set(mapi.PrWebmailSettings, string(raw))
	mustNoErr(t, "set PrWebmailSettings", st.SetStoreProperties(props))
}
