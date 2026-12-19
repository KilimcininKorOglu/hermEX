package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/phishsim"
)

type fakeSimAuth struct {
	directory.StaticAccounts
	lookup    directory.PhishingSimTargetLookup
	events    []string
	details   []string
	correlate bool
	reports   int
}

func (f *fakeSimAuth) LookupPhishingSimTargetByToken(token string) (directory.PhishingSimTargetLookup, bool, error) {
	if f.lookup.Token != token {
		return directory.PhishingSimTargetLookup{}, false, nil
	}
	return f.lookup, true, nil
}

func (f *fakeSimAuth) RecordPhishingSimEvent(_ int64, evType, _, _, detail string, _ int64) (bool, error) {
	f.events = append(f.events, evType)
	f.details = append(f.details, detail)
	return true, nil
}

func (f *fakeSimAuth) CorrelatePhishingSimReport(token, messageID, recipient string, _ int64) (directory.PhishingSimTargetLookup, bool, error) {
	if !f.correlate || !strings.EqualFold(recipient, f.lookup.RecipientEmail) {
		return directory.PhishingSimTargetLookup{}, false, nil
	}
	if token == f.lookup.Token || messageID == "<sim-42@hermex.test>" {
		f.events = append(f.events, directory.PhishingSimEventReported)
		return f.lookup, true, nil
	}
	return directory.PhishingSimTargetLookup{}, false, nil
}

func (f *fakeSimAuth) ListUserAVQuarantine(string, int) ([]directory.QuarantineRecord, error) {
	return nil, nil
}

func (f *fakeSimAuth) GetQuarantine(int64) (directory.QuarantineRecord, bool, error) {
	return directory.QuarantineRecord{}, false, nil
}

func (f *fakeSimAuth) RequestAVQuarantineRelease(int64, string, string, int64) (bool, error) {
	return false, nil
}

func (f *fakeSimAuth) EffectiveDomainAVUserPolicy(string) (string, error) {
	return directory.AVUserPolicyRequestRelease, nil
}

func (f *fakeSimAuth) GetAVQuarantineSettings() (directory.AVQuarantineSettings, error) {
	return directory.AVQuarantineSettings{}, nil
}

func (f *fakeSimAuth) DomainID(string) (int64, bool, error) { return 1, true, nil }

func (f *fakeSimAuth) CreatePhishingReport(directory.PhishingReport, []byte) (int64, error) {
	f.reports++
	return int64(f.reports), nil
}

func (f *fakeSimAuth) MarkPhishingReportARFSent(int64, string) error { return nil }

func TestPhishSimLandingAndSubmitNeverStoresPassword(t *testing.T) {
	tok := strings.Repeat("d", 64)
	auth := &fakeSimAuth{
		StaticAccounts: directory.StaticAccounts{},
		lookup: directory.PhishingSimTargetLookup{
			TargetID: 9, CampaignID: 3, CampaignName: "CredTest",
			CampaignStatus: directory.PhishingSimStatusRunning,
			ExpiresAt:      time.Now().Add(time.Hour).Unix(),
			RecipientEmail: "alice@hermex.test", Mode: directory.PhishingSimModeCredentialHarvest,
			Lang: "en", Token: tok, TrainingTitle: "Awareness Check", TrainingBody: "Simulation only",
			RedFlags: []string{"Unknown sender"},
		},
	}
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", []byte("sess-secret"), "", false)

	// Invalid token must return 404.
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, httptest.NewRequest(http.MethodGet, "/phishsim/not-hex", nil))
	wantStatus(t, "malformed token", badRec, http.StatusNotFound)

	// GET returns credential form with strict headers and records click.
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/phishsim/"+tok, nil))
	wantStatus(t, "landing get", getRec, http.StatusOK)
	wantEq(t, "cache-control", getRec.Header().Get("Cache-Control"), "no-store")
	wantEq(t, "x-frame-options", getRec.Header().Get("X-Frame-Options"), "DENY")
	wantContains(t, "credential form", getRec.Body.String(), `autocomplete="off"`)

	// POST with secret password must NOT echo, store, or log the password.
	const secretPass = "TOP_SECRET_PASSWORD_999!"
	postReq := httptest.NewRequest(http.MethodPost, "/phishsim/"+tok+"/submit", strings.NewReader("u=alice&p="+secretPass))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)
	wantStatus(t, "submit post", postRec, http.StatusOK)
	if strings.Contains(postRec.Body.String(), secretPass) {
		t.Fatalf("submitted password echoed in response")
	}
	for i := range auth.details {
		if strings.Contains(auth.details[i], secretPass) {
			t.Fatalf("submitted password leaked into event detail")
		}
	}
	if len(auth.events) != 2 || auth.events[0] != directory.PhishingSimEventClicked || auth.events[1] != directory.PhishingSimEventSubmitted {
		t.Fatalf("unexpected events: %v", auth.events)
	}
}

func TestPhishSimRefusesCancelledAndLinkClickSubmit(t *testing.T) {
	tok := strings.Repeat("e", 64)
	auth := &fakeSimAuth{
		lookup: directory.PhishingSimTargetLookup{
			TargetID: 1, CampaignStatus: directory.PhishingSimStatusCancelled,
			RecipientEmail: "alice@hermex.test", Mode: directory.PhishingSimModeCredentialHarvest,
			Lang: "en", Token: tok, TrainingTitle: "T", TrainingBody: "B",
		},
	}
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", []byte("sess-secret"), "", false)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/phishsim/"+tok, nil))
	wantStatus(t, "cancelled campaign", rec, http.StatusGone)
	if len(auth.events) != 0 {
		t.Fatalf("cancelled campaign recorded event: %v", auth.events)
	}

	auth.lookup.CampaignStatus = directory.PhishingSimStatusRunning
	auth.lookup.Mode = directory.PhishingSimModeLinkClick
	subRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec, httptest.NewRequest(http.MethodPost, "/phishsim/"+tok+"/submit", nil))
	wantStatus(t, "submit on link_click", subRec, http.StatusNotFound)
	if len(auth.events) != 0 {
		t.Fatalf("link_click submit recorded event: %v", auth.events)
	}
}

func TestReportPhishingCorrelatesSimulationWithoutSOCReport(t *testing.T) {
	const alice = "alice@hermex.test"
	tok := strings.Repeat("f", 64)
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	raw := []byte("From: sim@fake.example\r\nTo: " + alice + "\r\nSubject: Urgent\r\nMessage-ID: <sim-42@hermex.test>\r\n" + phishsim.SimulationHeader + ": " + tok + "\r\n\r\nClick here\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoErr(t, "append sim mail", err)
	mustClose(t, st)

	auth := &fakeSimAuth{
		StaticAccounts: directory.StaticAccounts{alice: {Password: "right", MailboxPath: dir}},
		correlate:      true,
		lookup: directory.PhishingSimTargetLookup{
			TargetID: 5, CampaignID: 8, CampaignName: "Q4 Sim",
			RecipientEmail: alice, Token: tok, TrainingTitle: "Great Catch",
		},
	}
	srv := NewServer(auth, auth.StaticAccounts, nil, "mail.hermex.test", []byte("sess-secret"), "", false)
	recLogin := login(t, srv)
	wantStatus(t, "login", recLogin, http.StatusOK)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mail/report-phishing", strings.NewReader(`{"id":"inbox:`+itoaUint32(info.UID)+`"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range recLogin.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	wantStatus(t, "report phishing simulation", rec, http.StatusOK)

	var body map[string]any
	mustNoErr(t, "decode report response", json.Unmarshal(rec.Body.Bytes(), &body))
	if body["simulation"] != true || body["arf_sent"] != false || auth.reports != 0 {
		t.Fatalf("expected simulation correlation without SOC report: body=%v reports=%d", body, auth.reports)
	}
}

func itoaUint32(v uint32) string {
	return string(appendUint(nil, uint64(v)))
}

func appendUint(dst []byte, v uint64) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return append(dst, tmp[i:]...)
}
