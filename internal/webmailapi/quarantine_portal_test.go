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
)

type portalFakeAuth struct {
	userPolicy string
	avItems    []directory.QuarantineRecord
	reqWon     bool
	rules      [][3]string
	reports    map[int64]directory.PhishingReport
	raws       map[int64][]byte
	arfTargets []string
	nextRepID  int64
	settings   directory.AVQuarantineSettings
}

func (p *portalFakeAuth) Authenticate(string, string) (string, bool) { return "/tmp", true }

func (p *portalFakeAuth) ListUserAVQuarantine(email string, _ int) ([]directory.QuarantineRecord, error) {
	var out []directory.QuarantineRecord
	for _, r := range p.avItems {
		if avRecordOwnedByUser(r, email) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (p *portalFakeAuth) GetQuarantine(id int64) (directory.QuarantineRecord, bool, error) {
	for _, r := range p.avItems {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.QuarantineRecord{}, false, nil
}

func (p *portalFakeAuth) RequestAVQuarantineRelease(id int64, requester, reason string, when int64) (bool, error) {
	for i := range p.avItems {
		if p.avItems[i].ID == id && p.avItems[i].Status == directory.AVStatusHeld &&
			(p.avItems[i].ReleaseRequestStatus == "" || p.avItems[i].ReleaseRequestStatus == directory.AVReqDenied) {
			p.avItems[i].ReleaseRequestStatus = directory.AVReqPending
			p.avItems[i].ReleaseRequestedBy = requester
			p.avItems[i].ReleaseRequestReason = reason
			p.avItems[i].ReleaseRequestedAt = when
			p.reqWon = true
			return true, nil
		}
	}
	return false, nil
}

func (p *portalFakeAuth) EffectiveDomainAVUserPolicy(string) (string, error) {
	if p.userPolicy == "" {
		return directory.AVUserPolicyRequestRelease, nil
	}
	return p.userPolicy, nil
}

func (p *portalFakeAuth) GetAVQuarantineSettings() (directory.AVQuarantineSettings, error) {
	return p.settings, nil
}

func (p *portalFakeAuth) DomainID(string) (int64, bool, error) { return 1, true, nil }

func (p *portalFakeAuth) CreatePhishingReport(r directory.PhishingReport, raw []byte) (int64, error) {
	p.nextRepID++
	r.ID = p.nextRepID
	r.Status = directory.PhishStatusOpen
	if p.reports == nil {
		p.reports = map[int64]directory.PhishingReport{}
	}
	if p.raws == nil {
		p.raws = map[int64][]byte{}
	}
	p.reports[r.ID] = r
	p.raws[r.ID] = raw
	return r.ID, nil
}

func (p *portalFakeAuth) MarkPhishingReportARFSent(id int64, target string) error {
	r := p.reports[id]
	r.ARFSent = true
	r.ARFTarget = target
	p.reports[id] = r
	p.arfTargets = append(p.arfTargets, target)
	return nil
}

func (p *portalFakeAuth) ListRecipientRules(string) ([]directory.RecipientRule, error) {
	return nil, nil
}

func (p *portalFakeAuth) SetRecipientRule(user, pattern, action string) error {
	p.rules = append(p.rules, [3]string{user, pattern, action})
	return nil
}

func (p *portalFakeAuth) DeleteRecipientRule(string, string) (bool, error) { return true, nil }

func portalTestSetup(t *testing.T) (srv *Server, auth *portalFakeAuth, aliceDir, secopsDir string, doAlice func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	aliceDir = freshMailbox(t)
	secopsDir = freshMailbox(t)
	auth = &portalFakeAuth{
		userPolicy: directory.AVUserPolicyRequestRelease,
		settings: directory.AVQuarantineSettings{
			RetainDays:               30,
			UserAVPolicy:             directory.AVUserPolicyRequestRelease,
			PhishingReportingMailbox: "secops@hermex.test",
			PhishingARFEnabled:       true,
		},
		avItems: []directory.QuarantineRecord{
			{
				ID: 101,
				QuarantineEntry: directory.QuarantineEntry{
					Direction: "inbound", MailFrom: "sender@ext.test", Recipients: []string{"alice@hermex.test"},
					Subject: "Held Invoice", VirusName: "Eicar-Test", InfectedFile: "inv.exe", SizeBytes: 120, CreatedAt: 1000,
				},
				Status: directory.AVStatusHeld,
			},
			{
				ID: 102,
				QuarantineEntry: directory.QuarantineEntry{
					Direction: "inbound", MailFrom: "sender@ext.test", Recipients: []string{"bob@hermex.test"},
					Subject: "Bobs Virus", VirusName: "Eicar-Test", SizeBytes: 120, CreatedAt: 1001,
				},
				Status: directory.AVStatusHeld,
			},
		},
	}
	accs := directory.StaticAccounts{
		"alice@hermex.test":  {MailboxPath: aliceDir},
		"secops@hermex.test": {MailboxPath: secopsDir},
	}
	secret := []byte("portal-test-secret")
	srv = NewServer(auth, accs, nil, "mail.hermex.test", secret, "", false)
	doAlice = func(method, path, body string) *httptest.ResponseRecorder {
		tok := mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: aliceDir, Exp: time.Now().Add(time.Hour).Unix()})
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, auth, aliceDir, secopsDir, doAlice
}

func TestQuarantinePortalSpamAndAVWorkflow(t *testing.T) {
	srv, auth, aliceDir, _, doAlice := portalTestSetup(t)
	st := openMailbox(t, aliceDir)
	j1, err := st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: ham@partner.test\r\nSubject: Ham\r\n\r\nhi\r\n"), time.Now(), 0)
	mustNoErr(t, "append spam 1", err)
	j2, err := st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: junk@bad.test\r\nSubject: DropMe\r\n\r\nbye\r\n"), time.Now(), 0)
	mustNoErr(t, "append spam 2", err)
	mustClose(t, st)

	// Unauthenticated request rejected cleanly.
	unauth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/v1/quarantine/summary", nil))
	wantStatus(t, "unauth summary", unauth, http.StatusUnauthorized)

	// Summary sees 2 spam + 1 owned AV held item.
	sum := doAlice(http.MethodGet, "/api/v1/quarantine/summary", "")
	wantStatus(t, "summary", sum, http.StatusOK)
	wantContains(t, "summary counts", sum.Body.String(), `"spam_count":2`)
	wantContains(t, "summary av count", sum.Body.String(), `"av_count":1`)

	// Spam release + allow_sender moves to inbox and creates personal allow rule.
	rel := doAlice(http.MethodPost, "/api/v1/quarantine/spam/release", `{"ids":["spam:`+u32s(j1.UID)+`"],"allow_sender":true}`)
	wantStatus(t, "spam release", rel, http.StatusOK)
	wantContains(t, "allowed sender returned", rel.Body.String(), `ham@partner.test`)
	if len(auth.rules) != 1 || auth.rules[0][2] != directory.SenderAllow {
		t.Fatalf("expected personal allow rule, got %+v", auth.rules)
	}

	// Spam delete removes remaining junk item.
	del := doAlice(http.MethodPost, "/api/v1/quarantine/spam/delete", `{"ids":["spam:`+u32s(j2.UID)+`"]}`)
	wantStatus(t, "spam delete", del, http.StatusOK)
	wantContains(t, "deleted count", del.Body.String(), `"deleted":1`)

	// AV list rejects ?owner= IDOR attempt and never shows Bob's AV item 102.
	idorOwner := doAlice(http.MethodGet, "/api/v1/quarantine/av?owner=bob@hermex.test", "")
	wantStatus(t, "av list foreign owner refused", idorOwner, http.StatusForbidden)
	avList := doAlice(http.MethodGet, "/api/v1/quarantine/av", "")
	wantStatus(t, "av list", avList, http.StatusOK)
	if strings.Contains(avList.Body.String(), `"id":102`) || !strings.Contains(avList.Body.String(), `"id":101`) {
		t.Fatalf("av list scoping failure: %s", avList.Body.String())
	}

	// Foreign AV request-release blocked (403); own works once, duplicates return 409.
	wantStatus(t, "foreign av request", doAlice(http.MethodPost, "/api/v1/quarantine/av/102/request-release", `{"reason":"please"}`), http.StatusForbidden)
	wantStatus(t, "own av request", doAlice(http.MethodPost, "/api/v1/quarantine/av/101/request-release", `{"reason":"needed invoice"}`), http.StatusOK)
	wantStatus(t, "duplicate av request", doAlice(http.MethodPost, "/api/v1/quarantine/av/101/request-release", `{"reason":"again"}`), http.StatusConflict)

	// Under admin_only policy, AV items are hidden and request-release is 403.
	auth.userPolicy = directory.AVUserPolicyAdminOnly
	avHidden := doAlice(http.MethodGet, "/api/v1/quarantine/av", "")
	wantContains(t, "admin_only hides items", avHidden.Body.String(), `"items":[]`)
	wantStatus(t, "admin_only request-release 403", doAlice(http.MethodPost, "/api/v1/quarantine/av/101/request-release", `{"reason":"x"}`), http.StatusForbidden)
}

func TestReportPhishingSpamAndNotSpamWithARF(t *testing.T) {
	_, auth, aliceDir, secopsDir, doAlice := portalTestSetup(t)
	st := openMailbox(t, aliceDir)
	msg, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: phish@evil.test\r\nTo: alice@hermex.test\r\nSubject: Urgent Reset\r\n\r\nClick link\r\n"), time.Now(), 0)
	mustNoErr(t, "append phishing sample", err)
	spamMsg, err := st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: promo@good.test\r\nTo: alice@hermex.test\r\nSubject: Legit Receipt\r\n\r\nInvoice\r\n"), time.Now(), 0)
	mustNoErr(t, "append false positive sample", err)
	mustClose(t, st)

	// Report Phishing: persists report + raw, sends RFC 5965 ARF to secops@hermex.test,
	// blocks sender personally, and moves email to trash.
	res := doAlice(http.MethodPost, "/api/v1/mail/report-phishing", `{"id":"inbox:`+u32s(msg.UID)+`","comment":"spoofed bank","block_sender":true}`)
	wantStatus(t, "report phishing", res, http.StatusOK)
	var phishResp map[string]any
	mustNoErr(t, "decode report resp", json.Unmarshal(res.Body.Bytes(), &phishResp))
	if phishResp["arf_sent"] != true || phishResp["moved_to"] != "trash" || phishResp["rule_updated"] != "block" {
		t.Fatalf("unexpected phishing report response: %v", phishResp)
	}

	// Verify RFC 5965 ARF email landed in secops@hermex.test Inbox.
	secSt := openMailbox(t, secopsDir)
	secMsgs, err := secSt.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list secops inbox", err)
	wantEq(t, "secops arf count", len(secMsgs), 1)
	arfRaw, err := secSt.GetMessageRaw(int64(mapi.PrivateFIDInbox), secMsgs[0].UID)
	mustNoErr(t, "read secops arf", err)
	mustClose(t, secSt)
	wantContains(t, "ARF feedback report header", string(arfRaw), "Feedback-Type: fraud")

	// Report Not Spam: creates not_spam report, adds personal allow rule, moves to inbox.
	notSpam := doAlice(http.MethodPost, "/api/v1/mail/report-not-spam", `{"id":"spam:`+u32s(spamMsg.UID)+`","allow_sender":true}`)
	wantStatus(t, "report not-spam", notSpam, http.StatusOK)
	wantContains(t, "moved not-spam to inbox", notSpam.Body.String(), `"moved_to":"inbox"`)
	if len(auth.reports) != 2 {
		t.Fatalf("expected 2 stored reports, got %d", len(auth.reports))
	}
}

func u32s(v uint32) string {
	return json.Number(string(rune('0'))).String()[:0] + func(u uint32) string {
		if u == 0 {
			return "0"
		}
		var b [16]byte
		i := len(b)
		for u > 0 {
			i--
			b[i] = byte('0' + u%10)
			u /= 10
		}
		return string(b[i:])
	}(v)
}
