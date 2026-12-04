package webmailapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

type undoSendEnv struct {
	srv      *Server
	aliceDir string
	bobDir   string
	aliceDo  requestFunc
	bobDo    requestFunc
}

func newUndoSendEnv(t *testing.T, delayOverride time.Duration) *undoSendEnv {
	t.Helper()
	aliceDir := freshMailbox(t)
	bobDir := freshMailbox(t)
	accounts := directory.StaticAccounts{
		"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
		"bob@hermex.test":   {Password: "pw", MailboxPath: bobDir},
	}
	secret := []byte("undo-send-test-secret")
	srv := NewServer(accounts, accounts, nil, "mail.hermex.test", secret, "", false)
	srv.undoQueue.delayOverride = delayOverride
	return &undoSendEnv{
		srv:      srv,
		aliceDir: aliceDir,
		bobDir:   bobDir,
		aliceDo:  sessionRequestFunc(t, srv, secret, "alice@hermex.test", aliceDir),
		bobDo:    sessionRequestFunc(t, srv, secret, "bob@hermex.test", bobDir),
	}
}

func sessionRequestFunc(t *testing.T, srv *Server, secret []byte, email, dir string) requestFunc {
	t.Helper()
	token := mustMintToken(t, secret, sessionClaims{
		Email: email, Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix(),
	})
	return func(method, target, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
}

func folderMessageCount(t *testing.T, dir string, fid int64) int {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(fid)
	mustNoErr(t, "list folder messages", err)
	return len(msgs)
}

func waitForFolderCount(t *testing.T, dir string, fid int64, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if folderMessageCount(t, dir, fid) == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	wantEq(t, "folder count after deadline", folderMessageCount(t, dir, fid), want)
}

// TestUndoSendSettingsValidation verifies default delay, valid presets,
// rejection of invalid/adversarial values, and unauthenticated refusal.
func TestUndoSendSettingsValidation(t *testing.T) {
	env := newUndoSendEnv(t, 0)

	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/settings/undo-send", nil)
	unauthRec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(unauthRec, unauthReq)
	wantStatus(t, "unauthenticated get", unauthRec, http.StatusUnauthorized)

	def := okBody[undoSendSettingsJSON](t, "default get", env.aliceDo(http.MethodGet, "/api/v1/settings/undo-send", ""))
	wantEq(t, "default delaySeconds", def.DelaySeconds, 0)

	for _, bad := range []string{`{"delaySeconds":-1}`, `{"delaySeconds":3}`, `{"delaySeconds":15}`, `{"delaySeconds":31}`, `{"delaySeconds":999}`, `{bad`} {
		wantStatus(t, "invalid put "+bad, env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", bad), http.StatusBadRequest)
	}

	for _, sec := range []int{5, 10, 20, 30, 0} {
		payload := `{"delaySeconds":` + strconv.Itoa(sec) + `}`
		saved := okBody[undoSendSettingsJSON](t, "put "+payload, env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", payload))
		wantEq(t, "saved delaySeconds", saved.DelaySeconds, sec)
		got := okBody[undoSendSettingsJSON](t, "get "+payload, env.aliceDo(http.MethodGet, "/api/v1/settings/undo-send", ""))
		wantEq(t, "persisted delaySeconds", got.DelaySeconds, sec)
	}
}

// TestUndoSendCancelPreservesDraft proves canceling during the undo window
// halts delivery, cleans up any old source draft, saves a full draft including
// Bcc, and refuses cross-user or duplicate undo calls.
func TestUndoSendCancelPreservesDraft(t *testing.T) {
	env := newUndoSendEnv(t, 5*time.Second)
	okBody[undoSendSettingsJSON](t, "enable undo", env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", `{"delaySeconds":5}`))

	oldDraft := okBody[struct {
		ID string `json:"id"`
	}](t, "create draft", env.aliceDo(http.MethodPost, "/api/v1/mail/draft", `{"to":["bob@hermex.test"],"subject":"Draft S","body":"old"}`))

	sendBody := `{"to":["bob@hermex.test"],"bcc":["alice@hermex.test"],"subject":"Hold on","body":"secret note","draftId":"` + oldDraft.ID + `"}`
	sendRes := okBody[struct {
		OK          bool   `json:"ok"`
		UndoPending bool   `json:"undoPending"`
		UndoID      string `json:"undoId"`
		UndoSeconds int    `json:"undoSeconds"`
	}](t, "send with undo", env.aliceDo(http.MethodPost, "/api/v1/mail/send", sendBody))
	wantEq(t, "ok", sendRes.OK, true)
	wantEq(t, "undoPending", sendRes.UndoPending, true)
	wantEq(t, "undoSeconds", sendRes.UndoSeconds, 5)
	if sendRes.UndoID == "" {
		t.Fatal("expected non-empty undoId")
	}

	// Cross-user cancel must fail with 404 and leave pending send intact.
	wantStatus(t, "bob cannot cancel alice send", env.bobDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+sendRes.UndoID+`"}`), http.StatusNotFound)
	wantStatus(t, "bad empty id", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":""}`), http.StatusBadRequest)

	undoRes := okBody[struct {
		OK      bool   `json:"ok"`
		DraftID string `json:"draftId"`
	}](t, "alice cancels send", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+sendRes.UndoID+`"}`))
	wantEq(t, "undo ok", undoRes.OK, true)
	wantContains(t, "draftId", undoRes.DraftID, "drafts:")

	// Duplicate cancel must be refused.
	wantStatus(t, "duplicate undo", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+sendRes.UndoID+`"}`), http.StatusNotFound)
	wantEq(t, "bob inbox", folderMessageCount(t, env.bobDir, mapi.PrivateFIDInbox), 0)
	wantEq(t, "alice sent", folderMessageCount(t, env.aliceDir, mapi.PrivateFIDSentItems), 0)
	wantEq(t, "alice drafts", folderMessageCount(t, env.aliceDir, mapi.PrivateFIDDraft), 1)
}

// TestUndoSendDeliversAfterWindowAndRejectsLateUndo proves un-canceled sends
// deliver automatically after the window expires, file Sent Items, and return
// 404 to subsequent undo calls.
func TestUndoSendDeliversAfterWindowAndRejectsLateUndo(t *testing.T) {
	env := newUndoSendEnv(t, 40*time.Millisecond)
	okBody[undoSendSettingsJSON](t, "enable undo", env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", `{"delaySeconds":5}`))

	sendRes := okBody[struct {
		UndoPending bool   `json:"undoPending"`
		UndoID      string `json:"undoId"`
	}](t, "send with short window", env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"Delayed","body":"delivered"}`))
	wantEq(t, "undoPending", sendRes.UndoPending, true)

	waitForFolderCount(t, env.bobDir, mapi.PrivateFIDInbox, 1)
	waitForFolderCount(t, env.aliceDir, mapi.PrivateFIDSentItems, 1)
	wantStatus(t, "late undo refused", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+sendRes.UndoID+`"}`), http.StatusNotFound)
}

// TestUndoSendDisabledDeliversImmediately verifies delay=0 preserves immediate
// delivery without setting undoPending.
func TestUndoSendDisabledDeliversImmediately(t *testing.T) {
	env := newUndoSendEnv(t, 5*time.Second)
	res := okBody[struct {
		OK          bool `json:"ok"`
		UndoPending bool `json:"undoPending"`
	}](t, "immediate send", env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"Now","body":"immediate"}`))
	wantEq(t, "ok", res.OK, true)
	wantEq(t, "undoPending", res.UndoPending, false)
	wantEq(t, "bob inbox", folderMessageCount(t, env.bobDir, mapi.PrivateFIDInbox), 1)
}

// TestUndoSendRawCancelAndFlush verifies /api/v1/mail/send-raw respects Undo Send
// and FlushPendingUndo delivers any remaining queued sends at shutdown.
func TestUndoSendRawCancelAndFlush(t *testing.T) {
	env := newUndoSendEnv(t, 5*time.Second)
	okBody[undoSendSettingsJSON](t, "enable undo", env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", `{"delaySeconds":10}`))

	rawMIME := "From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Raw\r\n\r\nhello\r\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(rawMIME))
	rawRes := okBody[struct {
		UndoPending bool   `json:"undoPending"`
		UndoID      string `json:"undoId"`
	}](t, "raw send with undo", env.aliceDo(http.MethodPost, "/api/v1/mail/send-raw", `{"raw":"`+b64+`","to":["bob@hermex.test"]}`))
	wantEq(t, "raw undoPending", rawRes.UndoPending, true)
	okBody[struct {
		OK bool `json:"ok"`
	}](t, "cancel raw", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+rawRes.UndoID+`"}`))
	wantEq(t, "bob inbox after raw cancel", folderMessageCount(t, env.bobDir, mapi.PrivateFIDInbox), 0)

	// Queue a normal send and flush at shutdown.
	queued := okBody[struct {
		UndoID string `json:"undoId"`
	}](t, "queue before shutdown", env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"Flush","body":"shutting down"}`))
	mustNoErr(t, "flush pending undo", env.srv.FlushPendingUndo())
	wantEq(t, "bob inbox after flush", folderMessageCount(t, env.bobDir, mapi.PrivateFIDInbox), 1)
	wantStatus(t, "undo after flush", env.aliceDo(http.MethodPost, "/api/v1/mail/undo-send", `{"id":"`+queued.UndoID+`"}`), http.StatusNotFound)
}

type fakeUndoDLPDir struct {
	rules []directory.DLPRule
}

func (f fakeUndoDLPDir) ListActiveDLPRules() ([]directory.DLPRule, error) { return f.rules, nil }
func (fakeUndoDLPDir) DomainScope(domain string) (int64, int64, bool, error) {
	return 1, 1, true, nil
}
func (fakeUndoDLPDir) DomainOrgAdminEmails(domainID int64) ([]string, error)  { return nil, nil }
func (fakeUndoDLPDir) RecordDLPIncident(directory.DLPIncident) (int64, error) { return 1, nil }
func (fakeUndoDLPDir) EnqueueModeration(directory.ModerationEntry) (int64, error) {
	return 1, nil
}
func (fakeUndoDLPDir) GetModerationSettings() (directory.ModerationSettings, bool, error) {
	return directory.ModerationSettings{}, false, nil
}
func (fakeUndoDLPDir) DecideModeration(int64, string, string, string, string, int64) (bool, error) {
	return false, nil
}

// TestUndoSendPendingCapAndDLPPrecheck verifies per-user pending send limits
// return 429 and blocking DLP rules reject before queuing.
func TestUndoSendPendingCapAndDLPPrecheck(t *testing.T) {
	env := newUndoSendEnv(t, 5*time.Second)
	env.srv.undoQueue.maxPerUser = 2
	okBody[undoSendSettingsJSON](t, "enable undo", env.aliceDo(http.MethodPut, "/api/v1/settings/undo-send", `{"delaySeconds":5}`))

	for i := 0; i < 2; i++ {
		wantStatus(t, "queue "+strconv.Itoa(i), env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"S","body":"B"}`), http.StatusOK)
	}
	wantStatus(t, "cap exceeded", env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"S","body":"B"}`), http.StatusTooManyRequests)

	// Reset cap and test immediate DLP block rejection before queuing.
	env.srv.undoQueue.maxPerUser = 20
	mta.EnableDLP(fakeUndoDLPDir{rules: []directory.DLPRule{{
		ID: 1, Name: "BlockSecret", ScopeType: directory.RuleScopeGlobal, Enabled: true, Direction: directory.RuleDirAny,
		Detectors:    directory.DLPDetectors{Keywords: []string{"SECRET-TOKEN"}},
		Action:       directory.DLPActionBlock,
		RejectReason: "blocked by policy",
	}}}, nil, "mail.hermex.test", nil)
	t.Cleanup(func() { mta.EnableDLP(nil, nil, "", nil) })

	dlpRec := env.aliceDo(http.MethodPost, "/api/v1/mail/send", `{"to":["bob@hermex.test"],"subject":"DLP","body":"contains SECRET-TOKEN inside"}`)
	wantStatus(t, "dlp block before undo queue", dlpRec, http.StatusForbidden)
	wantContains(t, "dlp code", dlpRec.Body.String(), "dlp_blocked")
}
