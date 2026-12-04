package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedSnoozeMsg(t *testing.T, dir string, fid int64, subject string) uint32 {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	raw := "From: bob@hermex.test\r\nTo: alice@hermex.test\r\nSubject: " + subject + "\r\n\r\nbody\r\n"
	info, err := st.AppendMessage(fid, []byte(raw), time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC), objectstore.FlagSeen)
	mustNoErr(t, "append msg", err)
	return info.UID
}

func verifySnoozeUnauthRejected(t *testing.T, srv *Server) {
	t.Helper()
	paths := []string{"/api/v1/snoozed", "/api/v1/mail/snooze", "/api/v1/mail/unsnooze"}
	for i := range paths {
		method := http.MethodPost
		if paths[i] == "/api/v1/snoozed" {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, paths[i], nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		wantStatus(t, "unauth "+paths[i], rec, http.StatusUnauthorized)
	}
}

func verifySnoozeInvalidRequests(t *testing.T, env *undoSendEnv, msgID, future1 string) {
	t.Helper()
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	tooFar := time.Now().UTC().Add(maxScheduleAhead + 24*time.Hour).Format(time.RFC3339)
	wantStatus(t, "bad json", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{`), http.StatusBadRequest)
	wantStatus(t, "bad id", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{"id":"bad","until":"`+future1+`"}`), http.StatusBadRequest)
	wantStatus(t, "past until", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{"id":"`+msgID+`","until":"`+past+`"}`), http.StatusBadRequest)
	wantStatus(t, "far until", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{"id":"`+msgID+`","until":"`+tooFar+`"}`), http.StatusBadRequest)

	draftUID := seedSnoozeMsg(t, env.aliceDir, int64(mapi.PrivateFIDDraft), "Draft Item")
	wantStatus(t, "draft snooze refused", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze",
		`{"id":"drafts:`+strconv.FormatUint(uint64(draftUID), 10)+`","until":"`+future1+`"}`), http.StatusBadRequest)
}

func assertSnoozeListed(t *testing.T, env *undoSendEnv) {
	t.Helper()
	listRec := env.aliceDo(http.MethodGet, "/api/v1/snoozed", "")
	wantStatus(t, "list snoozed", listRec, http.StatusOK)
	var listed struct {
		Snoozed []struct {
			ID          string `json:"id"`
			Subject     string `json:"subject"`
			SnoozeUntil string `json:"snoozeUntil"`
			OrigFolder  string `json:"origFolder"`
		} `json:"snoozed"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil || len(listed.Snoozed) != 1 {
		t.Fatalf("list snoozed = %s, err=%v", listRec.Body.String(), err)
	}
	if listed.Snoozed[0].Subject != "Quarterly Review" || listed.Snoozed[0].OrigFolder != "inbox" {
		t.Fatalf("listed item = %+v", listed.Snoozed[0])
	}
}

func TestSnoozeAPILifecycleAndSecurity(t *testing.T) {
	env := newUndoSendEnv(t, 0)
	verifySnoozeUnauthRejected(t, env.srv)

	uid := seedSnoozeMsg(t, env.aliceDir, int64(mapi.PrivateFIDInbox), "Quarterly Review")
	msgID := "inbox:" + strconv.FormatUint(uint64(uid), 10)
	future1 := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	future2 := time.Now().UTC().Add(6 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	verifySnoozeInvalidRequests(t, env, msgID, future1)

	rec := env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{"id":"`+msgID+`","until":"`+future1+`"}`)
	wantStatus(t, "snooze inbox msg", rec, http.StatusOK)
	var snRes struct {
		OK          bool   `json:"ok"`
		ID          string `json:"id"`
		SnoozeUntil string `json:"snoozeUntil"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snRes); err != nil || !snRes.OK || !strings.HasPrefix(snRes.ID, "snoozed:") || snRes.SnoozeUntil != future1 {
		t.Fatalf("unexpected snooze resp=%+v err=%v", snRes, err)
	}
	assertSnoozeListed(t, env)

	wantStatus(t, "reschedule snooze", env.aliceDo(http.MethodPost, "/api/v1/mail/snooze", `{"id":"`+snRes.ID+`","until":"`+future2+`"}`), http.StatusOK)
	wantStatus(t, "unsnooze non-snoozed", env.aliceDo(http.MethodPost, "/api/v1/mail/unsnooze", `{"id":"inbox:1"}`), http.StatusBadRequest)

	unRec := env.aliceDo(http.MethodPost, "/api/v1/mail/unsnooze", `{"id":"`+snRes.ID+`"}`)
	wantStatus(t, "unsnooze", unRec, http.StatusOK)
	var unRes struct {
		OK     bool   `json:"ok"`
		ID     string `json:"id"`
		Folder string `json:"folder"`
	}
	if err := json.Unmarshal(unRec.Body.Bytes(), &unRes); err != nil || !unRes.OK || unRes.Folder != "inbox" || !strings.HasPrefix(unRes.ID, "inbox:") {
		t.Fatalf("unsnooze resp=%+v err=%v", unRes, err)
	}
	wantEq(t, "alice snoozed empty", folderMessageCount(t, env.aliceDir, mapi.PrivateFIDSnoozed), 0)
	wantEq(t, "alice inbox restored", folderMessageCount(t, env.aliceDir, mapi.PrivateFIDInbox), 1)
}

func TestSnoozeSharedMailboxReadOnlyRefused(t *testing.T) {
	f := newSharedMessageFixture(t, mapi.RightsReviewer, false)
	rec := f.do(http.MethodPost, "/api/v1/mail/snooze?owner=team@hermex.test",
		`{"id":"inbox:1","until":"`+time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339)+`"}`)
	wantStatus(t, "read-only shared snooze refused", rec, http.StatusForbidden)
}
