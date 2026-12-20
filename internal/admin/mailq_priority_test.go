package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

func seedPriorityMailq(t *testing.T, root string) (highID, bulkID int64) {
	t.Helper()
	sp, err := relay.Open(filepath.Join(root, "relay.sqlite3"))
	mustNoErr(t, err, "open relay spool")
	now := time.Unix(1700000000, 0)
	err = sp.EnqueueDSNWithOptions("otp@local.test", "", "", []relay.DSNRecipient{{Addr: "high@remote.test"}},
		[]byte("Subject: OTP\r\n\r\n123456"), now, relay.EnqueueOptions{MTPriority: 7})
	mustNoErr(t, err, "enqueue high")
	err = sp.EnqueueDSNWithOptions("news@local.test", "", "", []relay.DSNRecipient{{Addr: "bulk@remote.test"}},
		[]byte("Subject: Digest\r\n\r\nweekly"), now, relay.EnqueueOptions{MTPriority: -6})
	mustNoErr(t, err, "enqueue bulk")
	entries, err := sp.List()
	mustNoErr(t, err, "list seeded queue")
	for _, e := range entries {
		switch e.Recipient {
		case "high@remote.test":
			highID = e.RecipientID
		case "bulk@remote.test":
			bulkID = e.RecipientID
		}
	}
	mustNoErr(t, sp.Close(), "close seeded spool")
	if highID == 0 || bulkID == 0 {
		t.Fatalf("missing seeded ids: high=%d bulk=%d", highID, bulkID)
	}
	return highID, bulkID
}

func TestMailQueuePriorityFilterSummaryAndReprioritize(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts, root := mailqServer(t, d)
	_, bulkID := seedPriorityMailq(t, root)
	session, csrf := loginCookies(t, ts)

	assertMailqSummary(t, ts, session, 1, 0, 1, 2)
	assertMailqLaneContains(t, ts, session, "high", "high@remote.test", 1)
	assertMailqLaneContains(t, ts, session, "bulk", "bulk@remote.test", 1)
	wantStatus(t, authedGET(t, ts, "/admin/mailq?lane=urgent", session), http.StatusBadRequest, "invalid lane")

	bulkIDStr := strconv.FormatInt(bulkID, 10)
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/mailq/"+bulkIDStr+"/priority", session, csrf, `{"priority":10}`),
		http.StatusBadRequest, "priority above 9")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/mailq/"+bulkIDStr+"/priority", session, csrf, `{"priority":-10}`),
		http.StatusBadRequest, "priority below -9")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/mailq/"+bulkIDStr+"/priority", session, csrf, `{"priority":6}`),
		http.StatusNoContent, "reprioritize bulk to high")

	assertMailqSummary(t, ts, session, 2, 0, 0, 2)
	uiBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/mailq/priority", session, csrf, url.Values{
		"id": {bulkIDStr}, "priority": {"-5"}, "lane": {"bulk"},
	}), http.StatusOK, "ui reprioritize")
	wantContains(t, uiBody, "bulk@remote.test", "reprioritized item appears in bulk lane panel")
	wantNotContains(t, uiBody, "high@remote.test", "high item excluded from bulk lane panel")
}

func TestMailQueuePriorityRBAC(t *testing.T) {
	qDir := &fakeDir{authOK: true, uid: 9, perms: []directory.Permission{{Name: directory.PermQueueOperator}}}
	qTS, qRoot := mailqServer(t, qDir)
	_, bulkID := seedPriorityMailq(t, qRoot)
	qSess, qCSRF := loginCookies(t, qTS)
	wantStatus(t, authedGET(t, qTS, "/admin/mailq/summary", qSess), http.StatusOK, "queue operator summary")
	wantStatus(t, authedReq(t, qTS, http.MethodPost, "/admin/mailq/"+strconv.FormatInt(bulkID, 10)+"/priority", qSess, qCSRF, `{"priority":4}`),
		http.StatusNoContent, "queue operator reprioritize")

	orgDir := &fakeDir{authOK: true, uid: 10, roles: []directory.AdminRole{{Role: directory.AdminOrg, ScopeID: 1}}}
	orgTS, orgRoot := mailqServer(t, orgDir)
	_, orgBulkID := seedPriorityMailq(t, orgRoot)
	orgSess, orgCSRF := loginCookies(t, orgTS)
	wantStatus(t, authedGET(t, orgTS, "/admin/mailq/summary", orgSess), http.StatusForbidden, "org admin summary denied")
	wantStatus(t, authedReq(t, orgTS, http.MethodPost, "/admin/mailq/"+strconv.FormatInt(orgBulkID, 10)+"/priority", orgSess, orgCSRF, `{"priority":4}`),
		http.StatusForbidden, "org admin reprioritize denied")
}

func assertMailqSummary(t *testing.T, ts *httptest.Server, session string, high, normal, bulk, total int) {
	t.Helper()
	resp := authedGET(t, ts, "/admin/mailq/summary", session)
	defer closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("summary status = %d, want 200", resp.StatusCode)
	}
	var sum relay.QueueSummary
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&sum), "decode summary")
	wantEq(t, sum.HighCount, high, "HighCount")
	wantEq(t, sum.NormalCount, normal, "NormalCount")
	wantEq(t, sum.BulkCount, bulk, "BulkCount")
	wantEq(t, sum.Total, total, "Total")
}

func assertMailqLaneContains(t *testing.T, ts *httptest.Server, session, lane, wantRcpt string, wantLen int) {
	t.Helper()
	resp := authedGET(t, ts, "/admin/mailq?lane="+lane, session)
	defer closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lane %s status = %d, want 200", lane, resp.StatusCode)
	}
	var items []relay.QueueEntry
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&items), "decode lane entries")
	wantEq(t, len(items), wantLen, "lane "+lane+" count")
	if wantLen > 0 {
		wantEq(t, items[0].Recipient, wantRcpt, "lane "+lane+" recipient")
	}
}
