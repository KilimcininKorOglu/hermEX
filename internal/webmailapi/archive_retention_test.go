package webmailapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeMRMAccounts struct {
	directory.StaticAccounts
	archives map[string]directory.ArchiveInfo
	policies map[string]*directory.EffectiveRetentionPolicy
}

func (f *fakeMRMAccounts) GetArchiveInfo(user string) (directory.ArchiveInfo, bool, error) {
	info, ok := f.archives[strings.ToLower(user)]
	return info, ok, nil
}

func (f *fakeMRMAccounts) ResolveArchiveByGUID(guid string) (directory.ArchiveInfo, bool, error) {
	for _, info := range f.archives {
		if strings.EqualFold(info.GUID, guid) {
			return info, true, nil
		}
	}
	return directory.ArchiveInfo{}, false, nil
}

func (f *fakeMRMAccounts) GetEffectiveUserRetention(user string) (*directory.EffectiveRetentionPolicy, bool, error) {
	pol, ok := f.policies[strings.ToLower(user)]
	return pol, ok, nil
}

func archiveTestHarness(t *testing.T, enableArchive bool, archiveQuotaKB int64) (func(user, method, target, body string) *httptest.ResponseRecorder, string, string, *fakeMRMAccounts) {
	t.Helper()
	primaryDir := freshMailbox(t)
	archiveDir := ""
	if enableArchive {
		archiveDir = freshMailbox(t)
	}
	bobDir := freshMailbox(t)
	stAlice, err := objectstore.Open(primaryDir)
	mustNoErr(t, "open alice primary", err)
	mustNoErr(t, "delegate bob", stAlice.SetDelegates([]string{"bob@hermex.test"}))
	mustClose(t, stAlice)

	policyTagGUID := "11111111-1111-1111-1111-111111111111"
	archiveTagGUID := "22222222-2222-2222-2222-222222222222"

	acc := &fakeMRMAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: primaryDir},
			"bob@hermex.test":   {MailboxPath: bobDir},
		},
		archives: map[string]directory.ArchiveInfo{
			"alice@hermex.test": {
				Username:    "alice@hermex.test",
				Enabled:     enableArchive,
				GUID:        "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
				Maildir:     archiveDir,
				DisplayName: "Online Archive - alice@hermex.test",
				QuotaKB:     archiveQuotaKB,
			},
		},
		policies: map[string]*directory.EffectiveRetentionPolicy{
			"alice@hermex.test": {
				Source:      "user",
				Hold:        false,
				HoldComment: "",
				Policy: directory.RetentionPolicy{
					ID:   1,
					Name: "Corp Policy",
					Tags: []directory.RetentionTag{
						{
							ID:            1,
							GUID:          policyTagGUID,
							Name:          "Personal 1 Year Delete",
							TagType:       directory.RetentionTagPersonal,
							RetentionDays: 365,
							Action:        directory.RetentionActionDeleteAndAllowRecovery,
							IsVisible:     true,
						},
						{
							ID:            2,
							GUID:          archiveTagGUID,
							Name:          "Move to Archive 90d",
							TagType:       directory.RetentionTagPersonal,
							RetentionDays: 90,
							Action:        directory.RetentionActionMoveToArchive,
							IsVisible:     true,
						},
					},
				},
			},
		},
	}

	secret := []byte("webmail-mrm-archive-secret")
	srv := NewServer(acc, acc, nil, "mail.hermex.test", secret, "", false)
	handler := srv.Handler()
	do := func(user, method, target, body string) *httptest.ResponseRecorder {
		mb := primaryDir
		if strings.EqualFold(user, "bob@hermex.test") {
			mb = bobDir
		}
		tok := mustMintToken(t, secret, sessionClaims{
			Email: user, Mailbox: mb, Exp: time.Now().Add(time.Hour).Unix(),
		})
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	return do, primaryDir, archiveDir, acc
}

func seedRawMail(t *testing.T, dir string, fid int64, subject, body string) objectstore.MessageInfo {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	raw := []byte("From: sender@hermex.test\r\nSubject: " + subject + "\r\nMessage-ID: <" + subject + "@hermex.test>\r\n\r\n" + body + "\r\n")
	info, err := st.AppendMessage(fid, raw, time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC), 0)
	mustNoErr(t, "append message", err)
	return info
}

func TestWebmailArchiveStatusDisabledAndIDOR(t *testing.T) {
	do, _, _, _ := archiveTestHarness(t, false, 0)

	type statusResp struct {
		Enabled bool   `json:"enabled"`
		Name    string `json:"displayName"`
	}
	got := okBody[statusResp](t, "disabled archive status", do("alice@hermex.test", http.MethodGet, "/api/v1/archive/status", ""))
	wantEq(t, "enabled", got.Enabled, false)
	wantEq(t, "displayName", got.Name, "")

	wantStatus(t, "disabled archive folder", do("alice@hermex.test", http.MethodGet, "/api/v1/mail/inbox?mailbox=archive", ""), http.StatusNotFound)
	wantStatus(t, "cross-user archive status", do("bob@hermex.test", http.MethodGet, "/api/v1/archive/status?owner=alice@hermex.test", ""), http.StatusForbidden)
	wantStatus(t, "delegate archive open", do("bob@hermex.test", http.MethodGet, "/api/v1/mail/inbox?owner=alice@hermex.test&mailbox=archive", ""), http.StatusForbidden)
}

func TestWebmailArchiveMoveBrowseSearchRestoreAndFolderCRUD(t *testing.T) {
	do, primaryDir, archiveDir, _ := archiveTestHarness(t, true, 51200)
	info := seedRawMail(t, primaryDir, int64(mapi.PrivateFIDInbox), "QuarterlyReport", "Archive search token zeta99")

	// Status shows enabled archive with 50 MiB quota.
	stRec := do("alice@hermex.test", http.MethodGet, "/api/v1/archive/status", "")
	wantStatus(t, "enabled archive status", stRec, http.StatusOK)
	wantContains(t, "status enabled", stRec.Body.String(), `"enabled":true`)
	wantContains(t, "status display", stRec.Body.String(), `"Online Archive - alice@hermex.test"`)

	// Move primary Inbox message to Online Archive.
	mvRec := do("alice@hermex.test", http.MethodPost, "/api/v1/mail/move-to-archive", fmt.Sprintf(`{"ids":["inbox:%d"]}`, info.UID))
	wantStatus(t, "move to archive", mvRec, http.StatusOK)
	wantContains(t, "moved count", mvRec.Body.String(), `"moved":1`)

	// Primary inbox is now empty; Archive inbox holds the message and search finds it.
	primInbox := okBody[map[string]any](t, "primary inbox", do("alice@hermex.test", http.MethodGet, "/api/v1/mail/inbox", ""))
	wantEq(t, "primary total after move", int(primInbox["total"].(float64)), 0)

	archInbox := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/inbox?mailbox=archive", "")
	wantStatus(t, "archive inbox", archInbox, http.StatusOK)
	wantContains(t, "archive subject", archInbox.Body.String(), "QuarterlyReport")

	archID := decodeMovedArchiveID(t, archInbox.Body.Bytes())
	msgRec := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/message?id="+archID+"&mailbox=archive", "")
	wantStatus(t, "archive detail", msgRec, http.StatusOK)
	wantContains(t, "archive detail subject", msgRec.Body.String(), "QuarterlyReport")

	searchRec := do("alice@hermex.test", http.MethodGet, "/api/v1/search?mailbox=archive&q=zeta99", "")
	wantStatus(t, "archive search", searchRec, http.StatusOK)
	wantContains(t, "archive search hit", searchRec.Body.String(), "QuarterlyReport")

	// Folder CRUD inside Online Archive does not pollute primary mailbox.
	folderRec := do("alice@hermex.test", http.MethodPost, "/api/v1/folders?mailbox=archive", `{"name":"Year2024"}`)
	wantStatus(t, "create archive folder", folderRec, http.StatusOK)
	archMboxes := do("alice@hermex.test", http.MethodGet, "/api/v1/mailboxes?mailbox=archive", "")
	wantStatus(t, "list archive folders", archMboxes, http.StatusOK)
	wantContains(t, "archive custom folder", archMboxes.Body.String(), "Year2024")

	// Restore back to primary mailbox.
	resRec := do("alice@hermex.test", http.MethodPost, "/api/v1/mail/restore-from-archive", fmt.Sprintf(`{"ids":[%q]}`, archID))
	wantStatus(t, "restore from archive", resRec, http.StatusOK)
	wantContains(t, "restored count", resRec.Body.String(), `"moved":1`)

	primAfter := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/inbox", "")
	wantStatus(t, "primary inbox after restore", primAfter, http.StatusOK)
	wantContains(t, "primary restored subject", primAfter.Body.String(), "QuarterlyReport")

	archSt, err := objectstore.OpenExisting(archiveDir)
	mustNoErr(t, "open archive dir", err)
	defer mustClose(t, archSt)
	n, err := archSt.CountAllMessages()
	mustNoErr(t, "count archive messages", err)
	wantEq(t, "archive count after restore", n, int64(0))
}

func decodeMovedArchiveID(t *testing.T, raw []byte) string {
	t.Helper()
	type mailList struct {
		Emails []mailJSON `json:"emails"`
	}
	var list mailList
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode archive inbox list: %v (body %s)", err, string(raw))
	}
	if len(list.Emails) != 1 {
		t.Fatalf("archive emails len = %d, want 1", len(list.Emails))
	}
	return list.Emails[0].ID
}

func TestWebmailArchiveCrossStoreQuotaExceeded(t *testing.T) {
	do, primaryDir, archiveDir, _ := archiveTestHarness(t, true, 1) // 1 KiB archive limit
	largeBody := strings.Repeat("A", 3072)
	info := seedRawMail(t, primaryDir, int64(mapi.PrivateFIDInbox), "TooLargeForArchive", largeBody)

	rec := do("alice@hermex.test", http.MethodPost, "/api/v1/mail/move-to-archive", fmt.Sprintf(`{"ids":["inbox:%d"]}`, info.UID))
	wantStatus(t, "move over archive quota", rec, http.StatusInsufficientStorage)

	// Source message remains intact in primary mailbox.
	primSt, err := objectstore.OpenExisting(primaryDir)
	mustNoErr(t, "open primary", err)
	defer mustClose(t, primSt)
	cnt, err := primSt.CountAllMessages()
	mustNoErr(t, "count primary", err)
	wantEq(t, "primary message preserved", cnt, int64(1))

	archSt, err := objectstore.OpenExisting(archiveDir)
	mustNoErr(t, "open archive", err)
	defer mustClose(t, archSt)
	archCnt, err := archSt.CountAllMessages()
	mustNoErr(t, "count archive", err)
	wantEq(t, "archive empty on quota error", archCnt, int64(0))

	// Now seed a large item into archive and tighten primary receive quota to test restore 507.
	do2, p2, a2, _ := archiveTestHarness(t, true, 51200)
	archInfo := seedRawMail(t, a2, int64(mapi.PrivateFIDInbox), "TooLargeForPrimary", largeBody)
	stPrim2, err := objectstore.OpenExisting(p2)
	mustNoErr(t, "open primary 2", err)
	mustNoErr(t, "set tight primary quota", stPrim2.SetQuota(objectstore.QuotaLimits{ReceiveKB: 1}))
	mustClose(t, stPrim2)

	resRec := do2("alice@hermex.test", http.MethodPost, "/api/v1/mail/restore-from-archive", fmt.Sprintf(`{"ids":["inbox:%d"]}`, archInfo.UID))
	wantStatus(t, "restore over primary quota", resRec, http.StatusInsufficientStorage)
}

func TestWebmailRetentionTagsFolderAndMessage(t *testing.T) {
	do, primaryDir, _, _ := archiveTestHarness(t, true, 51200)
	info := seedRawMail(t, primaryDir, int64(mapi.PrivateFIDInbox), "RetentionCheck", "body")
	policyGUID := "11111111-1111-1111-1111-111111111111"
	archiveGUID := "22222222-2222-2222-2222-222222222222"

	// Fetch effective policy tags.
	tagsRec := do("alice@hermex.test", http.MethodGet, "/api/v1/retention/tags", "")
	wantStatus(t, "get retention tags", tagsRec, http.StatusOK)
	wantContains(t, "policy name", tagsRec.Body.String(), "Corp Policy")
	wantContains(t, "policy guid", tagsRec.Body.String(), policyGUID)

	// Invalid tag or wrong-track assignment fails with 400.
	wantStatus(t, "unknown guid", do("alice@hermex.test", http.MethodPut, "/api/v1/folders/inbox/retention", `{"policyTag":"99999999-9999-9999-9999-999999999999"}`), http.StatusBadRequest)
	wantStatus(t, "archive tag as policy track", do("alice@hermex.test", http.MethodPut, "/api/v1/folders/inbox/retention", fmt.Sprintf(`{"policyTag":%q}`, archiveGUID)), http.StatusBadRequest)

	// Set folder retention tags.
	fSet := do("alice@hermex.test", http.MethodPut, "/api/v1/folders/inbox/retention", fmt.Sprintf(`{"policyTag":%q,"archiveTag":%q}`, policyGUID, archiveGUID))
	wantStatus(t, "set folder retention", fSet, http.StatusOK)
	wantContains(t, "folder policyTag", fSet.Body.String(), policyGUID)
	wantContains(t, "folder archiveTag", fSet.Body.String(), archiveGUID)

	// Folder retention appears in GET /api/v1/retention/tags.
	tagsAfter := do("alice@hermex.test", http.MethodGet, "/api/v1/retention/tags", "")
	wantStatus(t, "tags after folder set", tagsAfter, http.StatusOK)
	wantContains(t, "folderRetention inbox", tagsAfter.Body.String(), `"inbox":{"policyTag":"11111111-1111-1111-1111-111111111111"`)

	// Set message explicit retention via body endpoint and path endpoint, inspect mail detail & listing.
	msgID := fmt.Sprintf("inbox:%d", info.UID)
	mSet := do("alice@hermex.test", http.MethodPut, "/api/v1/mail/"+msgID+"/retention", fmt.Sprintf(`{"policyTag":%q,"archiveTag":%q}`, policyGUID, archiveGUID))
	wantStatus(t, "set message retention", mSet, http.StatusOK)
	wantContains(t, "message retentionDate", mSet.Body.String(), `"retentionDate":"2027-01-10T12:00:00Z"`)
	wantContains(t, "message archiveDate", mSet.Body.String(), `"archiveDate":"2026-04-10T12:00:00Z"`)

	detail := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/message?id="+msgID, "")
	wantStatus(t, "detail with retention", detail, http.StatusOK)
	wantContains(t, "detail policyTag", detail.Body.String(), policyGUID)
	wantContains(t, "detail retentionDate", detail.Body.String(), "2027-01-10T12:00:00Z")

	listRec := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/inbox", "")
	wantStatus(t, "list with retention", listRec, http.StatusOK)
	wantContains(t, "list retentionDate", listRec.Body.String(), "2027-01-10T12:00:00Z")

	// Clear explicit message retention via /api/v1/mail/retention.
	clearRec := do("alice@hermex.test", http.MethodPut, "/api/v1/mail/retention", fmt.Sprintf(`{"id":%q,"clear":true}`, msgID))
	wantStatus(t, "clear message retention", clearRec, http.StatusOK)
	detailCleared := do("alice@hermex.test", http.MethodGet, "/api/v1/mail/message?id="+msgID, "")
	wantStatus(t, "detail after clear", detailCleared, http.StatusOK)
	if strings.Contains(detailCleared.Body.String(), policyGUID) {
		t.Errorf("policyTag still present after clear: %s", detailCleared.Body.String())
	}
}
