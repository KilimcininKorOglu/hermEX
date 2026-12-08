package jmap

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type archiveFakeDir struct {
	*jmapFakeDir
	archives map[string]directory.ArchiveInfo
}

func (a *archiveFakeDir) GetArchiveInfo(user string) (directory.ArchiveInfo, bool, error) {
	info, ok := a.archives[strings.ToLower(user)]
	return info, ok, nil
}

func (a *archiveFakeDir) ResolveArchiveByGUID(guid string) (directory.ArchiveInfo, bool, error) {
	for _, info := range a.archives {
		if strings.EqualFold(info.GUID, guid) {
			return info, true, nil
		}
	}
	return directory.ArchiveInfo{}, false, nil
}

func setupJMAPArchiveSrv(t *testing.T, enabled bool, quotaKB int64) (*Server, string, string) {
	t.Helper()
	base, aliceMbox, _ := newFakeJMAPDir(t)
	archMbox := filepath.Join(t.TempDir(), "alice-archive")
	if enabled {
		st, err := objectstore.Open(archMbox)
		if err != nil {
			t.Fatalf("open archive store: %v", err)
		}
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close archive store: %v", cerr)
		}
	}
	dir := &archiveFakeDir{
		jmapFakeDir: base,
		archives: map[string]directory.ArchiveInfo{
			"alice@test.example": {
				Username:    "alice@test.example",
				Enabled:     enabled,
				GUID:        "11111111-2222-3333-4444-555555555555",
				DisplayName: "Online Archive - alice@test.example",
				Maildir:     archMbox,
				QuotaKB:     quotaKB,
			},
		},
	}
	return NewServer(dir, dir, dir, "mail.test.example"), aliceMbox, archMbox
}

func fetchSession(t *testing.T, srv *Server, user, pass string) Session {
	t.Helper()
	rr := jmapDo(t, srv, http.MethodGet, "/jmap/session", user, pass, nil, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /jmap/session status = %d body=%s", rr.Code, rr.Body.String())
	}
	var sess Session
	if err := json.Unmarshal(rr.Body.Bytes(), &sess); err != nil {
		t.Fatalf("unmarshal session: %v", err)
	}
	return sess
}

func seedJMAPMsg(t *testing.T, mbox, subj string, bodyLen int) string {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatalf("OpenExisting(%s): %v", mbox, err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("Close(%s): %v", mbox, cerr)
		}
	}()
	raw := fmt.Sprintf("From: s@ext.test\r\nTo: alice@test.example\r\nSubject: %s\r\nMessage-ID: <%d@ext.test>\r\n\r\n%s\r\n",
		subj, time.Now().UnixNano(), strings.Repeat("A", bodyLen))
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	return formatEmailID(int64(mapi.PrivateFIDInbox), info.UID)
}

func TestJMAPArchiveSessionDiscoveryAndDisabledRejection(t *testing.T) {
	srvDis, _, _ := setupJMAPArchiveSrv(t, false, 1024)
	sessDis := fetchSession(t, srvDis, "alice@test.example", "pw-alice")
	if len(sessDis.Accounts) != 1 {
		t.Fatalf("disabled archive session accounts = %d, want 1", len(sessDis.Accounts))
	}
	archID := AccountIDFor("alice@test.example#archive")
	resDis := jmapCall(t, srvDis, "alice@test.example", "pw-alice", [][]any{
		{"Mailbox/get", map[string]any{"accountId": archID}, "m0"},
	})
	if resDis.MethodResponses[0][0] != "error" {
		t.Fatalf("expected error on disabled archive account, got %v", resDis.MethodResponses[0])
	}

	srvEn, _, _ := setupJMAPArchiveSrv(t, true, 51200)
	sessEn := fetchSession(t, srvEn, "alice@test.example", "pw-alice")
	if len(sessEn.Accounts) != 2 {
		t.Fatalf("enabled archive session accounts = %d, want 2", len(sessEn.Accounts))
	}
	archAcct, ok := sessEn.Accounts[archID]
	if !ok || !archAcct.IsPersonal || archAcct.IsReadOnly {
		t.Fatalf("archive account missing or wrong flags: %+v", archAcct)
	}
}

func TestJMAPArchiveOperationsAndCrossAccountCopy(t *testing.T) {
	srv, primDir, archDir := setupJMAPArchiveSrv(t, true, 10240)
	msgID := seedJMAPMsg(t, primDir, "JMAP Archivable", 32)
	primID := AccountIDFor("alice@test.example")
	archID := AccountIDFor("alice@test.example#archive")
	inboxID := "mb" + formatInt(int64(mapi.PrivateFIDInbox))

	// Check Quota/get on archive account and copy message to archive.
	res1 := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Quota/get", map[string]any{"accountId": archID}, "qt0"},
		{"Email/copy", map[string]any{
			"fromAccountId": primID,
			"accountId":     archID,
			"create": map[string]any{
				"c1": map[string]any{
					"id":         msgID,
					"mailboxIds": map[string]any{inboxID: true},
				},
			},
			"onSuccessDestroyOriginal": false,
		}, "cp0"},
	})
	verifyArchiveQuotaAndCopy(t, res1, archID)

	// Move message from primary to archive (destroy original) and verify both stores.
	msgID2 := seedJMAPMsg(t, primDir, "JMAP Move Target", 32)
	res2 := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/copy", map[string]any{
			"fromAccountId": primID,
			"accountId":     archID,
			"create": map[string]any{
				"c2": map[string]any{
					"id":         msgID2,
					"mailboxIds": map[string]any{inboxID: true},
				},
			},
			"onSuccessDestroyOriginal": true,
		}, "mv0"},
		{"Email/query", map[string]any{"accountId": archID}, "qA"},
		{"Email/query", map[string]any{"accountId": primID}, "qP"},
	})
	verifyArchiveMoveCounts(t, res2, archDir)

	// Unauthorized Bob cannot read or copy into Alice's archive accountId.
	resBob := jmapCall(t, srv, "bob@test.example", "pw-bob", [][]any{
		{"Email/query", map[string]any{"accountId": archID}, "qb0"},
		{"Email/copy", map[string]any{
			"fromAccountId": AccountIDFor("bob@test.example"),
			"accountId":     archID,
			"create":        map[string]any{},
		}, "qb1"},
	})
	if resBob.MethodResponses[0][0] != "error" || resBob.MethodResponses[1][0] != "error" {
		t.Fatalf("bob accessed alice archive: %v", resBob.MethodResponses)
	}
}

func verifyArchiveQuotaAndCopy(t *testing.T, res Response, archID string) {
	t.Helper()
	qtResp, ok := res.MethodResponses[0][1].(map[string]any)
	if !ok || qtResp["accountId"] != archID {
		t.Fatalf("Quota/get resp = %v, want accountId=%s", res.MethodResponses[0], archID)
	}
	list := qtResp["list"].([]any)
	if len(list) != 1 || int64(list[0].(map[string]any)["hardLimit"].(float64)) != 10240*1024 {
		t.Fatalf("archive quota list = %v", list)
	}
	cpResp, ok := res.MethodResponses[1][1].(map[string]any)
	if !ok || cpResp["accountId"] != archID {
		t.Fatalf("Email/copy resp = %v", res.MethodResponses[1])
	}
	created := cpResp["created"].(map[string]any)
	if _, hasC1 := created["c1"]; !hasC1 {
		t.Fatalf("Email/copy did not create c1: %v", cpResp)
	}
}

func verifyArchiveMoveCounts(t *testing.T, res Response, archDir string) {
	t.Helper()
	qA := res.MethodResponses[1][1].(map[string]any)["ids"].([]any)
	qP := res.MethodResponses[2][1].(map[string]any)["ids"].([]any)
	if len(qA) != 2 || len(qP) != 1 {
		t.Fatalf("counts after move: archive=%d primary=%d", len(qA), len(qP))
	}
	st, err := objectstore.OpenExisting(archDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	if msgs, merr := st.ListMessages(int64(mapi.PrivateFIDInbox)); merr != nil || len(msgs) != 2 {
		t.Fatalf("on-disk archive count = %d err=%v, want 2", len(msgs), merr)
	}
}

func TestJMAPArchiveQuotaExceededOnCopy(t *testing.T) {
	srv, primDir, archDir := setupJMAPArchiveSrv(t, true, 1)
	msgID := seedJMAPMsg(t, primDir, "Too Big For Archive", 2048)
	primID := AccountIDFor("alice@test.example")
	archID := AccountIDFor("alice@test.example#archive")
	inboxID := "mb" + formatInt(int64(mapi.PrivateFIDInbox))

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/copy", map[string]any{
			"fromAccountId": primID,
			"accountId":     archID,
			"create": map[string]any{
				"big1": map[string]any{
					"id":         msgID,
					"mailboxIds": map[string]any{inboxID: true},
				},
			},
			"onSuccessDestroyOriginal": true,
		}, "ov0"},
	})
	cpResp := res.MethodResponses[0][1].(map[string]any)
	notCreated := cpResp["notCreated"].(map[string]any)
	errEntry, ok := notCreated["big1"].(map[string]any)
	if !ok || errEntry["type"] != "overQuota" {
		t.Fatalf("over-quota Email/copy notCreated = %v, want overQuota", notCreated)
	}
	st, err := objectstore.OpenExisting(archDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("archive should remain empty after overQuota copy, got %d", len(msgs))
	}
}
