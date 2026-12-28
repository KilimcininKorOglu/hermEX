package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type teamOOOFakeDir struct {
	directory.StaticAccounts
	policy   directory.TeamOOOSettings
	nextID   int64
	requests map[int64]directory.LeaveRequest
	hier     map[string]directory.UserHierarchy
	depts    map[string][]directory.GALEntry
	groups   map[string][]string
	wss      map[string]directory.TeamWorkspace
}

func (f *teamOOOFakeDir) GetTeamOOOSettings() (directory.TeamOOOSettings, bool, error) {
	return f.policy, true, nil
}

func (f *teamOOOFakeDir) DomainID(string) (int64, bool, error) { return 1, true, nil }

func (f *teamOOOFakeDir) CreateLeaveRequest(in directory.LeaveRequest, maxDays int) (directory.LeaveRequest, error) {
	if in.EndDate < in.StartDate || maxDays <= 0 {
		return directory.LeaveRequest{}, directory.ErrLeaveInvalidState
	}
	f.nextID++
	in.ID = f.nextID
	in.Status = directory.LeaveStatusPending
	in.CreatedAt = time.Now().Unix()
	f.requests[in.ID] = in
	return in, nil
}

func (f *teamOOOFakeDir) GetLeaveRequest(id int64) (directory.LeaveRequest, bool, error) {
	lr, ok := f.requests[id]
	return lr, ok, nil
}

func (f *teamOOOFakeDir) ListLeaveRequests(flt directory.LeaveRequestFilter) ([]directory.LeaveRequest, error) {
	out := make([]directory.LeaveRequest, 0)
	for _, lr := range f.requests {
		if flt.ApproverEmail != "" && !strings.EqualFold(lr.ApproverEmail, flt.ApproverEmail) {
			continue
		}
		if len(flt.UserEmails) > 0 && !containsFold(flt.UserEmails, lr.UserEmail) {
			continue
		}
		if flt.StartDate != "" && flt.EndDate != "" && (lr.StartDate > flt.EndDate || lr.EndDate < flt.StartDate) {
			continue
		}
		out = append(out, lr)
	}
	return out, nil
}

func containsFold(list []string, target string) bool {
	for i := range list {
		if strings.EqualFold(list[i], target) {
			return true
		}
	}
	return false
}

func (f *teamOOOFakeDir) DecideLeaveRequest(id int64, nextStatus, decidedBy, note string) (directory.LeaveRequest, bool, error) {
	lr, ok := f.requests[id]
	if !ok {
		return directory.LeaveRequest{}, false, nil
	}
	if nextStatus == directory.LeaveStatusApproved || nextStatus == directory.LeaveStatusRejected {
		if lr.Status != directory.LeaveStatusPending {
			return directory.LeaveRequest{}, true, directory.ErrLeaveInvalidState
		}
	}
	lr.Status = nextStatus
	lr.DecidedBy = decidedBy
	lr.DecisionNote = note
	f.requests[id] = lr
	return lr, true, nil
}

func (f *teamOOOFakeDir) SetLeaveCalendarEventID(id, eventID int64) error {
	lr := f.requests[id]
	lr.CalendarEventID = eventID
	f.requests[id] = lr
	return nil
}

func (f *teamOOOFakeDir) ListDepartmentsForCaller(string) ([]string, error) {
	return []string{"Engineering"}, nil
}

func (f *teamOOOFakeDir) ListDepartmentMembers(string, string) ([]directory.GALEntry, error) {
	return f.depts["Engineering"], nil
}

func (f *teamOOOFakeDir) ListVisibleMListsForCaller(string) ([]directory.MListInfo, error) {
	return []directory.MListInfo{{Listname: "eng@hermex.test"}}, nil
}

func (f *teamOOOFakeDir) ListMembers(listname string) ([]string, error) {
	return f.groups[listname], nil
}

func (f *teamOOOFakeDir) ListTeamWorkspacesForMember(string) ([]directory.TeamWorkspace, error) {
	out := make([]directory.TeamWorkspace, 0, len(f.wss))
	for _, ws := range f.wss {
		out = append(out, ws)
	}
	return out, nil
}

func (f *teamOOOFakeDir) GetTeamWorkspace(id string) (directory.TeamWorkspace, bool, error) {
	ws, ok := f.wss[id]
	return ws, ok, nil
}

func (f *teamOOOFakeDir) GetUserHierarchy(username string) (directory.UserHierarchy, bool, error) {
	h, ok := f.hier[strings.ToLower(username)]
	return h, ok, nil
}

type teamOOOTestFixture struct {
	srv      *Server
	auth     *teamOOOFakeDir
	aliceDir string
	tokAlice string
	tokBob   string
	tokMgr   string
}

func newTeamOOOTestFixture(t *testing.T, policy directory.TeamOOOSettings) teamOOOTestFixture {
	t.Helper()
	aliceDir, bobDir, mgrDir := t.TempDir(), t.TempDir(), t.TempDir()
	seedOOOMailbox(t, aliceDir, "Private OOF Reply")
	seedOOOMailbox(t, bobDir, "")
	seedOOOMailbox(t, mgrDir, "")
	auth := &teamOOOFakeDir{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: aliceDir},
			"bob@hermex.test":   {MailboxPath: bobDir},
			"mgr@hermex.test":   {MailboxPath: mgrDir},
		},
		policy:   policy,
		requests: make(map[int64]directory.LeaveRequest),
		hier:     map[string]directory.UserHierarchy{"alice@hermex.test": {ManagerEmail: "mgr@hermex.test"}},
		depts: map[string][]directory.GALEntry{
			"Engineering": {
				{Address: "alice@hermex.test", DisplayName: "Alice"},
				{Address: "bob@hermex.test", DisplayName: "Bob"},
			},
		},
		groups: map[string][]string{"eng@hermex.test": {"alice@hermex.test", "bob@hermex.test"}},
		wss: map[string]directory.TeamWorkspace{
			"ws1": {
				ID: "ws1", Name: "Core", Status: directory.WorkspaceStatusActive,
				Members: []directory.TeamWorkspaceMember{{Email: "alice@hermex.test"}, {Email: "bob@hermex.test"}},
			},
		},
	}
	secret := []byte("team-ooo-test-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)
	exp := time.Now().Add(time.Hour).Unix()
	return teamOOOTestFixture{
		srv:      srv,
		auth:     auth,
		aliceDir: aliceDir,
		tokAlice: mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: aliceDir, Exp: exp}),
		tokBob:   mustMintToken(t, secret, sessionClaims{Email: "bob@hermex.test", Mailbox: bobDir, Exp: exp}),
		tokMgr:   mustMintToken(t, secret, sessionClaims{Email: "mgr@hermex.test", Mailbox: mgrDir, Exp: exp}),
	}
}

func (f teamOOOTestFixture) do(tok, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func seedOOOMailbox(t *testing.T, dir, oofReply string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	if oofReply != "" {
		err = st.SetOOFSettings(objectstore.OOFSettings{
			Enabled:       true,
			InternalReply: oofReply,
			Start:         time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC).Unix(),
			End:           time.Date(2026, 9, 5, 0, 0, 0, 0, time.UTC).Unix(),
		})
		mustNoErr(t, "set oof", err)
	}
	mustNoErr(t, "close mailbox", st.Close())
}

func TestTeamOOOAuthAndPrivacyBoard(t *testing.T) {
	policy := directory.DefaultTeamOOOSettings()
	policy.AutoEnableOOF = true
	f := newTeamOOOTestFixture(t, policy)
	wantStatus(t, "unauth board", f.do("", http.MethodGet, "/api/v1/team-ooo/board?sourceType=department&sourceId=Engineering", ""), http.StatusUnauthorized)
	wantStatus(t, "unauth requests", f.do("", http.MethodPost, "/api/v1/team-ooo/requests", `{}`), http.StatusUnauthorized)
	wantStatus(t, "sources", f.do(f.tokAlice, http.MethodGet, "/api/v1/team-ooo/sources", ""), http.StatusOK)

	board := f.do(f.tokBob, http.MethodGet, "/api/v1/team-ooo/board?sourceType=department&sourceId=Engineering&start=2026-09-01&end=2026-09-10", "")
	wantStatus(t, "bob board", board, http.StatusOK)
	if strings.Contains(board.Body.String(), "Private OOF Reply") {
		t.Fatalf("peer board leaked private OOF reply: %s", board.Body.String())
	}
	if !strings.Contains(board.Body.String(), `"source":"oof"`) {
		t.Fatalf("peer board missing OOF block: %s", board.Body.String())
	}
}

func TestTeamOOOLeaveApprovalCalendarSyncAndCancel(t *testing.T) {
	f := newTeamOOOTestFixture(t, directory.DefaultTeamOOOSettings())
	create := f.do(f.tokAlice, http.MethodPost, "/api/v1/team-ooo/requests",
		`{"leaveType":"vacation","startDate":"2026-09-10","endDate":"2026-09-12","reason":"Family trip"}`)
	wantStatus(t, "create leave", create, http.StatusCreated)
	id := strconv.FormatInt(int64(decodeJSONMap(t, create.Body)["id"].(float64)), 10)

	// Pending request is hidden from peer Bob and self-approval is refused.
	bobBoard := f.do(f.tokBob, http.MethodGet, "/api/v1/team-ooo/board?sourceType=group&sourceId=eng@hermex.test&start=2026-09-01&end=2026-09-20", "")
	if strings.Contains(bobBoard.Body.String(), "Family trip") || strings.Contains(bobBoard.Body.String(), `"status":"pending"`) {
		t.Fatalf("pending request leaked to peer: %s", bobBoard.Body.String())
	}
	wantStatus(t, "self approve refused", f.do(f.tokAlice, http.MethodPost, "/api/v1/team-ooo/requests/"+id+"/decide", `{"decision":"approved"}`), http.StatusForbidden)
	wantStatus(t, "peer approve refused", f.do(f.tokBob, http.MethodPost, "/api/v1/team-ooo/requests/"+id+"/decide", `{"decision":"approved"}`), http.StatusForbidden)

	approve := f.do(f.tokMgr, http.MethodPost, "/api/v1/team-ooo/requests/"+id+"/decide", `{"decision":"approved","note":"Approved"}`)
	wantStatus(t, "manager approve", approve, http.StatusOK)
	calID := int64(decodeJSONMap(t, approve.Body)["calendarEventId"].(float64))
	if calID <= 0 {
		t.Fatalf("expected calendarEventId on approval, got %d", calID)
	}
	assertCalendarHasLeaveEvent(t, f.aliceDir, calID)
	assertPeerSeesDateOnly(t, f)
	wantStatus(t, "cancel leave", f.do(f.tokAlice, http.MethodPost, "/api/v1/team-ooo/requests/"+id+"/cancel", `{}`), http.StatusOK)
}

func assertCalendarHasLeaveEvent(t *testing.T, aliceDir string, calID int64) {
	t.Helper()
	st, err := objectstore.OpenExisting(aliceDir)
	mustNoErr(t, "open alice store", err)
	defer closeStore(st)
	if _, err := st.GetMessageProperties(calID, mapi.PrSubject); err != nil {
		t.Fatalf("approved leave calendar event %d missing: %v", calID, err)
	}
	evs, err := ews.CalendarFreeBusy(st, time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC), time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC), false)
	mustNoErr(t, "freebusy", err)
	for i := range evs {
		if evs[i].Status == mapi.BusyOOF {
			return
		}
	}
	t.Fatalf("approved leave calendar event %d not reported as BusyOOF: %+v", calID, evs)
}

func assertPeerSeesDateOnly(t *testing.T, f teamOOOTestFixture) {
	t.Helper()
	wsBoard := f.do(f.tokBob, http.MethodGet, "/api/v1/team-ooo/board?sourceType=workspace&sourceId=ws1&start=2026-09-01&end=2026-09-20", "")
	wantStatus(t, "workspace board", wsBoard, http.StatusOK)
	body := wsBoard.Body.String()
	if !strings.Contains(body, `"leaveType":"vacation"`) || strings.Contains(body, "Family trip") {
		t.Fatalf("unexpected peer visibility on approved leave: %s", body)
	}
}
