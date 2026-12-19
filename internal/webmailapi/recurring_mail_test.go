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

type fakeRecurringStore struct {
	directory.StaticAccounts
	settings directory.RecurringMailSettings
	foundSet bool
	rules    map[string]directory.RecurringMailRule
	runs     []directory.RecurringMailRun
	nextRun  int64
}

func (f *fakeRecurringStore) Authenticate(user, password string) (string, bool) {
	if password == "" {
		return "", false
	}
	return f.Resolve(user)
}
func (f *fakeRecurringStore) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}
func (f *fakeRecurringStore) IsLocalDomain(dom string) (bool, error) {
	return dom == "acme.test", nil
}
func (f *fakeRecurringStore) GetRecurringMailSettings() (directory.RecurringMailSettings, bool, error) {
	if !f.foundSet {
		return directory.DefaultRecurringMailSettings(), false, nil
	}
	return f.settings, true, nil
}
func (f *fakeRecurringStore) CreateRecurringMailRule(r directory.RecurringMailRule) (directory.RecurringMailRule, error) {
	if f.rules == nil {
		f.rules = map[string]directory.RecurringMailRule{}
	}
	r.ID = "rr-test-1"
	f.rules[r.ID] = r
	return r, nil
}
func (f *fakeRecurringStore) UpdateRecurringMailRule(r directory.RecurringMailRule) (directory.RecurringMailRule, error) {
	f.rules[r.ID] = r
	return r, nil
}
func (f *fakeRecurringStore) DeleteRecurringMailRule(id, email string) error {
	r, ok := f.rules[id]
	if !ok || r.UserEmail != email {
		return directory.ErrRecurringRuleNotFound
	}
	delete(f.rules, id)
	return nil
}
func (f *fakeRecurringStore) SetRecurringMailRuleStatus(id, email, status string, nextRun, nextTrig int64) (directory.RecurringMailRule, error) {
	r, ok := f.rules[id]
	if !ok || r.UserEmail != email {
		return directory.RecurringMailRule{}, directory.ErrRecurringRuleNotFound
	}
	r.Status, r.NextRunAt, r.NextTriggerAt = status, nextRun, nextTrig
	f.rules[id] = r
	return r, nil
}
func (f *fakeRecurringStore) GetRecurringMailRuleForUser(id, email string) (directory.RecurringMailRule, bool, error) {
	r, ok := f.rules[id]
	if !ok || r.UserEmail != email {
		return directory.RecurringMailRule{}, false, nil
	}
	return r, true, nil
}
func (f *fakeRecurringStore) ListRecurringMailRulesForUser(email string, _ int) ([]directory.RecurringMailRule, error) {
	var out []directory.RecurringMailRule
	for _, r := range f.rules {
		if r.UserEmail == email {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeRecurringStore) CountRecurringMailRulesForUser(email string) (int, error) {
	n := 0
	for _, r := range f.rules {
		if r.UserEmail == email && r.Status != directory.RecurringRuleCompleted {
			n++
		}
	}
	return n, nil
}
func (f *fakeRecurringStore) ClaimDueRecurringMailRule(string, int64, int64) (directory.RecurringMailRule, bool, error) {
	for _, r := range f.rules {
		if r.Status == directory.RecurringRuleActive {
			return r, true, nil
		}
	}
	return directory.RecurringMailRule{}, false, nil
}
func (f *fakeRecurringStore) RecordRecurringMailRunAndAdvance(run directory.RecurringMailRun, adv directory.RecurringAdvanceUpdate) (directory.RecurringMailRun, error) {
	f.nextRun++
	run.ID = f.nextRun
	f.runs = append(f.runs, run)
	if r, ok := f.rules[adv.RuleID]; ok {
		r.OccurrenceCount, r.NextRunAt, r.NextTriggerAt, r.Status = adv.OccurrenceCount, adv.NextRunAt, adv.NextTriggerAt, adv.Status
		f.rules[adv.RuleID] = r
	}
	return run, nil
}
func (f *fakeRecurringStore) ListRecurringMailRunsForUser(email, _, _ string, _ int) ([]directory.RecurringMailRun, error) {
	var out []directory.RecurringMailRun
	for _, run := range f.runs {
		if run.UserEmail == email {
			out = append(out, run)
		}
	}
	return out, nil
}
func (f *fakeRecurringStore) GetRecurringMailRunForUser(id int64, email string) (directory.RecurringMailRun, bool, error) {
	for _, run := range f.runs {
		if run.ID == id && run.UserEmail == email {
			return run, true, nil
		}
	}
	return directory.RecurringMailRun{}, false, nil
}
func (f *fakeRecurringStore) TransitionRecurringMailRun(id int64, email, expected, target, errMsg string, execAt int64) (bool, error) {
	for i := range f.runs {
		if f.runs[i].ID == id && f.runs[i].UserEmail == email && f.runs[i].Status == expected {
			f.runs[i].Status, f.runs[i].ErrorMsg, f.runs[i].ExecutedAt = target, errMsg, execAt
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeRecurringStore) ExpireAwaitingRecurringMailRuns(nowUnix int64) ([]directory.RecurringMailRun, error) {
	var out []directory.RecurringMailRun
	for i := range f.runs {
		if f.runs[i].Status == directory.RecurringRunAwaiting && f.runs[i].ApprovalExpiresAt <= nowUnix {
			f.runs[i].Status = directory.RecurringRunExpired
			out = append(out, f.runs[i])
		}
	}
	return out, nil
}
func (f *fakeRecurringStore) PruneOldRecurringMailRuns(int64) (int64, error) { return 0, nil }

func TestRecurringMailApprovalFlowAndGuards(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	for _, dir := range []string{aliceDir, bobDir} {
		st, err := objectstore.Open(dir)
		mustNoErr(t, "open store", err)
		mustNoErr(t, "close store", st.Close())
	}
	store := &fakeRecurringStore{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceDir},
			"bob@acme.test":   {MailboxPath: bobDir},
		},
		settings: directory.DefaultRecurringMailSettings(),
		foundSet: true,
	}
	secret := []byte("recurring-mail-test-secret-32byt")
	srv := NewServer(store, store, nil, "mail.acme.test", secret, "", false)

	assertRecurringRejectsFastCron(t, srv, secret, aliceDir)
	ruleID := createApprovalRuleAndRunNow(t, srv, secret, aliceDir)
	assertDraftStagedAndSkipFlow(t, srv, secret, aliceDir, bobDir, store, ruleID)
	assertApproveDeliversAndRemovesDraft(t, srv, secret, aliceDir, bobDir, store, ruleID)
}

func assertRecurringRejectsFastCron(t *testing.T, srv *Server, secret []byte, aliceDir string) {
	t.Helper()
	bad, err := json.Marshal(recurringRuleReq{
		Name: "Too Fast", To: []string{"bob@acme.test"}, SubjectTemplate: "Ping",
		BodyTemplate: "Hi", ScheduleKind: "cron", CronExpr: "*/1 * * * *",
	})
	mustNoErr(t, "marshal bad", err)
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/rules", bad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("every-minute cron status=%d, want 400", rec.Code)
	}
}

func createApprovalRuleAndRunNow(t *testing.T, srv *Server, secret []byte, aliceDir string) string {
	t.Helper()
	payload, err := json.Marshal(recurringRuleReq{
		Name: "Weekly Report", To: []string{"bob@acme.test"}, SubjectTemplate: "Report {week}",
		BodyTemplate: "<p>Run {run_number}</p>", IsHTML: true, SaveSentCopy: true,
		ScheduleKind: "weekly", Hour: 9, Minute: 0, Weekday: 1, Timezone: "UTC",
		RequireApproval: true, ApprovalLeadMinutes: 60, ApprovalTimeoutMinutes: 120,
	})
	mustNoErr(t, "marshal create", err)
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/rules", payload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create rule status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created directory.RecurringMailRule
	mustNoErr(t, "decode rule", json.Unmarshal(rec.Body.Bytes(), &created))
	return created.ID
}

func assertDraftStagedAndSkipFlow(t *testing.T, srv *Server, secret []byte, aliceDir, bobDir string, store *fakeRecurringStore, ruleID string) {
	t.Helper()
	rNow := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/rules/"+ruleID+"/run-now", nil)
	if rNow.Code != http.StatusOK {
		t.Fatalf("run-now status=%d body=%s", rNow.Code, rNow.Body.String())
	}
	var run directory.RecurringMailRun
	mustNoErr(t, "decode run", json.Unmarshal(rNow.Body.Bytes(), &run))
	if run.Status != directory.RecurringRunAwaiting || run.DraftUID == 0 {
		t.Fatalf("expected awaiting_approval with draft, got %+v", run)
	}
	// Cross-user skip must be refused.
	cross := mergeCookieReq(t, srv, secret, "bob@acme.test", bobDir, http.MethodPost, "/api/v1/recurring-mail/runs/"+strconv.FormatInt(run.ID, 10)+"/skip", nil)
	if cross.Code != http.StatusNotFound {
		t.Fatalf("cross-user skip status=%d, want 404", cross.Code)
	}
	// Owner skip removes pending draft without delivering.
	skip := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/runs/"+strconv.FormatInt(run.ID, 10)+"/skip", nil)
	if skip.Code != http.StatusOK || store.runs[0].Status != directory.RecurringRunSkipped {
		t.Fatalf("skip failed status=%d run=%+v", skip.Code, store.runs[0])
	}
	assertFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox), 0)
}

func assertApproveDeliversAndRemovesDraft(t *testing.T, srv *Server, secret []byte, aliceDir, bobDir string, store *fakeRecurringStore, ruleID string) {
	t.Helper()
	rNow := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/rules/"+ruleID+"/run-now", nil)
	var run directory.RecurringMailRun
	mustNoErr(t, "decode run2", json.Unmarshal(rNow.Body.Bytes(), &run))
	app := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/runs/"+strconv.FormatInt(run.ID, 10)+"/approve", nil)
	if app.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", app.Code, app.Body.String())
	}
	assertFolderCount(t, bobDir, int64(mapi.PrivateFIDInbox), 1)
	assertFolderCount(t, aliceDir, int64(mapi.PrivateFIDDraft), 0)
	if len(store.runs) != 2 || store.runs[1].Status != directory.RecurringRunSent {
		t.Fatalf("expected run 2 sent, got %+v", store.runs)
	}
	// Expired approval must fail closed with 410.
	run3 := directory.RecurringMailRun{ID: 99, RuleID: ruleID, UserEmail: "alice@acme.test", Status: directory.RecurringRunAwaiting, ApprovalExpiresAt: time.Now().Unix() - 10}
	store.runs = append(store.runs, run3)
	exp := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/recurring-mail/runs/99/approve", nil)
	if exp.Code != http.StatusGone {
		t.Fatalf("expired approve status=%d, want 410", exp.Code)
	}
}

func assertFolderCount(t *testing.T, dir string, fid int64, want int) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open existing", err)
	defer closeStore(st)
	msgs, err := st.ListMessages(fid)
	mustNoErr(t, "list msgs", err)
	if len(msgs) != want {
		t.Fatalf("folder %d count=%d, want %d", fid, len(msgs), want)
	}
}
