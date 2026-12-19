package webmailapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeWebmailMergeStore struct {
	directory.StaticAccounts
	settings    directory.MailMergeSettings
	foundSet    bool
	jobs        map[string]directory.MailMergeJob
	recipients  []directory.MailMergeRecipient
	nextRcptID  int64
	tpls        []directory.CentralSignatureTemplate
	banners     []directory.CampaignBanner
	profile     map[string]string
	groups      []string
	localDomain bool
}

func (f *fakeWebmailMergeStore) Authenticate(user, password string) (string, bool) {
	if password == "" {
		return "", false
	}
	return f.Resolve(user)
}
func (f *fakeWebmailMergeStore) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}
func (f *fakeWebmailMergeStore) DomainScope(dom string) (int64, int64, bool, error) {
	if dom == "acme.test" {
		return 1, 10, true, nil
	}
	return 0, 0, false, nil
}
func (f *fakeWebmailMergeStore) SenderProfile(string) (map[string]string, error) {
	return f.profile, nil
}
func (f *fakeWebmailMergeStore) UserGroupAddresses(string) ([]string, error) { return f.groups, nil }
func (f *fakeWebmailMergeStore) ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error) {
	return f.tpls, nil
}
func (f *fakeWebmailMergeStore) ListActiveCampaignBanners(int64) ([]directory.CampaignBanner, error) {
	return f.banners, nil
}
func (f *fakeWebmailMergeStore) IsLocalDomain(dom string) (bool, error) {
	return dom == "acme.test" || f.localDomain, nil
}
func (f *fakeWebmailMergeStore) GetMailMergeSettings() (directory.MailMergeSettings, bool, error) {
	if !f.foundSet {
		return directory.DefaultMailMergeSettings(), false, nil
	}
	return f.settings, true, nil
}
func (f *fakeWebmailMergeStore) CreateMailMergeJob(in directory.MailMergeCreateInput) (directory.MailMergeJob, error) {
	if f.jobs == nil {
		f.jobs = map[string]directory.MailMergeJob{}
	}
	id := "mm-test-1"
	job := directory.MailMergeJob{
		ID: id, UserEmail: in.UserEmail, FromAddr: in.FromAddr, MailboxPath: in.MailboxPath,
		SourceType: in.SourceType, SourceLabel: in.SourceLabel, SubjectTemplate: in.SubjectTemplate,
		BodyTemplate: in.BodyTemplate, IsHTML: in.IsHTML, SaveSentCopy: in.SaveSentCopy,
		Status: directory.MailMergeStatusQueued, TotalCount: len(in.Recipients),
	}
	f.jobs[id] = job
	for i := range in.Recipients {
		f.nextRcptID++
		f.recipients = append(f.recipients, directory.MailMergeRecipient{
			ID: f.nextRcptID, JobID: id, RowIndex: i + 1,
			RecipientEmail: in.Recipients[i].Email, Vars: in.Recipients[i].Vars,
			Status: directory.MailMergeRcptPending,
		})
	}
	return job, nil
}
func (f *fakeWebmailMergeStore) CountUserMailMergeJobsSince(email string, sinceUnix int64) (int, error) {
	n := 0
	for _, j := range f.jobs {
		if j.UserEmail == email && j.CreatedAt >= sinceUnix-86400 {
			n++
		}
	}
	return n, nil
}
func (f *fakeWebmailMergeStore) ListMailMergeJobsForUser(email string, limit int) ([]directory.MailMergeJob, error) {
	var out []directory.MailMergeJob
	for _, j := range f.jobs {
		if j.UserEmail == email {
			out = append(out, j)
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}
func (f *fakeWebmailMergeStore) GetMailMergeJobForUser(id, email string) (directory.MailMergeJob, bool, error) {
	j, ok := f.jobs[id]
	if !ok || j.UserEmail != email {
		return directory.MailMergeJob{}, false, nil
	}
	return j, true, nil
}
func (f *fakeWebmailMergeStore) CancelMailMergeJob(id, email string, nowUnix int64) (directory.MailMergeJob, error) {
	j, ok := f.jobs[id]
	if !ok || j.UserEmail != email {
		return directory.MailMergeJob{}, directory.ErrMailMergeNotFound
	}
	j.Status = directory.MailMergeStatusCancelled
	j.UpdatedAt = nowUnix
	f.jobs[id] = j
	return j, nil
}
func (f *fakeWebmailMergeStore) ClaimNextMailMergeRecipient(worker string, now int64) (directory.MailMergeWorkItem, bool, error) {
	for i := range f.recipients {
		if f.recipients[i].Status == directory.MailMergeRcptPending {
			f.recipients[i].Status = directory.MailMergeRcptProcessing
			f.recipients[i].ClaimedBy = worker
			f.recipients[i].ClaimedAt = now
			j := f.jobs[f.recipients[i].JobID]
			return directory.MailMergeWorkItem{Recipient: f.recipients[i], Job: j}, true, nil
		}
	}
	return directory.MailMergeWorkItem{}, false, nil
}
func (f *fakeWebmailMergeStore) CompleteMailMergeRecipient(recID int64, jobID, status, subj, errMsg string, now int64) error {
	for i := range f.recipients {
		if f.recipients[i].ID == recID {
			f.recipients[i].Status = status
			f.recipients[i].RenderedSubject = subj
			f.recipients[i].ErrorMsg = errMsg
			f.recipients[i].SentAt = now
		}
	}
	j := f.jobs[jobID]
	if status == directory.MailMergeRcptSent {
		j.SentCount++
	} else {
		j.FailedCount++
	}
	if j.SentCount+j.FailedCount >= j.TotalCount {
		j.Status = directory.MailMergeStatusCompleted
	}
	f.jobs[jobID] = j
	return nil
}
func (f *fakeWebmailMergeStore) ReclaimStaleMailMergeRecipients(int64) (int64, error) { return 0, nil }
func (f *fakeWebmailMergeStore) PruneOldMailMergeJobs(int64) (int64, error)           { return 0, nil }

func TestCentralSignaturePreviewAndMailMergeFlow(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	stA, err := objectstore.Open(aliceDir)
	mustNoErr(t, "open alice store", err)
	mustNoErr(t, "close alice store", stA.Close())
	stB, err := objectstore.Open(bobDir)
	mustNoErr(t, "open bob store", err)
	mustNoErr(t, "close bob store", stB.Close())

	mergeStore := &fakeWebmailMergeStore{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceDir},
			"bob@acme.test":   {MailboxPath: bobDir},
		},
		profile: map[string]string{"name": "Alice", "title": "Lead", "department": "Eng", "email": "alice@acme.test", "domain": "acme.test"},
		tpls: []directory.CentralSignatureTemplate{{
			ID: 1, Name: "Corp Sig", ScopeType: directory.RuleScopeGlobal, Priority: 1, Enabled: true,
			Direction: directory.SignatureDirectionExternal, SuppressPersonal: true,
			HTMLTemplate: "<p>{name} | {title}</p>",
		}},
		settings: directory.MailMergeSettings{Enabled: true, MaxRecipientsPerJob: 10, MaxJobsPerDay: 5, SendDelayMS: 0, AllowExternal: true},
		foundSet: true,
	}
	secret := []byte("test-secret-key-32-bytes-minimum")
	srv := NewServer(mergeStore, mergeStore, nil, "mail.acme.test", secret, "", false)

	assertCentralPreviewResp(t, srv, secret, aliceDir)
	assertMailMergePreviewCreateAndRun(t, srv, secret, mergeStore, aliceDir, bobDir)
}

func mergeCookieReq(t *testing.T, srv *Server, secret []byte, user, mbox, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Buffer
	if body != nil {
		buf = bytes.NewBuffer(body)
	} else {
		buf = &bytes.Buffer{}
	}
	req := httptest.NewRequest(method, path, buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := mintToken(secret, sessionClaims{Email: user, Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func assertCentralPreviewResp(t *testing.T, srv *Server, secret []byte, aliceDir string) {
	t.Helper()
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodGet, "/api/v1/signatures/central-preview?direction=external", nil)
	var out map[string]any
	mustNoErr(t, "decode preview", json.Unmarshal(rec.Body.Bytes(), &out))
	if rec.Code != http.StatusOK || out["matched"] != true || out["suppress_personal"] != true {
		t.Fatalf("central preview = (%d, %+v)", rec.Code, out)
	}
}

func assertMailMergePreviewCreateAndRun(t *testing.T, srv *Server, secret []byte, store *fakeWebmailMergeStore, aliceDir, bobDir string) {
	t.Helper()
	payload := []byte(`{"sourceType":"csv","csv":"email,name\nbob@acme.test,Bob\n","subjectTemplate":"Hi {{name}}","bodyTemplate":"<p>Hello {{name}}</p>","isHtml":true,"saveSentCopy":true}`)
	pRec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/mail-merge/preview", payload)
	if pRec.Code != http.StatusOK {
		t.Fatalf("mail-merge preview status = %d body=%s", pRec.Code, pRec.Body.String())
	}
	cRec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/mail-merge/jobs", payload)
	var job directory.MailMergeJob
	mustNoErr(t, "decode job", json.Unmarshal(cRec.Body.Bytes(), &job))
	if cRec.Code != http.StatusCreated || job.ID == "" {
		t.Fatalf("create job = (%d, %+v)", cRec.Code, job)
	}
	idorRec := mergeCookieReq(t, srv, secret, "bob@acme.test", bobDir, http.MethodGet, "/api/v1/mail-merge/jobs/"+job.ID, nil)
	if idorRec.Code != http.StatusNotFound {
		t.Fatalf("cross-user GET job = %d, want 404", idorRec.Code)
	}
	srv.runMailMergeTick(context.Background(), store, time.Now())
	stB, err := objectstore.OpenExisting(bobDir)
	mustNoErr(t, "open bob inbox", err)
	defer closeStore(stB)
	msgs, err := stB.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list bob inbox", err)
	if len(msgs) != 1 || store.jobs[job.ID].SentCount != 1 {
		t.Fatalf("bob inbox=%d sentCount=%d", len(msgs), store.jobs[job.ID].SentCount)
	}
}
