package directory

import (
	"errors"
	"testing"
	"time"
)

func TestMailMergeSettingsAndJobLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	seedUser(t, d, root, "alice@acme.test", "secret-pw1")
	seedUser(t, d, root, "bob@acme.test", "secret-pw1")

	assertMailMergeSettingsRoundTrip(t, d)
	job := createSampleMailMergeJob(t, d)
	assertMailMergeIDORProtection(t, d, job.ID)
	assertMailMergeClaimAndComplete(t, d, job.ID)
	assertMailMergeCancelPending(t, d)
}

func assertMailMergeSettingsRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	st, found, err := d.GetMailMergeSettings()
	mustNoErr(t, "GetMailMergeSettings default", err)
	if found || !st.Enabled || st.MaxRecipientsPerJob != DefaultMailMergeMaxRecipients {
		t.Fatalf("unexpected default settings: found=%t st=%+v", found, st)
	}
	bad := st
	bad.MaxRecipientsPerJob = 0
	if err := d.SetMailMergeSettings(bad); err == nil {
		t.Fatalf("expected error for zero max_recipients_per_job")
	}
	st.MaxRecipientsPerJob = 100
	st.SendDelayMS = 50
	st.AllowExternal = false
	mustNoErr(t, "SetMailMergeSettings", d.SetMailMergeSettings(st))
	got, found, err := d.GetMailMergeSettings()
	mustNoErr(t, "GetMailMergeSettings saved", err)
	if !found || got.MaxRecipientsPerJob != 100 || got.SendDelayMS != 50 || got.AllowExternal {
		t.Fatalf("unexpected saved settings: found=%t got=%+v", found, got)
	}
}

func createSampleMailMergeJob(t *testing.T, d *SQLDirectory) MailMergeJob {
	t.Helper()
	job, err := d.CreateMailMergeJob(MailMergeCreateInput{
		UserEmail:       "alice@acme.test",
		FromAddr:        "alice@acme.test",
		MailboxPath:     "/tmp/alice",
		SourceType:      "csv",
		SourceLabel:     "customers.csv",
		SubjectTemplate: "Hello {{name}}",
		BodyTemplate:    "<p>Hi {{name}}</p>",
		IsHTML:          true,
		SaveSentCopy:    true,
		Recipients: []MailMergeRecipientInput{
			{Email: "bob@acme.test", Vars: map[string]string{"name": "Bob"}},
			{Email: "charlie@acme.test", Vars: map[string]string{"name": "Charlie"}},
		},
	})
	mustNoErr(t, "CreateMailMergeJob", err)
	wantEq(t, "total_count", job.TotalCount, 2)
	wantEq(t, "status", job.Status, MailMergeStatusQueued)
	cnt, err := d.CountUserMailMergeJobsSince("alice@acme.test", time.Now().Unix()-3600)
	mustNoErr(t, "CountUserMailMergeJobsSince", err)
	wantEq(t, "daily count", cnt, 1)
	return job
}

func assertMailMergeIDORProtection(t *testing.T, d *SQLDirectory, jobID string) {
	t.Helper()
	_, found, err := d.GetMailMergeJobForUser(jobID, "bob@acme.test")
	mustNoErr(t, "GetMailMergeJobForUser wrong owner", err)
	wantEq(t, "other user must not read job", found, false)
	_, err = d.CancelMailMergeJob(jobID, "bob@acme.test", time.Now().Unix())
	if !errors.Is(err, ErrMailMergeNotFound) {
		t.Fatalf("expected ErrMailMergeNotFound for wrong owner cancel, got %v", err)
	}
}

func assertMailMergeClaimAndComplete(t *testing.T, d *SQLDirectory, jobID string) {
	t.Helper()
	now := time.Now().Unix()
	item1, found, err := d.ClaimNextMailMergeRecipient("worker-a", now)
	mustNoErr(t, "claim first", err)
	wantEq(t, "claim1 found", found, true)
	mustNoErr(t, "complete1", d.CompleteMailMergeRecipient(item1.Recipient.ID, jobID, MailMergeRcptSent, "Hello Bob", "", now))

	item2, found, err := d.ClaimNextMailMergeRecipient("worker-b", now)
	mustNoErr(t, "claim second", err)
	wantEq(t, "claim2 found", found, true)
	mustNoErr(t, "complete2", d.CompleteMailMergeRecipient(item2.Recipient.ID, jobID, MailMergeRcptFailed, "Hello Charlie", "smtp fail", now))

	got, ok, err := d.GetMailMergeJobForUser(jobID, "alice@acme.test")
	mustNoErr(t, "GetMailMergeJobForUser", err)
	if !ok || got.Status != MailMergeStatusPartial || got.SentCount != 1 || got.FailedCount != 1 || len(got.Recipients) != 2 {
		t.Fatalf("unexpected final job: ok=%t got=%+v", ok, got)
	}
}

func assertMailMergeCancelPending(t *testing.T, d *SQLDirectory) {
	t.Helper()
	job, err := d.CreateMailMergeJob(MailMergeCreateInput{
		UserEmail: "alice@acme.test", FromAddr: "alice@acme.test", MailboxPath: "/tmp/alice",
		SourceType: "csv", SubjectTemplate: "S", BodyTemplate: "B",
		Recipients: []MailMergeRecipientInput{{Email: "bob@acme.test"}},
	})
	mustNoErr(t, "create cancellable job", err)
	cancelled, err := d.CancelMailMergeJob(job.ID, "alice@acme.test", time.Now().Unix())
	mustNoErr(t, "CancelMailMergeJob", err)
	if cancelled.Status != MailMergeStatusCancelled || cancelled.SkippedCount != 1 {
		t.Fatalf("unexpected cancelled job: %+v", cancelled)
	}
	_, found, err := d.ClaimNextMailMergeRecipient("worker-c", time.Now().Unix())
	mustNoErr(t, "claim after cancel", err)
	wantEq(t, "no pending recipients after cancel", found, false)
}
