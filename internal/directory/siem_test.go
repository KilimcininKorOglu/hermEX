package directory

import (
	"testing"
	"time"
)

func TestSIEMSinkCRUDSecretWrappingAndFailureBreaker(t *testing.T) {
	d, _, _, _ := seedAuditDirectory(t)
	d.SetKeySecret([]byte("siem-test-wrapping-secret-32bytes"))

	id, err := d.CreateSIEMSink(SIEMSink{
		Name:          "Splunk Prod",
		Kind:          SIEMKindSplunkHEC,
		Format:        SIEMFormatSplunkJSON,
		Endpoint:      "https://splunk.example.com:8088/services/collector/event",
		HECToken:      "hec-secret-token-xyz",
		HECIndex:      "mail_audit",
		Sources:       []string{AuditSourceAdminAPI, AuditSourceMCP},
		Categories:    []string{"auth", "user"},
		Outcomes:      []string{AuditOutcomeDenied, AuditOutcomeFailure},
		BatchSize:     200,
		Enabled:       true,
		AllowInternal: false,
	})
	mustNoErr(t, "CreateSIEMSink", err)

	got, found, err := d.GetSIEMSink(id)
	mustNoErr(t, "GetSIEMSink", err)
	wantEq(t, "found", found, true)
	wantEq(t, "HECToken unwrapped", got.HECToken, "hec-secret-token-xyz")
	wantEq(t, "HECTokenSet", got.HECTokenSet, true)
	wantEq(t, "BatchSize", got.BatchSize, 200)

	// Confirm raw DB column is encrypted with wrapPrefix.
	var rawEnc string
	mustNoErr(t, "read raw hec_token_enc", d.db.QueryRow(`SELECT hec_token_enc FROM siem_sinks WHERE id = ?`, id).Scan(&rawEnc))
	if rawEnc == "hec-secret-token-xyz" || len(rawEnc) < len(wrapPrefix) || rawEnc[:len(wrapPrefix)] != wrapPrefix {
		t.Fatalf("expected encrypted hec_token_enc, got %q", rawEnc)
	}

	// Update preserving omitted token when HECTokenSet is true.
	got.HECToken = ""
	got.HECIndex = "mail_sec"
	ok, err := d.UpdateSIEMSink(got)
	mustNoErr(t, "UpdateSIEMSink", err)
	wantEq(t, "updated", ok, true)

	after, _, err := d.GetSIEMSink(id)
	mustNoErr(t, "GetSIEMSink after update", err)
	wantEq(t, "preserved HECToken", after.HECToken, "hec-secret-token-xyz")
	wantEq(t, "updated HECIndex", after.HECIndex, "mail_sec")

	// Test cursor success update & failure auto-pause circuit breaker.
	now := time.Now().Unix()
	mustNoErr(t, "UpdateSIEMSinkSuccess", d.UpdateSIEMSinkSuccess(id, 42, map[int64]int64{41: now}, 5, now))
	afterOK, _, err := d.GetSIEMSink(id)
	mustNoErr(t, "GetSIEMSink after success", err)
	wantEq(t, "LastSentAuditID", afterOK.LastSentAuditID, int64(42))
	wantEq(t, "EventsSent", afterOK.EventsSent, int64(5))
	wantEq(t, "PendingGaps[41]", afterOK.PendingGaps[41], now)

	paused1, err := d.UpdateSIEMSinkFailure(id, "dial timeout", now+10, 2, now)
	mustNoErr(t, "UpdateSIEMSinkFailure 1", err)
	wantEq(t, "paused after 1 fail", paused1, false)

	paused2, err := d.UpdateSIEMSinkFailure(id, "dial timeout", now+30, 2, now+10)
	mustNoErr(t, "UpdateSIEMSinkFailure 2", err)
	wantEq(t, "paused after 2 fails", paused2, true)

	resumed, err := d.SetSIEMSinkPaused(id, false, "")
	mustNoErr(t, "SetSIEMSinkPaused resume", err)
	wantEq(t, "resumed", resumed, true)

	deleted, err := d.DeleteSIEMSink(id)
	mustNoErr(t, "DeleteSIEMSink", err)
	wantEq(t, "deleted", deleted, true)
}

func TestListAuditEventsForSIEMWithGaps(t *testing.T) {
	d, _, dom1ID, _ := seedAuditDirectory(t)
	id1 := mustRecordAudit(t, d, "ev1", AuditEvent{Source: AuditSourceAdminAPI, Category: "user", Action: "user.create", DomainID: dom1ID})
	id2 := mustRecordAudit(t, d, "ev2", AuditEvent{Source: AuditSourceMCP, Category: "role", Action: "role.create", DomainID: dom1ID})
	id3 := mustRecordAudit(t, d, "ev3", AuditEvent{Source: AuditSourceWebmail, Category: "auth", Action: "auth.login", DomainID: dom1ID})

	got, err := d.ListAuditEventsForSIEM(id2, []int64{id1}, 10)
	mustNoErr(t, "ListAuditEventsForSIEM", err)
	if len(got) != 2 || got[0].ID != id1 || got[1].ID != id3 {
		t.Fatalf("expected [id1=%d, id3=%d], got %+v", id1, id3, got)
	}
}
