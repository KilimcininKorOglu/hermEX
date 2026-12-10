package directory

import (
	"path/filepath"
	"testing"
	"time"
)

func TestMigrationEndpointCRUDAndSecretWrapping(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	d.SetKeySecret([]byte("migration-test-secret-32-bytes!!"))

	bad := []MigrationEndpoint{
		{Name: "", Provider: MigrationProviderM365Graph},
		{Name: "bad-prov", Provider: "unknown"},
		{Name: "bad-imap", Provider: MigrationProviderIMAPXOAUTH2},
		{Name: "bad-ews", Provider: MigrationProviderExchangeEWS},
		{Name: "bad-gws", Provider: MigrationProviderGoogleWorkspace, ServiceAccountJSON: "{not-json"},
	}
	for i := range bad {
		if id, err := d.CreateMigrationEndpoint(bad[i]); err == nil || id != 0 {
			t.Errorf("CreateMigrationEndpoint bad[%d] = (%d, nil), want error", i, id)
		}
	}

	epID, err := d.CreateMigrationEndpoint(MigrationEndpoint{
		Name:         "M365 Prod",
		Provider:     MigrationProviderM365Graph,
		DomainID:     1,
		TenantID:     "contoso.onmicrosoft.com",
		ClientID:     "app-123",
		ClientSecret: "super-secret-value",
		TokenURL:     "https://login.microsoftonline.com/contoso/oauth2/v2.0/token",
		Scopes:       "https://graph.microsoft.com/.default",
		Enabled:      true,
		CreatedBy:    "admin@hermex.test",
	})
	mustNoErr(t, "CreateMigrationEndpoint", err)

	redacted, found, err := d.GetMigrationEndpoint(epID)
	mustNoErr(t, "GetMigrationEndpoint", err)
	wantEq(t, "endpoint found", found, true)
	wantEq(t, "secret redacted", redacted.ClientSecret, "")
	wantEq(t, "secret flag set", redacted.ClientSecretSet, true)

	plain, pFound, err := d.GetMigrationEndpointWithSecrets(epID)
	mustNoErr(t, "GetMigrationEndpointWithSecrets", err)
	wantEq(t, "plain found", pFound, true)
	wantEq(t, "plain secret unwrapped", plain.ClientSecret, "super-secret-value")

	updated, err := d.UpdateMigrationEndpoint(MigrationEndpoint{
		ID: epID, Name: "M365 Prod v2", DomainID: 1, ClientID: "app-456",
		TokenURL: "https://login.microsoftonline.com/contoso/oauth2/v2.0/token", Enabled: true,
	})
	mustNoErr(t, "UpdateMigrationEndpoint preserve secret", err)
	wantEq(t, "endpoint updated", updated, true)
	afterUpd, uFound, err := d.GetMigrationEndpointWithSecrets(epID)
	mustNoErr(t, "GetMigrationEndpointWithSecrets after update", err)
	wantEq(t, "afterUpd found", uFound, true)
	wantEq(t, "client secret preserved on empty update", afterUpd.ClientSecret, "super-secret-value")

	delOK, err := d.DeleteMigrationEndpoint(epID)
	mustNoErr(t, "DeleteMigrationEndpoint", err)
	wantEq(t, "endpoint deleted", delOK, true)
}

func TestMigrationBatchDeltaCutoverAndItemMapLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()
	d.SetKeySecret([]byte("migration-batch-secret-32-bytes!"))

	domID, err := d.CreateDomain("cloud.test", root)
	mustNoErr(t, "CreateDomain", err)
	uid, err := d.CreateUser("alice@cloud.test", "StrongPass!1", filepath.Join(root, "alice"))
	mustNoErr(t, "CreateUser", err)
	if uid <= 0 {
		t.Fatal("expected positive user id")
	}
	epID, err := d.CreateMigrationEndpoint(MigrationEndpoint{
		Name:               "GWS SA",
		Provider:           MigrationProviderGoogleWorkspace,
		DomainID:           domID,
		ServiceAccountJSON: `{"client_email":"mig@proj.iam.gserviceaccount.com","private_key":"synthetic-test-key-material"}`,
		Enabled:            true,
	})
	mustNoErr(t, "CreateMigrationEndpoint GWS", err)

	batchID, err := d.CreateMigrationBatch(MigrationBatch{
		Name: "Wave 1", EndpointID: epID, DomainID: domID,
		SyncIntervalMinutes: 30, SyncMail: true, SyncCalendar: true, SyncContacts: true, SyncTasks: true, SyncRules: true, SyncPermissions: true, UpdateExisting: true,
	}, []MigrationBatchMapping{{SourceUser: "alice@oldworkspace.com", TargetEmail: "alice@cloud.test"}})
	mustNoErr(t, "CreateMigrationBatch", err)

	if delOK, dErr := d.DeleteMigrationEndpoint(epID); dErr == nil || delOK {
		t.Fatal("DeleteMigrationEndpoint succeeded while batch active, want error")
	}

	assertBatchCycleAndItemMap(t, d, batchID)
}

func assertBatchCycleAndItemMap(t *testing.T, d *SQLDirectory, batchID int64) {
	t.Helper()
	job, ok, err := d.ClaimNextMigrationJob()
	mustNoErr(t, "ClaimNextMigrationJob initial", err)
	wantEq(t, "initial claimed", ok, true)
	wantEq(t, "initial phase", job.Phase, MigrationPhaseInitial)
	wantEq(t, "job batch_id", job.BatchID, batchID)

	mustNoErr(t, "UpsertMigrationItem", d.UpsertMigrationItem(job.ID, "event", "gcal-ev-1", 5, 101))
	fid, oid, mapped, err := d.LookupMigrationItem(job.ID, "event", "gcal-ev-1")
	mustNoErr(t, "LookupMigrationItem", err)
	wantEq(t, "item mapped", mapped && fid == 5 && oid == 101, true)

	pastNext := time.Now().Unix() - 10
	mustNoErr(t, "FinishMigrationCycle synced", d.FinishMigrationCycle(
		job.ID, MigrationStatusSynced, MigrationPhaseDelta,
		MigrationProgress{TotalItems: 2, CopiedItems: 2},
		`{"history_id":"123"}`, `{"mail_copied":2}`, pastNext, "",
	))
	mustNoErr(t, "RecomputeMigrationBatchStatus", d.RecomputeMigrationBatchStatus(batchID))

	deltaJob, okDelta, err := d.ClaimNextMigrationJob()
	mustNoErr(t, "ClaimNextMigrationJob delta", err)
	wantEq(t, "delta claimed", okDelta && deltaJob.ID == job.ID, true)
	wantEq(t, "delta phase", deltaJob.Phase, MigrationPhaseDelta)

	mustNoErr(t, "FinishMigrationCycle before cutover", d.FinishMigrationCycle(
		job.ID, MigrationStatusSynced, MigrationPhaseDelta,
		MigrationProgress{TotalItems: 3, CopiedItems: 3},
		`{"history_id":"456"}`, `{"mail_copied":3}`, time.Now().Unix()+3600, "",
	))
	cnt, err := d.TriggerMigrationBatchCutover(batchID, 0)
	mustNoErr(t, "TriggerMigrationBatchCutover", err)
	wantEq(t, "cutover triggered count", cnt, int64(1))

	cutJob, okCut, err := d.ClaimNextMigrationJob()
	mustNoErr(t, "ClaimNextMigrationJob cutover", err)
	wantEq(t, "cutover claimed", okCut && cutJob.ID == job.ID, true)
	wantEq(t, "cutover phase", cutJob.Phase, MigrationPhaseCutover)

	mustNoErr(t, "FinishMigrationCycle completed", d.FinishMigrationCycle(
		job.ID, MigrationStatusCompleted, MigrationPhaseCompleted,
		MigrationProgress{TotalItems: 3, CopiedItems: 3}, `{"done":true}`, `{"mail_copied":3}`, 0, "",
	))
	mustNoErr(t, "RecomputeMigrationBatchStatus completed", d.RecomputeMigrationBatchStatus(batchID))
	detail, found, err := d.GetMigrationBatch(batchID)
	mustNoErr(t, "GetMigrationBatch", err)
	wantEq(t, "batch found", found, true)
	wantEq(t, "batch completed", detail.Batch.Status, MigrationStatusCompleted)
}
