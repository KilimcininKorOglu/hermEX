package directory

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func seedAuditDirectory(t *testing.T) (*SQLDirectory, int64, int64, int64) {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	cleanTables(t, db)
	orgID, err := d.CreateOrg("Acme", "Primary org")
	mustNoErr(t, "CreateOrg", err)
	dom1ID, err := d.CreateDomain("acme.test", "/tmp/acme")
	mustNoErr(t, "CreateDomain dom1", err)
	dom2ID, err := d.CreateDomain("other.test", "/tmp/other")
	mustNoErr(t, "CreateDomain dom2", err)
	ok, err := d.AssignDomainToOrg(dom1ID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	if !ok {
		t.Fatal("AssignDomainToOrg returned false")
	}
	return d, orgID, dom1ID, dom2ID
}

func mustRecordAudit(t *testing.T, d *SQLDirectory, label string, ev AuditEvent) int64 {
	t.Helper()
	id, err := d.RecordAuditEvent(ev)
	mustNoErr(t, label, err)
	return id
}

func mustVerifyValidChain(t *testing.T, d *SQLDirectory, wantChecked int, wantFirst, wantLast, wantPruned int64) {
	t.Helper()
	res, err := d.VerifyAuditChain()
	mustNoErr(t, "VerifyAuditChain", err)
	if !res.Valid || res.Checked != wantChecked || res.FirstID != wantFirst || res.LastID != wantLast || res.PrunedThroughID != wantPruned {
		t.Fatalf("VerifyAuditChain mismatch: got=%+v want(checked=%d first=%d last=%d pruned=%d)",
			res, wantChecked, wantFirst, wantLast, wantPruned)
	}
}

func mustVerifyBrokenAt(t *testing.T, d *SQLDirectory, wantBrokenID int64) {
	t.Helper()
	res, err := d.VerifyAuditChain()
	mustNoErr(t, "VerifyAuditChain broken", err)
	if res.Valid || res.BrokenID != wantBrokenID {
		t.Fatalf("expected broken chain at id=%d, got %+v", wantBrokenID, res)
	}
}

func mustExecAuditSQL(t *testing.T, d *SQLDirectory, query string, args ...any) {
	t.Helper()
	res, err := d.db.Exec(query, args...)
	mustNoErr(t, query, err)
	affected, err := res.RowsAffected()
	mustNoErr(t, "RowsAffected", err)
	if affected == 0 {
		t.Fatalf("expected %q to affect rows", query)
	}
}

func TestAuditChainIntegrityAndTamperDetection(t *testing.T) {
	d, orgID, dom1ID, dom2ID := seedAuditDirectory(t)
	now := time.Now().Unix()

	id1 := mustRecordAudit(t, d, "ev1", AuditEvent{
		OccurredAt: now - 30, Source: AuditSourceMCP, Category: "user", Action: "user.create",
		Outcome: AuditOutcomeSuccess, Actor: "sys@acme.test", ActorUserID: 1, ActorType: AuditActorAdmin,
		AuthMethod: "mcp_token", AuthTokenID: 11, AuthTokenName: "CI Bot", CorrelationID: "corr-1",
		RemoteIP: "198.51.100.10", TargetType: "user", Target: "alice@acme.test",
		OrgID: orgID, DomainID: dom1ID, DetailsJSON: `{"status":0}`,
	})
	id2 := mustRecordAudit(t, d, "ev2", AuditEvent{
		OccurredAt: now - 20, Source: AuditSourceAdminUI, Category: "domain", Action: "domain.update",
		Outcome: AuditOutcomeSuccess, Actor: "sys@acme.test", ActorUserID: 1, ActorType: AuditActorAdmin,
		AuthMethod: "session_cookie", SessionID: "sess-ui-1", CorrelationID: "corr-2",
		RemoteIP: "198.51.100.11", TargetType: "domain", Target: "other.test",
		DomainID: dom2ID, DetailsJSON: `{"max_users":50}`,
	})
	id3 := mustRecordAudit(t, d, "ev3", AuditEvent{
		OccurredAt: now - 10, Source: AuditSourceWebmail, Category: "mailbox", Action: "mailbox.delegate_read",
		Outcome: AuditOutcomeSuccess, Actor: "bob@acme.test", ActorUserID: 2, ActorType: AuditActorDelegate,
		AuthMethod: "webmail_cookie", SessionID: "wm-jti-1", CorrelationID: "corr-3",
		RemoteIP: "198.51.100.12", TargetType: "mailbox", Target: "alice@acme.test",
		OrgID: orgID, DomainID: dom1ID, DetailsJSON: `{"folder":"Inbox"}`,
	})

	mustVerifyValidChain(t, d, 3, id1, id3, 0)
	mustExecAuditSQL(t, d, `UPDATE audit_events SET target = 'tampered.test' WHERE id = ?`, id2)
	mustVerifyBrokenAt(t, d, id2)
}

func TestAuditChainDeletionDetectionAndPruningAnchor(t *testing.T) {
	d, orgID, dom1ID, dom2ID := seedAuditDirectory(t)
	now := time.Now().Unix()
	if orgID == 0 || dom2ID == 0 {
		t.Fatal("expected seeded org and dom2")
	}

	id1 := mustRecordAudit(t, d, "old", AuditEvent{
		OccurredAt: now - 200*86400, Source: AuditSourceCLI, Category: "domain", Action: "domain.create",
		Actor: "cli:root", ActorType: AuditActorAdmin, RemoteIP: "local", Target: "acme.test", DomainID: dom1ID,
	})
	id2 := mustRecordAudit(t, d, "recent", AuditEvent{
		OccurredAt: now - 10, Source: AuditSourceAdminAPI, Category: "user", Action: "user.update",
		Actor: "admin@acme.test", ActorType: AuditActorAdmin, RemoteIP: "203.0.113.5", Target: "u@acme.test", DomainID: dom1ID,
	})

	pruned, err := d.PruneAuditEvents(now - 30*86400)
	mustNoErr(t, "PruneAuditEvents", err)
	wantEq(t, "pruned count", pruned, int64(1))
	mustVerifyValidChain(t, d, 1, id2, id2, id1)

	id3 := mustRecordAudit(t, d, "id3", AuditEvent{OccurredAt: now, Source: AuditSourceCLI, Category: "role", Action: "role.create", Actor: "cli:root"})
	id4 := mustRecordAudit(t, d, "id4", AuditEvent{OccurredAt: now, Source: AuditSourceCLI, Category: "role", Action: "role.delete", Actor: "cli:root"})
	mustExecAuditSQL(t, d, `DELETE FROM audit_events WHERE id = ?`, id3)
	mustVerifyBrokenAt(t, d, id4)
}

func mustListAuditIDs(t *testing.T, d *SQLDirectory, label string, f AuditFilter, wantIDs ...int64) {
	t.Helper()
	items, total, err := d.ListAuditEvents(f)
	mustNoErr(t, label, err)
	if total != len(wantIDs) || len(items) != len(wantIDs) {
		t.Fatalf("%s: total=%d len=%d, want %d (%v)", label, total, len(items), len(wantIDs), wantIDs)
	}
	for i, id := range wantIDs {
		if items[i].ID != id {
			t.Fatalf("%s[%d].ID = %d, want %d", label, i, items[i].ID, id)
		}
	}
}

func TestAuditFiltersAndScopeIsolation(t *testing.T) {
	d, orgID, dom1ID, dom2ID := seedAuditDirectory(t)
	now := time.Now().Unix()

	id1 := mustRecordAudit(t, d, "acme", AuditEvent{
		OccurredAt: now - 10, Source: AuditSourceMCP, Category: "user", Action: "user.password",
		Outcome: AuditOutcomeSuccess, Actor: "ops@acme.test", ActorType: AuditActorAdmin,
		AuthMethod: "mcp_token", AuthTokenID: 42, AuthTokenName: "Ops Token",
		SessionID: "tok-42", CorrelationID: "req-xyz", RemoteIP: "198.51.100.77",
		TargetType: "user", Target: "alice@acme.test", OrgID: orgID, DomainID: dom1ID,
	})
	id2 := mustRecordAudit(t, d, "other", AuditEvent{
		OccurredAt: now - 5, Source: AuditSourceAdminAPI, Category: "domain", Action: "domain.update",
		Outcome: AuditOutcomeDenied, Actor: "ops@other.test", ActorType: AuditActorAdmin,
		RemoteIP: "198.51.100.88", TargetType: "domain", Target: "other.test", DomainID: dom2ID,
	})

	mustListAuditIDs(t, d, "empty scope fail-closed", AuditFilter{AllScopes: false})
	mustListAuditIDs(t, d, "dom1 scope", AuditFilter{DomainIDs: []int64{dom1ID}}, id1)
	mustListAuditIDs(t, d, "org scope", AuditFilter{OrgIDs: []int64{orgID}}, id1)
	mustListAuditIDs(t, d, "all scopes", AuditFilter{AllScopes: true}, id2, id1)
	mustListAuditIDs(t, d, "token + corr + ip filter", AuditFilter{
		AllScopes: true, AuthTokenID: 42, CorrelationID: "req-xyz", RemoteIP: "198.51.100.77",
	}, id1)
}

func runConcurrentAuditBatch(t *testing.T, d *SQLDirectory, domainID int64, workers, perWorker int) {
	t.Helper()
	errs := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range perWorker {
				id, recErr := d.RecordAuditEvent(AuditEvent{
					Source: AuditSourceAdminAPI, Category: "user", Action: "user.update",
					Actor: fmt.Sprintf("w%d@acme.test", worker), DomainID: domainID,
					DetailsJSON: fmt.Sprintf(`{"seq":%d}`, i),
				})
				if recErr != nil {
					errs <- recErr
				} else if id <= 0 {
					errs <- fmt.Errorf("expected positive audit id, got %d", id)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for recErr := range errs {
		t.Fatalf("concurrent RecordAuditEvent failed: %v", recErr)
	}
}

func TestAuditConcurrentWritersAndRetentionSettings(t *testing.T) {
	d, orgID, dom1ID, dom2ID := seedAuditDirectory(t)
	if orgID == 0 || dom2ID == 0 {
		t.Fatal("expected seeded org and dom2")
	}

	if err := d.SetAuditRetentionDays(-1); err == nil {
		t.Fatal("expected SetAuditRetentionDays(-1) to fail")
	}
	mustNoErr(t, "SetAuditRetentionDays 90", d.SetAuditRetentionDays(90))
	st, found, err := d.GetAuditSettings()
	mustNoErr(t, "GetAuditSettings 90", err)
	wantEq(t, "audit settings found", found, true)
	wantEq(t, "RetentionDays", st.RetentionDays, 90)

	const workers = 6
	const perWorker = 5
	runConcurrentAuditBatch(t, d, dom1ID, workers, perWorker)

	ver, err := d.VerifyAuditChain()
	mustNoErr(t, "VerifyAuditChain concurrent", err)
	wantEq(t, "concurrent chain valid", ver.Valid, true)
	wantEq(t, "concurrent checked count", ver.Checked, workers*perWorker)
}

func TestAuditShardedChainDetectsTailDeletionAndMultiSourceParallelism(t *testing.T) {
	d, _, dom1ID, dom2ID := seedAuditDirectory(t)
	sources := []string{AuditSourceAdminAPI, AuditSourceWebmail, AuditSourceIMAP, AuditSourceMTA, AuditSourceMCP}
	var wg sync.WaitGroup
	errs := make(chan error, len(sources)*6)
	for sIdx, src := range sources {
		domID := dom1ID
		if sIdx%2 == 1 {
			domID = dom2ID
		}
		wg.Go(func() {
			for i := range 6 {
				id, err := d.RecordAuditEvent(AuditEvent{
					Source: src, Category: "auth", Action: "auth.login",
					Actor: fmt.Sprintf("u%d@acme.test", i), DomainID: domID,
				})
				if err != nil {
					errs <- err
				} else if id <= 0 {
					errs <- fmt.Errorf("invalid id %d", id)
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel multi-shard write failed: %v", err)
	}

	ver, err := d.VerifyAuditChain()
	mustNoErr(t, "VerifyAuditChain multi-shard", err)
	wantEq(t, "multi-shard valid", ver.Valid, true)
	wantEq(t, "multi-shard checked", ver.Checked, len(sources)*6)
	if ver.ShardCount < 2 {
		t.Fatalf("expected multiple active shards, got ShardCount=%d", ver.ShardCount)
	}

	// Deleting the very last event of a shard must be caught via audit_chain_heads.tail_hash!
	mustExecAuditSQL(t, d, `DELETE FROM audit_events WHERE id = ?`, ver.LastID)
	mustVerifyBrokenAt(t, d, ver.LastID)
}
