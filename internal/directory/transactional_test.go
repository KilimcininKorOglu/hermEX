package directory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTransactionalKeyLifecycleScopeAndQuota(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	t.Cleanup(func() { cleanTables(t, db) })

	empty, err := d.ListTransactionalKeys()
	mustNoErr(t, "list empty keys", err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ListTransactionalKeys() = %#v, want non-nil empty slice", empty)
	}

	orgID, err := d.CreateOrg("AcmeCorp", "Acme")
	mustNoErr(t, "create org", err)
	domAID, err := d.CreateDomain("acme.test", "/tmp/acme")
	mustNoErr(t, "create domain a", err)
	domBID, err := d.CreateDomain("alerts.test", "/tmp/alerts")
	mustNoErr(t, "create domain b", err)
	otherDomID, err := d.CreateDomain("other.test", "/tmp/other")
	mustNoErr(t, "create other domain", err)
	okAttach, err := d.AssignDomainToOrg(domAID, orgID)
	mustNoErr(t, "attach a", err)
	wantEq(t, "attach a ok", okAttach, true)
	okAttach, err = d.AssignDomainToOrg(domBID, orgID)
	mustNoErr(t, "attach b", err)
	wantEq(t, "attach b ok", okAttach, true)

	// Cross-domain allowed_senders rejected on create.
	_, _, err = d.CreateTransactionalKey(TransactionalKeyCreateInput{
		Name:           "Bad Cross Domain",
		ScopeType:      TransactionalScopeDomain,
		ScopeID:        domAID,
		AllowedSenders: []string{"noreply@other.test"},
		HourlyQuota:    10,
	})
	if !errors.Is(err, ErrInvalidTransactionalKey) {
		t.Fatalf("expected ErrInvalidTransactionalKey for cross-domain sender, got %v", err)
	}

	rawDom, domInfo, err := d.CreateTransactionalKey(TransactionalKeyCreateInput{
		Name:            "CI Domain Key",
		ScopeType:       TransactionalScopeDomain,
		ScopeID:         domAID,
		AllowedSenders:  []string{"noreply@acme.test", "*@acme.test"},
		HourlyQuota:     3,
		DefaultPriority: 4,
		CreatedBy:       "postmaster@acme.test",
	})
	mustNoErr(t, "create domain key", err)
	if !strings.HasPrefix(rawDom, TransactionalKeyPrefix) {
		t.Fatalf("raw key missing prefix: %q", rawDom)
	}
	wantEq(t, "default priority", domInfo.DefaultPriority, 4)

	// Raw key is not stored in plaintext.
	var storedHash string
	mustNoErr(t, "query key_hash", db.QueryRow(`SELECT key_hash FROM transactional_api_keys WHERE id = ?`, domInfo.ID).Scan(&storedHash))
	if storedHash == rawDom || len(storedHash) != 64 {
		t.Fatalf("expected 64-char sha256 hash, got %q", storedHash)
	}

	assertTxAuthAndSenders(t, d, rawDom, domInfo.ID, otherDomID)
	assertTxOrgDetachRevocation(t, d, orgID, domBID)
	assertTxQuotaAndIdempotency(t, d, domInfo.ID)
}

func assertTxAuthAndSenders(t *testing.T, d *SQLDirectory, rawKey string, keyID, _ int64) {
	t.Helper()
	auth, ok, err := d.AuthenticateTransactionalKey(rawKey)
	mustNoErr(t, "auth key", err)
	wantEq(t, "auth ok", ok, true)
	wantEq(t, "allows exact", auth.AllowsSender("noreply@acme.test"), true)
	wantEq(t, "allows wildcard", auth.AllowsSender("Build Bot <bot@acme.test>"), true)
	wantEq(t, "denies foreign domain", auth.AllowsSender("bot@other.test"), false)

	// Tighten allowlist to exact sender only.
	narrow := []string{"noreply@acme.test"}
	_, found, err := d.UpdateTransactionalKey(keyID, TransactionalKeyUpdateInput{AllowedSenders: &narrow})
	mustNoErr(t, "update key", err)
	wantEq(t, "updated found", found, true)
	auth2, ok, err := d.AuthenticateTransactionalKey(rawKey)
	mustNoErr(t, "re-auth key", err)
	wantEq(t, "re-auth ok", ok, true)
	wantEq(t, "denies non-listed sender", auth2.AllowsSender("bot@acme.test"), false)

	// Disabled and expired keys fail auth.
	_, err = d.SetTransactionalKeyEnabled(keyID, false)
	mustNoErr(t, "disable key", err)
	_, ok, err = d.AuthenticateTransactionalKey(rawKey)
	mustNoErr(t, "auth disabled", err)
	wantEq(t, "disabled denied", ok, false)
	_, err = d.SetTransactionalKeyEnabled(keyID, true)
	mustNoErr(t, "re-enable key", err)

	past := time.Now().Unix() - 10
	_, _, err = d.UpdateTransactionalKey(keyID, TransactionalKeyUpdateInput{ExpiresAt: &past})
	mustNoErr(t, "expire key", err)
	_, ok, err = d.AuthenticateTransactionalKey(rawKey)
	mustNoErr(t, "auth expired", err)
	wantEq(t, "expired denied", ok, false)
	zero := int64(0)
	_, _, err = d.UpdateTransactionalKey(keyID, TransactionalKeyUpdateInput{ExpiresAt: &zero})
	mustNoErr(t, "unexpire key", err)
}

func assertTxOrgDetachRevocation(t *testing.T, d *SQLDirectory, orgID, domBID int64) {
	t.Helper()
	rawOrg, _, err := d.CreateTransactionalKey(TransactionalKeyCreateInput{
		Name:        "Org Key",
		ScopeType:   TransactionalScopeOrg,
		ScopeID:     orgID,
		HourlyQuota: 50,
	})
	mustNoErr(t, "create org key", err)
	auth, ok, err := d.AuthenticateTransactionalKey(rawOrg)
	mustNoErr(t, "auth org key", err)
	wantEq(t, "org auth ok", ok, true)
	wantEq(t, "org allows alerts.test", auth.AllowsSender("ci@alerts.test"), true)

	okDetach, err := d.AssignDomainToOrg(domBID, 0)
	mustNoErr(t, "detach domain b", err)
	wantEq(t, "detach ok", okDetach, true)
	auth2, ok, err := d.AuthenticateTransactionalKey(rawOrg)
	mustNoErr(t, "re-auth org key", err)
	wantEq(t, "org re-auth ok", ok, true)
	wantEq(t, "detached domain revoked", auth2.AllowsSender("ci@alerts.test"), false)
}

func assertTxQuotaAndIdempotency(t *testing.T, d *SQLDirectory, keyID int64) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Hour).Add(5 * time.Minute)
	rem, ok, err := d.ConsumeTransactionalKeyQuota(keyID, 2, now)
	mustNoErr(t, "consume 2", err)
	wantEq(t, "consume 2 allowed", ok, true)
	wantEq(t, "remaining after 2", rem, 1)

	rem, ok, err = d.ConsumeTransactionalKeyQuota(keyID, 2, now)
	mustNoErr(t, "consume over cap", err)
	wantEq(t, "over cap denied", ok, false)
	wantEq(t, "remaining unchanged", rem, 1)

	mustNoErr(t, "refund 1", d.RefundTransactionalKeyQuota(keyID, 1, now))
	rem, ok, err = d.ConsumeTransactionalKeyQuota(keyID, 2, now)
	mustNoErr(t, "consume after refund", err)
	wantEq(t, "after refund allowed", ok, true)
	wantEq(t, "remaining 0", rem, 0)

	// Next hour bucket resets quota automatically.
	nextHour := now.Add(time.Hour)
	rem, ok, err = d.ConsumeTransactionalKeyQuota(keyID, 1, nextHour)
	mustNoErr(t, "consume next hour", err)
	wantEq(t, "next hour allowed", ok, true)
	wantEq(t, "next hour rem", rem, 2)

	// Idempotency store, replay, and prune.
	mustNoErr(t, "save idem", d.SaveTransactionalIdempotency(keyID, "deploy-1", "<m1@acme.test>", 2, now))
	rec, found, err := d.LookupTransactionalIdempotency(keyID, "deploy-1", now.Add(time.Hour))
	mustNoErr(t, "lookup idem", err)
	wantEq(t, "idem found", found, true)
	wantEq(t, "idem msg id", rec.MessageID, "<m1@acme.test>")

	old := now.Add(-72 * time.Hour)
	_, okOld, err := d.ConsumeTransactionalKeyQuota(keyID, 1, old)
	mustNoErr(t, "old bucket", err)
	wantEq(t, "old bucket allowed", okOld, true)
	mustNoErr(t, "save old idem", d.SaveTransactionalIdempotency(keyID, "old-1", "<old@acme.test>", 1, old))
	uDel, iDel, err := d.PruneTransactionalState(now)
	mustNoErr(t, "prune state", err)
	if uDel < 1 || iDel < 1 {
		t.Fatalf("expected pruned rows >= 1, got usage=%d idem=%d", uDel, iDel)
	}
}
