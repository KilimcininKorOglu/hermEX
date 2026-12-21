package directory

import (
	"database/sql"
	"testing"
)

func setupFedTestDir(t *testing.T) (*sql.DB, *SQLDirectory) {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM freebusy_federation_logs`,
			`DELETE FROM freebusy_federation_relationships`,
			`DELETE FROM freebusy_federation_settings`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Errorf("cleanup %s: %v", q, err)
			}
		}
	})
	return db, d
}

func TestFederationSettingsAndValidationSQL(t *testing.T) {
	_, d := setupFedTestDir(t)
	if err := d.SetFederationSettings(FederationSettings{TokenTTLSeconds: 5, ClockSkewSeconds: 60, MaxWindowDays: 42}); err == nil {
		t.Fatal("expected error for token_ttl_seconds < 15")
	}
	if err := d.SetFederationSettings(FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 30, MaxWindowDays: 42}); err != nil {
		t.Fatalf("SetFederationSettings failed: %v", err)
	}
	rot, err := d.RotateFederationSigningKey()
	if err != nil || !rot.HasSigningKey || rot.Ed25519KID == "" {
		t.Fatalf("RotateFederationSigningKey failed: %v %#v", err, rot)
	}
	assertFedValidationRejects(t, d)
}

func assertFedValidationRejects(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateFederationRelationship(FederationRelationshipInput{
		Name: "Same", SourceDomain: "a.example", PartnerDomain: "a.example", Enabled: true,
		TargetType: FederationTargetLocal, AuthMode: FederationAuthHMAC,
		OutboundDetail: FederationDetailAvailabilityOnly, InboundDetail: FederationDetailAvailabilityOnly,
	}); err == nil {
		t.Fatal("expected error for identical source and partner domain")
	}
	if _, err := d.CreateFederationRelationship(FederationRelationshipInput{
		Name: "HTTP", SourceDomain: "a.example", PartnerDomain: "b.example", Enabled: true,
		TargetType: FederationTargetHermex, TargetEndpoint: "http://b.example/ews/federation/freebusy",
		AuthMode: FederationAuthHMAC, OutboundDetail: FederationDetailAvailabilityOnly, InboundDetail: FederationDetailAvailabilityOnly,
	}); err == nil {
		t.Fatal("expected error for plain http endpoint when allow_internal=false")
	}
}

func TestFederationRelationshipLifecycleAndLogsSQL(t *testing.T) {
	_, d := setupFedTestDir(t)
	secret := "initial-secret-abcdef"
	id, err := d.CreateFederationRelationship(FederationRelationshipInput{
		Name: "Partner B", SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true,
		TargetType: FederationTargetLocal, AuthMode: FederationAuthHMAC,
		OutboundDetail: FederationDetailLimitedDetails, InboundDetail: FederationDetailAvailabilityOnly,
		SharedSecret: &secret,
	})
	if err != nil {
		t.Fatalf("CreateFederationRelationship failed: %v", err)
	}
	assertFedSecretRollover(t, d, id, secret)
	assertFedLogAndDelete(t, d, id)
}

func assertFedSecretRollover(t *testing.T, d *SQLDirectory, id int64, oldSecret string) {
	t.Helper()
	got, found, err := d.GetFederationRelationship(id)
	if err != nil || !found || got.SharedSecret != oldSecret {
		t.Fatalf("GetFederationRelationship mismatch: found=%v err=%v", found, err)
	}
	newSec, okRot, err := d.RotateFederationRelationshipSecret(id)
	if err != nil || !okRot || newSec == "" || newSec == oldSecret {
		t.Fatalf("RotateFederationRelationshipSecret failed: ok=%v err=%v", okRot, err)
	}
	assertFedPrevSecretKept(t, d, id, oldSecret, newSec)
}

func assertFedPrevSecretKept(t *testing.T, d *SQLDirectory, id int64, oldSecret, newSec string) {
	t.Helper()
	after, found, err := d.GetFederationRelationship(id)
	if err != nil || !found || after.PrevSharedSecret != oldSecret || after.SharedSecret != newSec {
		t.Fatalf("expected secret rollover to preserve prev_shared_secret: %#v", after)
	}
}

func assertFedLogAndDelete(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	if err := d.RecordFederationLog(FederationLog{
		RelationshipID: id, Direction: "outbound", Protocol: "ews",
		Caller: "alice@alpha.example", Target: "bob@beta.example",
		SourceDomain: "alpha.example", PartnerDomain: "beta.example",
		DetailLevel: FederationDetailAvailabilityOnly, Outcome: "ok",
	}); err != nil {
		t.Fatalf("RecordFederationLog failed: %v", err)
	}
	logs, err := d.ListFederationLogs(id, 10)
	if err != nil || len(logs) != 1 || logs[0].Outcome != "ok" {
		t.Fatalf("ListFederationLogs mismatch: %#v err=%v", logs, err)
	}
	if deleted, err := d.DeleteFederationRelationship(id); err != nil || !deleted {
		t.Fatalf("DeleteFederationRelationship failed: deleted=%v err=%v", deleted, err)
	}
}
