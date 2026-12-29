package directory

import (
	"testing"
)

func TestArchivePolicyGlobalAndDomainOverride(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErrArchive(t, d.EnsureSchema(), "EnsureSchema")
	cleanTables(t, db)
	domID, err := d.CreateDomain("archive.test", "/tmp/archive.test")
	mustNoErrArchive(t, err, "CreateDomain")

	def := assertDefaultArchivePolicy(t, d)
	bad := def
	bad.MaxRatio = 1
	if err := d.SetArchivePolicySettings(bad); err == nil {
		t.Fatalf("expected invalid max_ratio error")
	}
	global := ArchivePolicySettings{
		Enabled: true, EncryptedAction: ArchiveActionQuarantine, BombAction: ArchiveActionReject,
		MaxRatio: 80, MaxUncompressedBytes: 50 * 1024 * 1024, MaxEntries: 500, MaxDepth: 4,
	}
	mustNoErrArchive(t, d.SetArchivePolicySettings(global), "SetArchivePolicySettings")
	assertEffectiveAction(t, d, "archive.test", domID, ArchiveActionQuarantine, false)

	ov := global
	ov.EncryptedAction = ArchiveActionReject
	ov.ExemptOfficeEncrypted = true
	mustNoErrArchive(t, d.SetDomainArchivePolicy(domID, ov), "SetDomainArchivePolicy")
	assertEffectiveAction(t, d, "archive.test", domID, ArchiveActionReject, true)

	removed, err := d.DeleteDomainArchivePolicy(domID)
	mustNoErrArchive(t, err, "DeleteDomainArchivePolicy")
	if !removed {
		t.Fatalf("DeleteDomainArchivePolicy removed=false, want true")
	}
	assertEffectiveAction(t, d, "archive.test", domID, ArchiveActionQuarantine, false)
}

func assertDefaultArchivePolicy(t *testing.T, d *SQLDirectory) ArchivePolicySettings {
	t.Helper()
	def, err := d.GetArchivePolicySettings()
	mustNoErrArchive(t, err, "GetArchivePolicySettings")
	if !def.Enabled || def.EncryptedAction != ArchiveActionWarn || def.BombAction != ArchiveActionWarn {
		t.Fatalf("unexpected default policy: %+v", def)
	}
	return def
}

func assertEffectiveAction(t *testing.T, d *SQLDirectory, domain string, wantDomID int64, wantEnc string, wantExempt bool) {
	t.Helper()
	got, gotDomID, err := d.EffectiveDomainArchivePolicy(domain)
	mustNoErrArchive(t, err, "EffectiveDomainArchivePolicy")
	if gotDomID != wantDomID || got.EncryptedAction != wantEnc || got.ExemptOfficeEncrypted != wantExempt {
		t.Fatalf("effective got (%+v, %d), want dom=%d enc=%q exempt=%v", got, gotDomID, wantDomID, wantEnc, wantExempt)
	}
}

func mustNoErrArchive(t *testing.T, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}
