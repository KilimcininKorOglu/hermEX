package directory

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"hermex/internal/securitytxt"
)

func TestSecurityTxtPolicyCRUDAndKeyWrapping(t *testing.T) {
	d, db := freshDirectory(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	defer cleanTables(t, db)

	def, found, err := d.GetSecurityTxtPolicy(0)
	mustNoErr(t, "default global policy", err)
	wantEq(t, "default absent", found, false)
	wantEq(t, "default disabled", def.Enabled, false)
	wantEq(t, "default sign mode", def.SignMode, securitytxt.SignModeUnsigned)

	emptyOv, err := d.ListSecurityTxtOverrides()
	mustNoErr(t, "list empty overrides", err)
	if emptyOv == nil || len(emptyOv) != 0 {
		t.Fatalf("empty overrides = %#v, want non-nil []", emptyOv)
	}

	assertSecurityTxtManagedKeyFlow(t, d, db)
	assertSecurityTxtDomainOverride(t, d)
}

func assertSecurityTxtManagedKeyFlow(t *testing.T, d *SQLDirectory, db *sql.DB) {
	t.Helper()
	exp := time.Now().UTC().Add(90 * 24 * time.Hour).Truncate(time.Second).UnixMilli()
	err := d.SetSecurityTxtPolicy(SecurityTxtPolicy{
		DomainID: 0, Enabled: true, SignMode: securitytxt.SignModeManaged,
		Contacts: []string{"mailto:sec@hermex.test"}, ExpiresAt: exp,
	})
	wantErr(t, "managed without key refused", err)

	mustNoErr(t, "store key", d.SetSecurityTxtKey(0, "PUB-ARMOR", "PRIV-ARMOR", "secret-pass", "FP123", "KEY123", "EdDSA", exp))
	var rawPriv, rawPass string
	mustNoErr(t, "read wrapped columns", db.QueryRow(
		`SELECT pgp_private_key_enc, pgp_passphrase_enc FROM security_txt_policies WHERE domain_id = 0`,
	).Scan(&rawPriv, &rawPass))
	if !strings.HasPrefix(rawPriv, wrapPrefix) || !strings.HasPrefix(rawPass, wrapPrefix) {
		t.Fatalf("expected encrypted key columns, got priv=%q pass=%q", rawPriv, rawPass)
	}
	mustNoErr(t, "save managed policy", d.SetSecurityTxtPolicy(SecurityTxtPolicy{
		DomainID: 0, Enabled: true, SignMode: securitytxt.SignModeManaged,
		Contacts: []string{"mailto:sec@hermex.test"}, ExpiresAt: exp, AutoCanonical: true, PublishEncryptionURL: true,
	}))
	got, found, err := d.GetSecurityTxtPolicy(0)
	mustNoErr(t, "reload policy", err)
	wantEq(t, "policy found", found, true)
	wantEq(t, "key preserved across update", got.HasSigningKey, true)
	wantEq(t, "fingerprint preserved", got.PGPFingerprint, "FP123")

	sec, ok, err := d.GetSecurityTxtSigningSecrets(0)
	mustNoErr(t, "read secrets", err)
	wantEq(t, "secrets found", ok, true)
	wantEq(t, "decrypted priv", sec.PrivateKeyArmor, "PRIV-ARMOR")
	wantEq(t, "decrypted pass", sec.Passphrase, "secret-pass")

	delKey, err := d.DeleteSecurityTxtKey(0)
	mustNoErr(t, "delete key", err)
	wantEq(t, "key deleted", delKey, true)
	after, foundAfter, err := d.GetSecurityTxtPolicy(0)
	mustNoErr(t, "after key delete", err)
	wantEq(t, "row remains", foundAfter, true)
	wantEq(t, "downgraded to unsigned", after.SignMode, securitytxt.SignModeUnsigned)
	wantEq(t, "has signing key false", after.HasSigningKey, false)
}

func assertSecurityTxtDomainOverride(t *testing.T, d *SQLDirectory) {
	t.Helper()
	exp := time.Now().UTC().Add(60 * 24 * time.Hour).Truncate(time.Second).UnixMilli()
	mustNoErr(t, "set domain override", d.SetSecurityTxtPolicy(SecurityTxtPolicy{
		DomainID: 42, Enabled: true, SignMode: securitytxt.SignModeUnsigned,
		Contacts: []string{"mailto:sec@override.test"}, ExpiresAt: exp,
	}))
	ovs, err := d.ListSecurityTxtOverrides()
	mustNoErr(t, "list overrides", err)
	wantEq(t, "override count", len(ovs), 1)
	wantEq(t, "override domain id", ovs[0].DomainID, int64(42))

	if _, err := d.DeleteSecurityTxtPolicy(0); err == nil {
		t.Fatal("expected deleting global policy to be refused")
	}
	del, err := d.DeleteSecurityTxtPolicy(42)
	mustNoErr(t, "delete domain override", err)
	wantEq(t, "override deleted", del, true)
}
