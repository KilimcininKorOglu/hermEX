package directory

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"hermex/internal/totp"
	"hermex/internal/webauthn"
)

func seedWebAuthnCred(t *testing.T, d *SQLDirectory, user string, suffix int) int64 {
	t.Helper()
	id, err := d.CreateWebAuthnCredential(user, WebAuthnCredential{
		CredentialID:   []byte(fmt.Sprintf("cred-id-%s-%d", user, suffix)),
		PublicKey:      []byte{0xa1, 0x01, 0x02},
		Alg:            webauthn.AlgES256,
		AAGUID:         make([]byte, 16),
		SignCount:      0,
		Name:           fmt.Sprintf("Key %d", suffix),
		Transports:     []string{"internal", "hybrid"},
		BackupEligible: true,
		BackupState:    true,
		RPID:           "acme.test",
	})
	mustNoErr(t, "CreateWebAuthnCredential", err)
	return id
}

func TestWebAuthnHandleAndCredentialsCRUD(t *testing.T) {
	d, user := enrolledUser(t)
	h1, err := d.GetOrCreateWebAuthnHandle(user)
	mustNoErr(t, "GetOrCreateWebAuthnHandle 1", err)
	h2, err := d.GetOrCreateWebAuthnHandle(user)
	mustNoErr(t, "GetOrCreateWebAuthnHandle 2", err)
	if len(h1) == 0 || !bytes.Equal(h1, h2) {
		t.Fatalf("handles did not stay stable: %x vs %x", h1, h2)
	}

	id := seedWebAuthnCred(t, d, user, 1)
	list, err := d.ListWebAuthnCredentials(user)
	mustNoErr(t, "ListWebAuthnCredentials", err)
	wantEq(t, "cred list len", len(list), 1)
	wantEq(t, "cred backup eligible", list[0].BackupEligible, true)

	_, err = d.CreateWebAuthnCredential(user, WebAuthnCredential{
		CredentialID: []byte(fmt.Sprintf("cred-id-%s-%d", user, 1)),
		PublicKey:    []byte{0xa1},
		Alg:          webauthn.AlgES256,
		RPID:         "acme.test",
	})
	if !errors.Is(err, ErrDuplicateWebAuthnCredential) {
		t.Fatalf("duplicate err = %v, want ErrDuplicateWebAuthnCredential", err)
	}

	ok, err := d.RenameWebAuthnCredential(user, id, "MacBook Touch ID")
	mustNoErr(t, "RenameWebAuthnCredential", err)
	wantEq(t, "renamed", ok, true)
	gotCred, owner, uid, gotHandle, found, err := d.GetWebAuthnCredentialByID([]byte(fmt.Sprintf("cred-id-%s-%d", user, 1)))
	mustNoErr(t, "GetWebAuthnCredentialByID", err)
	wantEq(t, "found by cred id", found, true)
	wantEq(t, "owner", owner, user)
	wantEq(t, "uid > 0", uid > 0, true)
	wantEq(t, "name updated", gotCred.Name, "MacBook Touch ID")
	wantEq(t, "handle matches", bytes.Equal(gotHandle, h1), true)
}

func TestWebAuthnChallengeSingleUseAndSignCount(t *testing.T) {
	d, user := enrolledUser(t)
	id := seedWebAuthnCred(t, d, user, 1)

	now := time.Now().Unix()
	err := d.CreateWebAuthnChallenge(WebAuthnChallenge{
		ID:        "chal-1",
		UserID:    1,
		Purpose:   "webmail_login",
		RPID:      "acme.test",
		Origin:    "https://mail.acme.test",
		Challenge: "abc123",
		ExpiresAt: now + 60,
	})
	mustNoErr(t, "CreateWebAuthnChallenge", err)

	// Wrong purpose must still consume/reject cleanly without allowing replay.
	_, ok, err := d.ConsumeWebAuthnChallenge("chal-1", "other_purpose", now)
	mustNoErr(t, "ConsumeWebAuthnChallenge wrong purpose", err)
	wantEq(t, "wrong purpose rejected", ok, false)
	_, ok, err = d.ConsumeWebAuthnChallenge("chal-1", "webmail_login", now)
	mustNoErr(t, "ConsumeWebAuthnChallenge replay", err)
	wantEq(t, "consumed challenge replay rejected", ok, false)

	// Valid single-use consume.
	mustNoErr(t, "CreateWebAuthnChallenge 2", d.CreateWebAuthnChallenge(WebAuthnChallenge{
		ID: "chal-2", Purpose: "webmail_login", RPID: "acme.test", Origin: "https://mail.acme.test", Challenge: "xyz", ExpiresAt: now + 60,
	}))
	gotCh, ok, err := d.ConsumeWebAuthnChallenge("chal-2", "webmail_login", now)
	mustNoErr(t, "ConsumeWebAuthnChallenge 2", err)
	wantEq(t, "consume ok", ok, true)
	wantEq(t, "challenge matched", gotCh.Challenge, "xyz")

	// SignCount 0 -> 0 succeeds (synced passkey), 0 -> 2 succeeds, then 2 -> 2 / 2 -> 1 rejected!
	upd, err := d.UpdateWebAuthnCredentialUsage(id, 0, true, now)
	mustNoErr(t, "signCount 0->0", err)
	wantEq(t, "signCount 0->0 allowed", upd, true)
	upd, err = d.UpdateWebAuthnCredentialUsage(id, 2, false, now)
	mustNoErr(t, "signCount 0->2", err)
	wantEq(t, "signCount 0->2 allowed", upd, true)
	upd, err = d.UpdateWebAuthnCredentialUsage(id, 2, false, now)
	mustNoErr(t, "signCount 2->2", err)
	wantEq(t, "signCount 2->2 rejected", upd, false)
	upd, err = d.UpdateWebAuthnCredentialUsage(id, 1, false, now)
	mustNoErr(t, "signCount 2->1", err)
	wantEq(t, "signCount 2->1 rejected", upd, false)
}

func TestWebAuthnSecondFactorAndSharedRecoveryCodes(t *testing.T) {
	d, user := enrolledUser(t)
	enabled, err := SecondFactorEnabled(d, user)
	mustNoErr(t, "SecondFactorEnabled initial", err)
	wantEq(t, "initially disabled", enabled, false)

	id := seedWebAuthnCred(t, d, user, 1)
	enabled, err = SecondFactorEnabled(d, user)
	mustNoErr(t, "SecondFactorEnabled with passkey", err)
	wantEq(t, "enabled with passkey only", enabled, true)

	codes, hashes, err := totp.NewRecoveryCodes()
	mustNoErr(t, "NewRecoveryCodes", err)
	created, err := d.EnsureRecoveryCodes(user, hashes)
	mustNoErr(t, "EnsureRecoveryCodes", err)
	wantEq(t, "recovery codes created", created, true)

	// SpendSecondFactor works with recovery code when only WebAuthn is enabled.
	spent, err := SpendSecondFactor(d, user, codes[0], time.Now())
	mustNoErr(t, "SpendSecondFactor recovery", err)
	wantEq(t, "recovery code accepted with webauthn-only", spent, true)
	wantEq(t, "remaining recovery codes", codesRemaining(t, d, user), totp.RecoveryCodeCount-1)

	// Enabling and disabling TOTP preserves recovery codes while passkey stays.
	step := totp.StepAt(time.Now())
	beginEnrollment(t, d, user)
	activate(t, d, user, step)
	mustNoErr(t, "DisableTOTP", d.DisableTOTP(user))
	wantEq(t, "recovery codes preserved when passkey active", codesRemaining(t, d, user), totp.RecoveryCodeCount)

	// Deleting last passkey prunes orphan recovery codes and clears 2FA.
	del, err := d.DeleteWebAuthnCredential(user, id)
	mustNoErr(t, "DeleteWebAuthnCredential", err)
	wantEq(t, "deleted", del, true)
	wantEq(t, "recovery codes pruned after last factor removed", codesRemaining(t, d, user), 0)
	enabled, err = SecondFactorEnabled(d, user)
	mustNoErr(t, "SecondFactorEnabled after delete", err)
	wantEq(t, "disabled after last factor deleted", enabled, false)
}

func TestClearUserSecondFactorAndMaxLimit(t *testing.T) {
	d, user := enrolledUser(t)
	for i := 0; i < MaxWebAuthnCredentials; i++ {
		seedWebAuthnCred(t, d, user, i+1)
	}
	_, err := d.CreateWebAuthnCredential(user, WebAuthnCredential{
		CredentialID: []byte("cred-overflow"), PublicKey: []byte{0xa1}, Alg: webauthn.AlgES256, RPID: "acme.test",
	})
	if !errors.Is(err, ErrTooManyWebAuthnCredentials) {
		t.Fatalf("limit err = %v, want ErrTooManyWebAuthnCredentials", err)
	}
	beginEnrollment(t, d, user)
	activate(t, d, user, totp.StepAt(time.Now()))
	mustNoErr(t, "ClearUserSecondFactor", d.ClearUserSecondFactor(user))

	enabled, err := SecondFactorEnabled(d, user)
	mustNoErr(t, "SecondFactorEnabled after clear", err)
	wantEq(t, "all 2FA cleared", enabled, false)
	list, err := d.ListWebAuthnCredentials(user)
	mustNoErr(t, "ListWebAuthnCredentials after clear", err)
	wantEq(t, "no webauthn creds left", len(list), 0)
}
