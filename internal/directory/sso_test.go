package directory

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSODirectoryProvidersBindingsWrappingAndSLO(t *testing.T) {
	d, rawDB := freshDirectory(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	root := t.TempDir()
	domID := mustCreateDomain(t, d, root, "sso.test")
	aliceDir := filepath.Join(root, "users", "sso.test", "alice")
	aliceID, err := d.CreateUser("alice@sso.test", "secret-pw1", aliceDir)
	mustNoErr(t, "create alice", err)
	if ok, aErr := d.SetAliasesFor("alice@sso.test", []string{"ali@sso.test"}); aErr != nil || !ok {
		t.Fatalf("set alias: ok=%v err=%v", ok, aErr)
	}

	oidcID := testCreateAndUpdateSSOProvider(t, d, rawDB)
	bindID := testSSOBindingAndPolicy(t, d, domID, oidcID)
	testSSOUserResolution(t, d, rawDB, aliceDir)
	testSSOAuthStateAndReplay(t, d, oidcID)
	testSSOSessionAndSLO(t, d, rawDB, oidcID, aliceID)

	if ok, err := d.DeleteSSODomainBinding(bindID); err != nil || !ok {
		t.Fatalf("delete binding: ok=%v err=%v", ok, err)
	}
	if ok, err := d.DeleteSSOProvider(oidcID); err != nil || !ok {
		t.Fatalf("delete provider: ok=%v err=%v", ok, err)
	}
}

func testCreateAndUpdateSSOProvider(t *testing.T, d *SQLDirectory, rawDB *sql.DB) int64 {
	t.Helper()
	if _, err := d.CreateSSOProvider(SSOProvider{Slug: "bad slug!", Name: "Bad", ProviderType: "oidc", Issuer: "https://idp.test", ClientID: "c1"}); err == nil {
		t.Fatal("expected invalid slug error")
	}
	id, err := d.CreateSSOProvider(SSOProvider{
		Slug:           "keycloak-main",
		Name:           "Keycloak SSO",
		ProviderType:   "oidc",
		Enabled:        true,
		WebmailEnabled: true,
		AdminEnabled:   true,
		Issuer:         "https://sso.example.test/realms/mail",
		ClientID:       "hermex-client",
		ClientSecret:   "super-secret-value",
		SAMLSPKeyPEM:   "FAKE-SP-KEY-MATERIAL",
	})
	mustNoErr(t, "create sso provider", err)
	// Verify secrets are wrapped with enc:v1: at rest in MariaDB.
	var rawSec, rawSPKey string
	if err := rawDB.QueryRow(`SELECT client_secret, saml_sp_key_pem FROM sso_providers WHERE id = ?`, id).Scan(&rawSec, &rawSPKey); err != nil {
		t.Fatalf("read raw secrets: %v", err)
	}
	if !strings.HasPrefix(rawSec, wrapPrefix) || !strings.HasPrefix(rawSPKey, wrapPrefix) {
		t.Fatalf("expected enc:v1 wrapped secrets, got %q / %q", rawSec, rawSPKey)
	}
	// Duplicate slug rejected.
	if _, err := d.CreateSSOProvider(SSOProvider{Slug: "keycloak-main", Name: "Dup", ProviderType: "oidc", Issuer: "https://idp.test", ClientID: "c2"}); err == nil {
		t.Fatal("expected duplicate slug rejection")
	}
	got, found, err := d.GetSSOProviderBySlug("KEYCLOAK-MAIN")
	mustNoErr(t, "get by slug", err)
	wantEq(t, "provider found", found, true)
	wantEq(t, "unwrapped secret", got.ClientSecret, "super-secret-value")

	// Update preserving empty secrets.
	got.Name = "Keycloak Updated"
	got.ClientSecret = ""
	got.SAMLSPKeyPEM = ""
	updOK, err := d.UpdateSSOProvider(got)
	mustNoErr(t, "update sso provider", err)
	wantEq(t, "update ok", updOK, true)
	after, _, err := d.GetSSOProvider(id)
	mustNoErr(t, "get after update", err)
	wantEq(t, "preserved secret after update", after.ClientSecret, "super-secret-value")
	return id
}

func testSSOBindingAndPolicy(t *testing.T, d *SQLDirectory, domID, providerID int64) int64 {
	t.Helper()
	bindID, err := d.BindSSODomain(SSODomainBinding{
		DomainID:   domID,
		ProviderID: providerID,
		EnforceSSO: true,
		Enabled:    true,
	})
	mustNoErr(t, "bind sso domain", err)
	if _, err := d.BindSSODomain(SSODomainBinding{DomainID: domID, ProviderID: providerID, Enabled: true}); err == nil {
		t.Fatal("expected duplicate domain binding rejection")
	}
	pol, err := d.LookupSSODomainPolicy("alice@sso.test")
	mustNoErr(t, "lookup domain policy", err)
	wantEq(t, "policy bound", pol.Bound, true)
	wantEq(t, "policy enforce_sso", pol.EnforceSSO, true)
	wantEq(t, "policy slug", pol.ProviderSlug, "keycloak-main")

	disWM, err := d.IsPasswordLoginDisabledForPortal(SSOTargetWebmail, "alice@sso.test")
	mustNoErr(t, "password disabled webmail", err)
	wantEq(t, "webmail password disabled under enforce_sso", disWM, true)

	disOther, err := d.IsPasswordLoginDisabledForPortal(SSOTargetWebmail, "nobody@other.test")
	mustNoErr(t, "other domain password allowed", err)
	wantEq(t, "unbound domain password allowed", disOther, false)

	listWM, err := d.ListEnabledSSOProviders(SSOTargetWebmail)
	mustNoErr(t, "list enabled webmail providers", err)
	wantEq(t, "webmail providers len", len(listWM), 1)
	listAdm, err := d.ListEnabledSSOProviders(SSOTargetAdmin)
	mustNoErr(t, "list enabled admin providers", err)
	wantEq(t, "admin providers len", len(listAdm), 1)
	return bindID
}

func testSSOUserResolution(t *testing.T, d *SQLDirectory, rawDB *sql.DB, aliceDir string) {
	t.Helper()
	res, ok, err := d.ResolveActiveUserForSSO("ali@sso.test")
	mustNoErr(t, "resolve alias for sso", err)
	wantEq(t, "alias resolved ok", ok, true)
	wantEq(t, "canonical username returned", res.Email, "alice@sso.test")
	wantEq(t, "maildir resolved", res.Maildir, aliceDir)

	// Non-existent account rejected (no JIT provisioning).
	_, noUser, err := d.ResolveActiveUserForSSO("newperson@sso.test")
	mustNoErr(t, "resolve unknown", err)
	wantEq(t, "unknown user refused", noUser, false)

	// Suspended user rejected.
	execRows(t, "suspend alice", 1)(rawDB.Exec(`UPDATE users SET address_status = ? WHERE username = ?`, afUserSuspended, "alice@sso.test"))
	_, suspOK, err := d.ResolveActiveUserForSSO("alice@sso.test")
	mustNoErr(t, "resolve suspended", err)
	wantEq(t, "suspended user refused", suspOK, false)
	execRows(t, "unsuspend alice", 1)(rawDB.Exec(`UPDATE users SET address_status = 0 WHERE username = ?`, "alice@sso.test"))
}

func testSSOAuthStateAndReplay(t *testing.T, d *SQLDirectory, providerID int64) {
	t.Helper()
	now := time.Now().Unix()
	hash := HashSSOKey("state-secret-1")
	mustNoErr(t, "create state", d.CreateSSOAuthState(SSOAuthState{
		StateHash:    hash,
		ProviderID:   providerID,
		Target:       SSOTargetWebmail,
		RequestID:    "_req123",
		Nonce:        "n-1",
		CodeVerifier: "ver-1",
		RedirectURI:  "https://mail.sso.test/api/v1/auth/sso/keycloak-main/callback",
		ExpiresAt:    now + 300,
	}))
	// Wrong target does not return valid state (and consumes attempt).
	st, ok, err := d.ConsumeSSOAuthState(hash, providerID, SSOTargetAdmin, now)
	mustNoErr(t, "consume wrong target", err)
	wantEq(t, "wrong target refused", ok, false)
	wantEq(t, "consumed state cleared", st.RequestID, "")

	// Re-insert and consume validly once, then verify single-use replay fails.
	mustNoErr(t, "recreate state", d.CreateSSOAuthState(SSOAuthState{
		StateHash:  hash,
		ProviderID: providerID,
		Target:     SSOTargetWebmail,
		RequestID:  "_req456",
		ExpiresAt:  now + 300,
	}))
	st2, ok2, err := d.ConsumeSSOAuthState(hash, providerID, SSOTargetWebmail, now)
	mustNoErr(t, "consume valid state", err)
	wantEq(t, "valid consume ok", ok2, true)
	wantEq(t, "request id preserved", st2.RequestID, "_req456")

	_, okReplay, err := d.ConsumeSSOAuthState(hash, providerID, SSOTargetWebmail, now)
	mustNoErr(t, "consume replay state", err)
	wantEq(t, "replayed state refused", okReplay, false)

	// SAML assertion replay protection.
	rk := HashSSOKey("1:_assert1")
	first, err := d.RecordSAMLAssertionReplay(rk, now+600)
	mustNoErr(t, "record assertion", err)
	wantEq(t, "first assertion accepted", first, true)
	dup, err := d.RecordSAMLAssertionReplay(rk, now+600)
	mustNoErr(t, "duplicate assertion", err)
	wantEq(t, "duplicate assertion rejected", dup, false)
}

func testSSOSessionAndSLO(t *testing.T, d *SQLDirectory, rawDB *sql.DB, providerID, aliceID int64) {
	t.Helper()
	now := time.Now().Unix()
	execRows(t, "seed webmail session", 1)(rawDB.Exec(
		`INSERT INTO webmail_sessions (jti, email, created_at, expires_at, last_active) VALUES ('jti-wm-1', 'alice@sso.test', ?, ?, ?)`,
		now, now+3600, now,
	))
	execRows(t, "seed admin session", 1)(rawDB.Exec(
		`INSERT INTO admin_sessions (jti, login, created_at, expires_at) VALUES ('jti-adm-1', 'alice@sso.test', ?, ?)`,
		now, now+3600,
	))
	mustNoErr(t, "save webmail sso session", d.SaveSSOSession(SSOSession{
		SessionJTI:       "jti-wm-1",
		ProviderID:       providerID,
		Target:           SSOTargetWebmail,
		UserID:           aliceID,
		UserEmail:        "alice@sso.test",
		SAMLNameID:       "alice@sso.test",
		SAMLSessionIndex: "idx-1",
		IDTokenHint:      "header.payload.sig",
		ExpiresAt:        now + 3600,
	}))
	mustNoErr(t, "save admin sso session", d.SaveSSOSession(SSOSession{
		SessionJTI:       "jti-adm-1",
		ProviderID:       providerID,
		Target:           SSOTargetAdmin,
		UserID:           aliceID,
		UserEmail:        "alice@sso.test",
		SAMLNameID:       "alice@sso.test",
		SAMLSessionIndex: "idx-2",
		ExpiresAt:        now + 3600,
	}))

	gotSess, found, err := d.GetSSOSession("jti-wm-1")
	mustNoErr(t, "get sso session", err)
	wantEq(t, "sso session found", found, true)
	wantEq(t, "unwrapped id_token_hint", gotSess.IDTokenHint, "header.payload.sig")

	// IdP SLO matching sessionIndex idx-1 revokes only jti-wm-1.
	rev, err := d.TerminateSAMLSSOSessions(providerID, "alice@sso.test", "idx-1")
	mustNoErr(t, "slo terminate idx-1", err)
	wantEq(t, "slo count 1", rev, int64(1))
	wantRows(t, rawDB, "webmail session deleted", 0, `SELECT COUNT(*) FROM webmail_sessions WHERE jti = 'jti-wm-1'`)
	wantRows(t, rawDB, "admin session preserved", 1, `SELECT COUNT(*) FROM admin_sessions WHERE jti = 'jti-adm-1'`)

	// Empty sessionIndex revokes remaining sessions for NameID.
	revAll, err := d.TerminateSAMLSSOSessions(providerID, "alice@sso.test", "")
	mustNoErr(t, "slo terminate remaining", err)
	wantEq(t, "slo count remaining", revAll, int64(1))
	wantRows(t, rawDB, "admin session deleted", 0, `SELECT COUNT(*) FROM admin_sessions WHERE jti = 'jti-adm-1'`)

	// Prune expired rows cleanly.
	_, err = d.PruneExpiredSSOData(now + 7200)
	mustNoErr(t, "prune expired sso", err)
}
