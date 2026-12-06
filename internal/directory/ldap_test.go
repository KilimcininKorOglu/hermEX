package directory

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"hermex/internal/logging"
	"hermex/internal/mapi"
)

// stubVerifier is a test LDAPVerifier that records the inputs it was called with
// and returns a fixed verdict.
type stubVerifier struct {
	result   bool
	err      error
	gotCfg   LDAPConfig
	gotLogin string
	gotPass  string
}

func (s *stubVerifier) Verify(cfg LDAPConfig, login, password string) (bool, error) {
	s.gotCfg, s.gotLogin, s.gotPass = cfg, login, password
	return s.result, s.err
}

// TestAuthenticateLDAPBranch proves the auth chain queries MySQL first, then
// routes by externid: a local account verifies against its crypt hash, an
// LDAP-mastered account against the verifier (and is denied, never falling back
// to the local hash, when no verifier is installed).
func TestAuthenticateLDAPBranch(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	domID := mustCreateDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "local@hermex.test", "localpass")
	seedUser(t, d, root, "ext@hermex.test", "ignored-local-hash")
	// Master ext@ in LDAP (externid set) and bind its domain to a connection.
	res, err := db.Exec(`UPDATE users SET externid=? WHERE username=?`, []byte{0x01, 0x02}, "ext@hermex.test")
	mustNoErr(t, "master the account in LDAP", err)
	wantAffected(t, "accounts mastered in LDAP", res)
	mustBindDomain(t, d, domID, LDAPConnection{Name: "hq", URI: "ldaps://ad.hermex.test",
		BaseDN: "dc=hermex,dc=test", UsernameAttr: "mail"})
	admits := func(login, password string) bool {
		t.Helper()
		maildir, ok := d.Authenticate(login, password)
		if !ok && maildir != "" {
			t.Errorf("denied Authenticate(%s) returned non-empty maildir %q", login, maildir)
		}
		return ok
	}

	// 1. A local account still authenticates against its crypt hash.
	wantEq(t, "local crypt authentication", admits("local@hermex.test", "localpass"), true)

	// 2. An LDAP-mastered account is denied with no verifier, and must NOT be
	// admitted by its (irrelevant) local hash.
	wantEq(t, "an LDAP-mastered login with no verifier installed", admits("ext@hermex.test", "anything"), false)
	wantEq(t, "an LDAP-mastered login falling back to the local crypt hash",
		admits("ext@hermex.test", "ignored-local-hash"), false)

	// 3. With an accepting verifier it authenticates, and the verifier receives
	// the resolved config plus the login and password.
	stub := &stubVerifier{result: true}
	d.SetLDAPVerifier(stub)
	wantEq(t, "an LDAP login with an accepting verifier", admits("ext@hermex.test", "ldappass"), true)
	wantEq(t, "the login the verifier saw", stub.gotLogin, "ext@hermex.test")
	wantEq(t, "the password the verifier saw", stub.gotPass, "ldappass")
	wantEq(t, "the config the verifier saw", stub.gotCfg.URI, "ldaps://ad.hermex.test")

	// 4. A rejecting verifier denies the login.
	d.SetLDAPVerifier(&stubVerifier{result: false})
	wantEq(t, "an LDAP login the verifier rejected", admits("ext@hermex.test", "wrong"), false)
}

// TestLDAPLoginRefusesEmptyPasswordAndVerifierErrors covers two hostile cases. A
// simple bind with an empty password is an unauthenticated bind that many servers
// accept (RFC 4513 section 5.1.2), so it must never reach the verifier. A verifier
// that fails must deny the login whatever verdict it returned with the error.
func TestLDAPLoginRefusesEmptyPasswordAndVerifierErrors(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	domID := mustCreateDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "ext@hermex.test", "ignored-local-hash")
	res, err := db.Exec(`UPDATE users SET externid=? WHERE username=?`, []byte{0x01}, "ext@hermex.test")
	mustNoErr(t, "master the account in LDAP", err)
	wantAffected(t, "accounts mastered in LDAP", res)
	mustBindDomain(t, d, domID, LDAPConnection{Name: "hq", URI: "ldaps://ad.hermex.test", UsernameAttr: "mail"})

	stub := &stubVerifier{result: true}
	d.SetLDAPVerifier(stub)
	if maildir, ok := d.Authenticate("ext@hermex.test", ""); ok || maildir != "" {
		t.Errorf("an empty password was admitted through LDAP: %q %v", maildir, ok)
	}
	if stub.gotLogin != "" {
		t.Error("an empty password reached the verifier")
	}
	sink := &captureSink{}
	d.SetLogger(logging.New(sink))
	d.SetLDAPVerifier(&stubVerifier{result: true, err: errors.New("directory unreachable")})
	if maildir, ok := d.Authenticate("ext@hermex.test", "pw"); ok || maildir != "" {
		t.Errorf("a failing verifier admitted the login: %q %v", maildir, ok)
	}
	// The denial is recorded where the operator looks: the daemon's central log.
	e := wantWarnEvent(t, sink, "directory.ldap_verify.fail")
	wantEq(t, "the failed verify's domain", e.Fields["domain_id"], any(domID))

	// A binding that cannot be read denies the login and is recorded too.
	unread := &captureSink{}
	d.SetLogger(logging.New(unread))
	d.SetLDAPVerifier(&stubVerifier{result: true})
	restore := hideTable(t, db, "RENAME TABLE ldap_connections TO ldap_connections_hidden",
		"RENAME TABLE ldap_connections_hidden TO ldap_connections")
	if maildir, ok := d.Authenticate("ext@hermex.test", "pw"); ok || maildir != "" {
		t.Errorf("an unreadable LDAP binding admitted the login: %q %v", maildir, ok)
	}
	restore()
	e = wantWarnEvent(t, unread, "directory.ldap_binding.fail")
	wantEq(t, "the unreadable binding's domain", e.Fields["domain_id"], any(domID))
}

// mustBindDomain creates a connection and binds a domain to it.
func mustBindDomain(t *testing.T, d *SQLDirectory, domainID int64, c LDAPConnection) {
	t.Helper()
	cID, err := d.CreateLDAPConnection(c)
	mustNoErr(t, "create connection "+c.Name, err)
	bID, err := d.CreateLDAPBinding(LDAPBinding{ConnectionID: cID, DomainID: domainID})
	mustNoErr(t, "bind domain to "+c.Name, err)
	wantEq(t, "binding id > 0 for "+c.Name, bID > 0, true)
}

// TestLDAPLoginUsesDomainBinding proves an LDAP-mastered login is verified against
// the connection its own domain is bound to, not the organization's directory or
// another domain's connection, and is denied when its domain has no binding even
// though the organization still has a directory configured.
func TestLDAPLoginUsesDomainBinding(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	aID := mustCreateDomain(t, d, root, "a.test")
	bID := mustCreateDomain(t, d, root, "b.test")
	seedDomain(t, d, root, "c.test")
	for _, u := range []string{"u@a.test", "u@b.test", "u@c.test"} {
		seedUser(t, d, root, u, "ignored-local-hash")
		res, err := db.Exec(`UPDATE users SET externid=? WHERE username=?`, []byte{0x01}, u)
		mustNoErr(t, "master "+u+" in LDAP", err)
		wantAffected(t, "accounts mastered in LDAP for "+u, res)
	}
	res, err := db.Exec(`INSERT INTO ldap_config (org_id, uri, username_attr) VALUES (0, 'ldaps://org.test', 'mail')`)
	mustNoErr(t, "leave an organization directory row behind", err)
	wantAffected(t, "organization directory rows", res)
	mustBindDomain(t, d, aID, LDAPConnection{Name: "a", URI: "ldaps://a-dir.test", UsernameAttr: "mail"})
	mustBindDomain(t, d, bID, LDAPConnection{Name: "b", URI: "ldaps://b-dir.test", UsernameAttr: "uid"})
	stub := &stubVerifier{result: true}
	d.SetLDAPVerifier(stub)

	for login, uri := range map[string]string{"u@a.test": "ldaps://a-dir.test", "u@b.test": "ldaps://b-dir.test"} {
		maildir, ok := d.Authenticate(login, "pw")
		wantEq(t, login+" is admitted", ok, true)
		wantEq(t, login+" returned non-empty maildir", maildir != "", true)
		wantEq(t, "the directory "+login+" was verified against", stub.gotCfg.URI, uri)
		wantEq(t, "the domain of "+login+"'s configuration", stub.gotCfg.Domain, login[2:])
	}
	stub.gotCfg = LDAPConfig{}
	maildir, ok := d.Authenticate("u@c.test", "pw")
	wantEq(t, "a login in an unbound domain is admitted", ok, false)
	wantEq(t, "unbound login returns empty maildir", maildir, "")
	wantEq(t, "the verifier was consulted for an unbound domain", stub.gotCfg.URI, "")
}

// TestUpsertLDAPUser proves a downsync marks an existing user LDAP-mastered (sets
// its externid) and creates a brand-new user carrying its externid.
func TestUpsertLDAPUser(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "alice@hermex.test", "local-password")

	// An existing user gains its externid (created=false).
	created, err := d.UpsertLDAPUser("alice@hermex.test", []byte{0x01, 0x02}, "")
	mustNoErr(t, "upsert an existing user", err)
	wantEq(t, "the upsert created the existing user", created, false)
	wantMastered(t, d, "alice@hermex.test")

	// A new login is created with its externid (created=true).
	created, err = d.UpsertLDAPUser("bob@hermex.test", []byte{0x03, 0x04}, filepath.Join(root, "bob"))
	mustNoErr(t, "upsert a new user", err)
	wantEq(t, "the upsert created the new user", created, true)
	wantMastered(t, d, "bob@hermex.test")

	// A directory entry whose address is in no hosted domain, or is no address,
	// creates nothing: the downsync must not mint accounts for domains it does
	// not serve.
	for _, bad := range []string{"eve@unhosted.test", "not-an-address", ""} {
		badCreated, err := d.UpsertLDAPUser(bad, []byte{0x05}, filepath.Join(root, "eve"))
		wantErr(t, "an upsert for "+bad+" was accepted", err)
		wantEq(t, "refused upsert created flag for "+bad, badCreated, false)
		row, ok, err := d.resolve(bad)
		mustNoErr(t, "resolve "+bad, err)
		wantEq(t, bad+" exists after the refused upsert", ok, false)
		wantEq(t, bad+" zero resolve id", row.id, int64(0))
	}
}

// wantMastered checks a login exists and carries an externid, which is what marks
// it LDAP-mastered.
func wantMastered(t *testing.T, d *SQLDirectory, login string) {
	t.Helper()
	row, ok, err := d.resolve(login)
	mustNoErr(t, "resolve "+login, err)
	wantEq(t, login+" exists", ok, true)
	if len(row.externid) == 0 {
		t.Errorf("%s carries no externid, so it is not LDAP-mastered", login)
	}
}

// TestEnabledProfileSync resolves the enabled profile fields to their LDAP
// attributes: a disabled field is dropped, an enabled field with no override uses
// the standard attribute, and an explicit override wins.
func TestEnabledProfileSync(t *testing.T) {
	cfg := LDAPConfig{SyncFields: map[string]LDAPSyncField{
		"displayName": {Enabled: true},                   // standard attribute
		"title":       {Enabled: true, Attr: "jobTitle"}, // override
		"department":  {Enabled: false, Attr: "ou"},      // disabled, dropped
		"photo":       {Enabled: true},                   // standard thumbnailPhoto
	}}
	want := map[string]string{
		"displayName": "displayName",
		"title":       "jobTitle",
		"photo":       "thumbnailPhoto",
	}
	if got := cfg.EnabledProfileSync(); !reflect.DeepEqual(got, want) {
		t.Errorf("EnabledProfileSync = %v, want %v", got, want)
	}
}

// TestProfileFieldTagsMatchMAPI pins every syncable profile field to the MAPI
// property it lands in, so a mistyped numeric tag files a value under the wrong
// property (or none a client reads), and keeps the binary photo last.
func TestProfileFieldTagsMatchMAPI(t *testing.T) {
	want := map[string]mapi.PropTag{
		"displayName":   mapi.PrDisplayName,
		"givenName":     mapi.PrGivenName,
		"surname":       mapi.PrSurname,
		"title":         mapi.PrTitle,
		"department":    mapi.PrDepartmentName,
		"company":       mapi.PrCompanyName,
		"office":        mapi.PrOfficeLocation,
		"businessPhone": mapi.PrBusinessTelephoneNumber,
		"mobile":        mapi.PrMobileTelephoneNumber,
		"streetAddress": mapi.PrStreetAddress,
		"locality":      mapi.PrLocality,
		"state":         mapi.PrStateOrProvince,
		"postalCode":    mapi.PrPostalCode,
		"country":       mapi.PrCountry,
		"fax":           mapi.PrBusinessFaxNumber,
		"homePhone":     mapi.PrHomeTelephoneNumber,
		"pager":         mapi.PrPagerTelephoneNumber,
		"initials":      mapi.PrInitials,
		"description":   mapi.PrComment,
		"photo":         0,
	}
	wantEq(t, "profile field count", len(ldapProfileFields), len(want))
	for _, f := range ldapProfileFields {
		tag, ok := want[f.Key]
		if !ok {
			t.Errorf("profile field %q has no expected MAPI tag", f.Key)
			continue
		}
		wantEq(t, "the tag of "+f.Key, mapi.PropTag(f.Proptag), tag)
	}
	wantEq(t, "the last profile field", ldapProfileFields[len(ldapProfileFields)-1].Key, LDAPPhotoFieldKey)
}

// TestSetLDAPUserHiddenPreservesMailAndManualFlags proves SetLDAPUserHidden
// toggles GAL visibility for LDAP-mastered accounts without deleting them,
// restores previously hidden users, and never clears manual operator hides.
func TestSetLDAPUserHiddenPreservesMailAndManualFlags(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "caller@hermex.test", "password123")
	seedUser(t, d, root, "gone@hermex.test", "password123")
	seedUser(t, d, root, "manual@hermex.test", "password123")
	seedUser(t, d, root, "local@hermex.test", "password123")

	for _, u := range []string{"gone@hermex.test", "manual@hermex.test"} {
		res, err := db.Exec(`UPDATE users SET externid = ? WHERE username = ?`, []byte{0xAA}, u)
		mustNoErr(t, "mark LDAP user "+u, err)
		wantAffected(t, "updated "+u, res)
	}
	ok, err := d.SetUserProperties("manual@hermex.test", map[uint32]string{PropAttrHiddenMask: "1"})
	mustNoErr(t, "manually hide user", err)
	wantEq(t, "manual hide stored", ok, true)

	changedLocal, err := d.SetLDAPUserHidden("local@hermex.test", true)
	mustNoErr(t, "hide local user no-op", err)
	wantEq(t, "local user untouched", changedLocal, false)

	changed, err := d.SetLDAPUserHidden("gone@hermex.test", true)
	mustNoErr(t, "hide missing LDAP user", err)
	wantEq(t, "missing LDAP user hidden", changed, true)
	wantEq(t, "gone user hide_mask", storedHideMask(t, db, "gone@hermex.test"), HideFromGAL|HideFromResolve)

	galEntries, err := d.SearchGAL("caller@hermex.test", "gone", 10, HideFromGAL)
	mustNoErr(t, "search GAL for hidden user", err)
	wantEq(t, "hidden LDAP user omitted from GAL", len(galEntries), 0)

	// Re-appearing in LDAP restores GAL visibility for gone@.
	restored, err := d.SetLDAPUserHidden("gone@hermex.test", false)
	mustNoErr(t, "restore re-enabled LDAP user", err)
	wantEq(t, "restored LDAP user", restored, true)
	wantEq(t, "restored user hide_mask", storedHideMask(t, db, "gone@hermex.test"), uint32(0))

	// Manual operator hide must never be cleared by directory unhiding.
	clearedManual, err := d.SetLDAPUserHidden("manual@hermex.test", false)
	mustNoErr(t, "unhide manual hidden user no-op", err)
	wantEq(t, "manual hide preserved", clearedManual, false)
	wantEq(t, "manual user hide_mask preserved", storedHideMask(t, db, "manual@hermex.test"), uint32(1))
}
