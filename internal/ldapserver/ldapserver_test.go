package ldapserver

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"hermex/internal/directory"
	"hermex/internal/tlstest"
)

type fakeLDAPDir struct {
	settings directory.LDAPServerSettings
	binds    map[string]struct {
		secret string
		bind   directory.LDAPServiceBind
	}
	entries []directory.LDAPDirectoryEntry
}

func (f *fakeLDAPDir) GetLDAPServerSettings() (directory.LDAPServerSettings, bool, error) {
	return f.settings, true, nil
}

func (f *fakeLDAPDir) AuthenticateLDAPServiceBind(bindDN, password string) (directory.LDAPServiceBind, bool, error) {
	rec, ok := f.binds[bindDN]
	if !ok || !rec.bind.Enabled || rec.secret != password {
		return directory.LDAPServiceBind{}, false, nil
	}
	return rec.bind, true, nil
}

func (f *fakeLDAPDir) LDAPUserBindScope(email string) (directory.LDAPServiceBind, bool, error) {
	return directory.LDAPServiceBind{
		DomainID: 1, DomainName: "alpha.test", BindDN: "mail=" + email + ",dc=alpha,dc=test",
		Enabled: true, IncludeContacts: true, IncludeRooms: true, IncludeGroups: true,
	}, true, nil
}

func (f *fakeLDAPDir) ListLDAPNamingContexts(scope directory.LDAPServiceBind) ([]string, error) {
	if scope.DomainID == 1 {
		return []string{"dc=alpha,dc=test"}, nil
	}
	return []string{"dc=alpha,dc=test", "dc=beta,dc=test"}, nil
}

func (f *fakeLDAPDir) ListLDAPExportEntries(scope directory.LDAPServiceBind, _ int) ([]directory.LDAPDirectoryEntry, error) {
	var out []directory.LDAPDirectoryEntry
	for _, e := range f.entries {
		if scope.DomainID == 1 && e.BaseDN != "dc=alpha,dc=test" {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

type fakeAuth struct {
	user, pass string
}

func (a fakeAuth) Authenticate(user, password string) (string, bool) {
	if user == a.user && password == a.pass {
		return "/tmp/alice", true
	}
	return "", false
}

func (a fakeAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if user == a.user {
		return directory.ServicePrivileges{POP3IMAP: true, SMTP: true, Web: true, EAS: true, DAV: true, Sieve: true, JMAP: true}, true
	}
	return directory.ServicePrivileges{}, false
}

func startTestLDAPServer(t *testing.T, dir *fakeLDAPDir, auth directory.Authenticator) string {
	t.Helper()
	certFile, keyFile, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatalf("tlstest.SelfSigned: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &Server{Dir: dir, Auth: auth, TLSConfig: tc}
	go func() {
		if serr := srv.Serve(ln); serr != nil {
			t.Logf("serve ended: %v", serr)
		}
	}()
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("close ln: %v", cerr)
		}
	})
	return ln.Addr().String()
}

func newFixtureDir() *fakeLDAPDir {
	bind := directory.LDAPServiceBind{
		ID: 1, Name: "pbx", DomainID: 1, DomainName: "alpha.test",
		BindDN: "cn=pbx,ou=services,dc=alpha,dc=test", Enabled: true,
		IncludeContacts: true, IncludeRooms: true, IncludeGroups: true,
	}
	return &fakeLDAPDir{
		settings: directory.LDAPServerSettings{
			Enabled: true, RequireTLS: true, AllowUserBind: false, AllowAnonymous: false,
			MaxResults: 50, MaxSearchSeconds: 10,
		},
		binds: map[string]struct {
			secret string
			bind   directory.LDAPServiceBind
		}{
			bind.BindDN: {secret: "SvcSecret!1", bind: bind},
		},
		entries: []directory.LDAPDirectoryEntry{
			{
				DN: "uid=alice,ou=people,dc=alpha,dc=test", BaseDN: "dc=alpha,dc=test", Kind: "person",
				Email: "alice@alpha.test", UID: "alice", CN: "Alice Kaya", DisplayName: "Alice Kaya",
				GivenName: "Alice", Surname: "Kaya", Phone: "+905551110000",
			},
			{
				DN: "cn=team,ou=groups,dc=alpha,dc=test", BaseDN: "dc=alpha,dc=test", Kind: "group",
				Email: "team@alpha.test", CN: "team", DisplayName: "team",
				Members: []string{"uid=alice,ou=people,dc=alpha,dc=test"},
			},
			{
				DN: "uid=bob,ou=people,dc=beta,dc=test", BaseDN: "dc=beta,dc=test", Kind: "person",
				Email: "bob@beta.test", UID: "bob", CN: "Bob Secret", DisplayName: "Bob Secret",
			},
		},
	}
}

func assertAnonymousAndPlaintextRefused(t *testing.T, client *ldap.Conn) {
	t.Helper()
	rootRes, err := client.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil))
	if err != nil || len(rootRes.Entries) != 1 {
		t.Fatalf("RootDSE = (%v, %v)", rootRes, err)
	}
	if len(rootRes.Entries[0].GetAttributeValues("namingContexts")) != 0 {
		t.Fatalf("anonymous RootDSE leaked namingContexts: %v", rootRes.Entries[0].GetAttributeValues("namingContexts"))
	}
	if err := client.Bind("cn=pbx,ou=services,dc=alpha,dc=test", "SvcSecret!1"); !ldap.IsErrorWithCode(err, ldap.LDAPResultConfidentialityRequired) {
		t.Fatalf("plaintext bind err = %v, want ConfidentialityRequired (13)", err)
	}
	if _, err := client.Search(ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)); !ldap.IsErrorWithCode(err, ldap.LDAPResultConfidentialityRequired) {
		t.Fatalf("plaintext search err = %v, want ConfidentialityRequired (13)", err)
	}
}

func assertStartTLSAndBinds(t *testing.T, client *ldap.Conn) {
	t.Helper()
	if err := client.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if _, err := client.Search(ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		t.Fatalf("anonymous search err = %v, want InsufficientAccessRights (50)", err)
	}
	if err := client.Bind("mail=alice@alpha.test,dc=alpha,dc=test", "UserPass!1"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Fatalf("user bind while disabled err = %v, want InvalidCredentials (49)", err)
	}
	if err := client.Bind("cn=pbx,ou=services,dc=alpha,dc=test", "SvcSecret!1"); err != nil {
		t.Fatalf("service bind after StartTLS: %v", err)
	}
	who, err := client.WhoAmI(nil)
	if err != nil || who.AuthzID != "dn:cn=pbx,ou=services,dc=alpha,dc=test" {
		t.Fatalf("WhoAmI = (%+v, %v)", who, err)
	}
}

func TestLDAPServerProtocolSecurityAndSearch(t *testing.T) {
	dir := newFixtureDir()
	addr := startTestLDAPServer(t, dir, fakeAuth{user: "alice@alpha.test", pass: "UserPass!1"})
	client, err := ldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("DialURL: %v", err)
	}
	defer func() {
		if cerr := client.Close(); cerr != nil {
			t.Logf("close client: %v", cerr)
		}
	}()

	assertAnonymousAndPlaintextRefused(t, client)
	assertStartTLSAndBinds(t, client)
	assertScopedLDAPSearchesAndWriteRefusal(t, client)
}

func assertScopedLDAPSearchesAndWriteRefusal(t *testing.T, client *ldap.Conn) {
	t.Helper()
	res, err := client.Search(ldap.NewSearchRequest(
		"dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(|(mail=*alice*)(cn=*kaya*))", []string{"mail", "telephoneNumber"}, nil,
	))
	if err != nil || len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("mail") != "alice@alpha.test" {
		t.Fatalf("filtered person search = (%+v, %v)", res, err)
	}
	gres, err := client.Search(ldap.NewSearchRequest(
		"dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=groupOfNames)", []string{"cn", "member"}, nil,
	))
	if err != nil || len(gres.Entries) != 1 || gres.Entries[0].GetAttributeValue("member") != "uid=alice,ou=people,dc=alpha,dc=test" {
		t.Fatalf("group search = (%+v, %v)", gres, err)
	}

	addReq := ldap.NewAddRequest("uid=evil,ou=people,dc=alpha,dc=test", nil)
	addReq.Attribute("objectClass", []string{"inetOrgPerson"})
	if err := client.Add(addReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("Add err = %v, want UnwillingToPerform (53)", err)
	}
	delReq := ldap.NewDelRequest("uid=alice,ou=people,dc=alpha,dc=test", nil)
	if err := client.Del(delReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("Del err = %v, want UnwillingToPerform (53)", err)
	}
}

func TestLDAPServerUserBindAndFilterDepthGuard(t *testing.T) {
	dir := newFixtureDir()
	dir.settings.AllowUserBind = true
	addr := startTestLDAPServer(t, dir, fakeAuth{user: "alice@alpha.test", pass: "UserPass!1"})
	client, err := ldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("DialURL: %v", err)
	}
	defer func() {
		if cerr := client.Close(); cerr != nil {
			t.Logf("close client: %v", cerr)
		}
	}()
	if err := client.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if err := client.Bind("mail=alice@alpha.test,dc=alpha,dc=test", "UserPass!1"); err != nil {
		t.Fatalf("user bind failed when enabled: %v", err)
	}

	deep := berNode{tag: 0xA3, items: []berNode{{tag: tagOctetStr, value: []byte("uid")}, {tag: tagOctetStr, value: []byte("alice")}}}
	for i := 0; i <= maxFilterDepth+2; i++ {
		deep = berNode{tag: 0xA2, items: []berNode{deep}}
	}
	if _, err := parseFilter(deep, 0); err == nil {
		t.Fatal("expected error for excessively nested LDAP filter")
	}
}
