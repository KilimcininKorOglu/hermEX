package ldapserver

import (
	"crypto/tls"
	"fmt"
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"hermex/internal/directory"
)

func newPagedMemberOfFixture(maxResults int) *fakeLDAPDir {
	dir := newFixtureDir()
	dir.settings.MaxResults = maxResults
	extra := []directory.LDAPDirectoryEntry{
		{
			DN: "uid=carol,ou=people,dc=alpha,dc=test", BaseDN: "dc=alpha,dc=test", Kind: "person",
			Email: "carol@alpha.test", UID: "carol", CN: "Carol Demir", DisplayName: "Carol Demir",
		},
		{
			DN: "uid=dave,ou=people,dc=alpha,dc=test", BaseDN: "dc=alpha,dc=test", Kind: "person",
			Email: "dave@alpha.test", UID: "dave", CN: "Dave Yilmaz", DisplayName: "Dave Yilmaz",
		},
		{
			DN: "cn=eng,ou=groups,dc=alpha,dc=test", BaseDN: "dc=alpha,dc=test", Kind: "group",
			Email: "eng@alpha.test", CN: "eng", DisplayName: "eng",
			Members: []string{
				"uid=alice,ou=people,dc=alpha,dc=test",
				"uid=carol,ou=people,dc=alpha,dc=test",
			},
		},
	}
	dir.entries = append(dir.entries, extra...)
	return dir
}

func dialAndBindFixture(t *testing.T, dir *fakeLDAPDir) *ldap.Conn {
	t.Helper()
	addr := startTestLDAPServer(t, dir, fakeAuth{user: "alice@alpha.test", pass: "UserPass!1"})
	client, err := ldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("DialURL: %v", err)
	}
	t.Cleanup(func() {
		if cerr := client.Close(); cerr != nil {
			t.Logf("close client: %v", cerr)
		}
	})
	if err := client.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if err := client.Bind("cn=pbx,ou=services,dc=alpha,dc=test", "SvcSecret!1"); err != nil {
		t.Fatalf("service bind: %v", err)
	}
	return client
}

func TestLDAPServerRootDSEAndMemberOf(t *testing.T) {
	// Source: RFC 2696 supportedControl OID 1.2.840.113556.1.4.319 and memberOf direct membership resolution.
	dir := newPagedMemberOfFixture(50)
	client := dialAndBindFixture(t, dir)
	assertRootDSESupportsPaged(t, client)
	assertMemberOfProjectionAndFilter(t, client)
	assertMemberOfHiddenWhenGroupsDisabled(t)
}

func assertRootDSESupportsPaged(t *testing.T, client *ldap.Conn) {
	t.Helper()
	res, err := client.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"supportedControl"}, nil))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("RootDSE = (%v, %v)", res, err)
	}
	ctrls := res.Entries[0].GetAttributeValues("supportedControl")
	if !slices.Contains(ctrls, oidPagedResults) {
		t.Fatalf("supportedControl %v missing %s", ctrls, oidPagedResults)
	}
}

func assertMemberOfProjectionAndFilter(t *testing.T, client *ldap.Conn) {
	t.Helper()
	res, err := client.Search(ldap.NewSearchRequest(
		"dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(memberOf=cn=eng,ou=groups,dc=alpha,dc=test)", []string{"mail", "memberOf"}, nil,
	))
	if err != nil || len(res.Entries) != 2 {
		t.Fatalf("memberOf filter got %+v err=%v, want 2 entries", res, err)
	}
	alice := res.Entries[0]
	groups := alice.GetAttributeValues("memberOf")
	want := []string{"cn=eng,ou=groups,dc=alpha,dc=test", "cn=team,ou=groups,dc=alpha,dc=test"}
	if !slices.Equal(groups, want) {
		t.Fatalf("alice memberOf = %v, want %v", groups, want)
	}
	opRes, err := client.Search(ldap.NewSearchRequest(
		"dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(mail=carol@alpha.test)", []string{"+"}, nil,
	))
	if err != nil || len(opRes.Entries) != 1 || !slices.Contains(opRes.Entries[0].GetAttributeValues("memberOf"), "cn=eng,ou=groups,dc=alpha,dc=test") {
		t.Fatalf("operational (+) memberOf lookup = (%+v, %v)", opRes, err)
	}
}

func assertMemberOfHiddenWhenGroupsDisabled(t *testing.T) {
	t.Helper()
	dir := newPagedMemberOfFixture(50)
	bind := dir.binds["cn=pbx,ou=services,dc=alpha,dc=test"]
	bind.bind.IncludeGroups = false
	dir.binds["cn=pbx,ou=services,dc=alpha,dc=test"] = bind
	// Simulate directory.ListLDAPExportEntries omitting group entries when IncludeGroups is false.
	var noGroups []directory.LDAPDirectoryEntry
	for _, e := range dir.entries {
		if e.Kind != "group" {
			noGroups = append(noGroups, e)
		}
	}
	dir.entries = noGroups
	client := dialAndBindFixture(t, dir)
	res, err := client.Search(ldap.NewSearchRequest(
		"dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(mail=alice@alpha.test)", []string{"mail", "memberOf"}, nil,
	))
	if err != nil || len(res.Entries) != 1 || len(res.Entries[0].GetAttributeValues("memberOf")) != 0 {
		t.Fatalf("expected empty memberOf when IncludeGroups is false, got (%+v, %v)", res, err)
	}
}

func TestLDAPServerPagedResultsLifecycleAndSecurity(t *testing.T) {
	// Source: RFC 2696 §3 (multi-page traversal, single-use cookie rotation, abandon with size=0, consistency check) and RFC 4511 §4.1.11 (unknown critical control).
	dir := newPagedMemberOfFixture(2)
	client := dialAndBindFixture(t, dir)
	assertFullPagedTraversal(t, client)
	assertPagedCookieReplayAndAbandon(t, client)
	assertCriticalAndNonCriticalControls(t, client)
}

func assertFullPagedTraversal(t *testing.T, client *ldap.Conn) {
	t.Helper()
	req := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"dn"}, nil)
	res, err := client.SearchWithPaging(req, 2)
	if err != nil {
		t.Fatalf("SearchWithPaging: %v", err)
	}
	// alpha.test has 3 users + 2 groups = 5 entries (> MaxResults=2).
	if len(res.Entries) != 5 {
		t.Fatalf("SearchWithPaging got %d entries, want 5", len(res.Entries))
	}
}

func assertPagedCookieReplayAndAbandon(t *testing.T, client *ldap.Conn) {
	t.Helper()
	ctrl1 := ldap.NewControlPaging(2)
	req1 := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{ctrl1})
	res1, err := client.Search(req1)
	if err != nil || len(res1.Entries) != 2 {
		t.Fatalf("page 1 = (%+v, %v)", res1, err)
	}
	pc1 := extractPagingControl(t, res1.Controls)
	if len(pc1.Cookie) == 0 || pc1.PagingSize != 5 {
		t.Fatalf("page 1 control = %+v, want non-empty cookie and estimate 5", pc1)
	}
	// Changed baseDN with active cookie must fail with unwillingToPerform (53).
	badCtrl := ldap.NewControlPaging(2)
	badCtrl.SetCookie(pc1.Cookie)
	badReq := ldap.NewSearchRequest("ou=people,dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{badCtrl})
	if _, err := client.Search(badReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("modified baseDN with cookie err = %v, want UnwillingToPerform (53)", err)
	}
	// Fresh search + abandon (size=0, cookie) then replay must fail.
	assertAbandonAndReplay(t, client)
}

func assertAbandonAndReplay(t *testing.T, client *ldap.Conn) {
	t.Helper()
	ctrl := ldap.NewControlPaging(2)
	req := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{ctrl})
	res, err := client.Search(req)
	if err != nil {
		t.Fatalf("start search for abandon: %v", err)
	}
	pc := extractPagingControl(t, res.Controls)
	abandon := ldap.NewControlPaging(0)
	abandon.SetCookie(pc.Cookie)
	abReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{abandon})
	abRes, err := client.Search(abReq)
	if err != nil || len(abRes.Entries) != 0 {
		t.Fatalf("abandon paged search = (%+v, %v)", abRes, err)
	}
	replay := ldap.NewControlPaging(2)
	replay.SetCookie(pc.Cookie)
	rpReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{replay})
	if _, err := client.Search(rpReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("replayed abandoned cookie err = %v, want UnwillingToPerform (53)", err)
	}
}

func assertCriticalAndNonCriticalControls(t *testing.T, client *ldap.Conn) {
	t.Helper()
	crit := ldap.NewControlString("1.2.3.4.5.6.7.8", true, "opaque")
	critReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{crit})
	if _, err := client.Search(critReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailableCriticalExtension) {
		t.Fatalf("unknown critical control err = %v, want UnavailableCriticalExtension (12)", err)
	}
	nonCrit := ldap.NewControlString("1.2.3.4.5.6.7.8", false, "opaque")
	okReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(mail=alice@alpha.test)", []string{"mail"}, []ldap.Control{nonCrit})
	res, err := client.Search(okReq)
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("unknown non-critical control search = (%+v, %v)", res, err)
	}
}

func extractPagingControl(t *testing.T, ctrls []ldap.Control) *ldap.ControlPaging {
	t.Helper()
	raw := ldap.FindControl(ctrls, oidPagedResults)
	pc, ok := raw.(*ldap.ControlPaging)
	if !ok || pc == nil {
		t.Fatalf("missing paging response control in %+v", ctrls)
	}
	return pc
}

func TestLDAPServerPagedCursorOverflowAndBadControl(t *testing.T) {
	// Source: RFC 2696 §3 resource limit (unwillingToPerform on cursor overflow) and BER protocolError on malformed control.
	dir := newPagedMemberOfFixture(50)
	client := dialAndBindFixture(t, dir)
	for i := range maxPagedSearchesPerConn {
		ctrl := ldap.NewControlPaging(1)
		req := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{ctrl})
		res, err := client.Search(req)
		if err != nil {
			t.Fatalf("paged search %d failed: %v", i, err)
		}
		if len(extractPagingControl(t, res.Controls).Cookie) == 0 {
			t.Fatalf("expected active cookie at slot %d", i)
		}
	}
	overCtrl := ldap.NewControlPaging(1)
	overReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{overCtrl})
	if _, err := client.Search(overReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("cursor overflow err = %v, want UnwillingToPerform (53)", err)
	}
	badVal := ldap.NewControlString(oidPagedResults, true, "not-ber")
	badReq := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, []ldap.Control{badVal})
	if _, err := client.Search(badReq); !ldap.IsErrorWithCode(err, ldap.LDAPResultProtocolError) {
		t.Fatalf("malformed pagedResults err = %v, want ProtocolError (2)", err)
	}
}

func TestLDAPServerPagedAnonymousStaysCapped(t *testing.T) {
	// Source: RFC 2696 §6 security consideration (anonymous callers cannot bypass MaxResults via paging).
	dir := newPagedMemberOfFixture(2)
	dir.settings.AllowAnonymous = true
	dir.settings.RequireTLS = false
	addr := startTestLDAPServer(t, dir, nil)
	client, err := ldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("DialURL: %v", err)
	}
	defer func() {
		if cerr := client.Close(); cerr != nil {
			t.Logf("close client: %v", cerr)
		}
	}()
	req := ldap.NewSearchRequest("dc=alpha,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"dn"}, nil)
	res, err := client.SearchWithPaging(req, 1)
	if err != nil {
		t.Fatalf("anonymous SearchWithPaging: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("anonymous paged search returned %d entries, want cap 2 (not %s)", len(res.Entries), fmt.Sprint(len(res.Entries)))
	}
}
