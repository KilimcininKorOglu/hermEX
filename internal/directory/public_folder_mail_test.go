package directory

import (
	"database/sql"
	"strings"
	"testing"
)

func TestPublicFolderMailCRUDCollisionAndSendAs(t *testing.T) {
	// Source: mail-enabled public folders spec requiring primary/alias resolution, collision protection against users/aliases, explicit Send As grant checks, org scoping, and distribution list membership.
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	domA, domB := seedPFMailDomainsAndUsers(t, d)
	t.Cleanup(func() { cleanupPFMailFixture(t, db, domA, domB) })

	assertPFMailCRUDAndAliases(t, d)
	assertPFMailCollisionAndOrgIsolation(t, d)
	assertPFMailSendAsAndListMember(t, d)
}

func seedPFMailDomainsAndUsers(t *testing.T, d *SQLDirectory) (int64, int64) {
	t.Helper()
	domA, err := d.CreateDomain("pfmail-a.test", t.TempDir())
	mustNoErr(t, "create domA", err)
	domB, err := d.CreateDomain("pfmail-b.test", t.TempDir())
	mustNoErr(t, "create domB", err)
	if _, err := d.CreateUser("alice@pfmail-a.test", "StrongPass!1", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("bob@pfmail-a.test", "StrongPass!1", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("eve@pfmail-b.test", "StrongPass!1", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return domA, domB
}

func cleanupPFMailFixture(t *testing.T, db *sql.DB, domA, domB int64) {
	t.Helper()
	if _, err := db.Exec("DELETE FROM mlists WHERE listname = ?", "all-pf@pfmail-a.test"); err != nil {
		t.Errorf("cleanup mlist: %v", err)
	}
	for _, dom := range []int64{domA, domB} {
		if _, err := db.Exec("DELETE FROM domains WHERE id = ?", dom); err != nil {
			t.Errorf("cleanup domain %d: %v", dom, err)
		}
	}
}

func assertPFMailCRUDAndAliases(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.SetPublicFolderMailConfig(PublicFolderMailConfig{DomainName: "pfmail-a.test", FolderID: 2, PrimaryEmail: "bad@pfmail-a.test", Enabled: true}); err == nil {
		t.Fatal("expected structural folder id < 256 rejected")
	}
	saved, err := d.SetPublicFolderMailConfig(PublicFolderMailConfig{
		DomainName:       "pfmail-a.test",
		FolderID:         260,
		PrimaryEmail:     "News@PFMAIL-A.TEST",
		DisplayName:      "Company News",
		Aliases:          []string{"updates@pfmail-a.test", "NEWS@pfmail-a.test"},
		Enabled:          true,
		RequireAuth:      true,
		CopySentToFolder: true,
		SendAsUsers:      []string{"Alice@pfmail-a.test"},
	})
	mustNoErr(t, "set pf mail", err)
	if saved.PrimaryEmail != "news@pfmail-a.test" || len(saved.Aliases) != 1 || saved.Aliases[0] != "updates@pfmail-a.test" {
		t.Fatalf("unexpected saved cfg: %+v", saved)
	}
	got, ok, err := d.ResolvePublicFolderMail("UPDATES@pfmail-a.test")
	mustNoErr(t, "resolve alias", err)
	if !ok || got.FolderID != 260 {
		t.Fatalf("alias resolution failed: ok=%v cfg=%+v", ok, got)
	}
}

func assertPFMailCollisionAndOrgIsolation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.SetPublicFolderMailConfig(PublicFolderMailConfig{
		DomainName:   "pfmail-a.test",
		FolderID:     261,
		PrimaryEmail: "alice@pfmail-a.test",
		Enabled:      true,
	}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("expected user collision error, got %v", err)
	}
	if err := d.CreateAlias("news@pfmail-a.test", "alice@pfmail-a.test"); err == nil {
		t.Fatal("expected alias colliding with public folder primary_email rejected")
	}
	if _, err := d.SetPublicFolderMailConfig(PublicFolderMailConfig{
		DomainName:   "pfmail-a.test",
		FolderID:     262,
		PrimaryEmail: "cross@pfmail-b.test",
		Enabled:      true,
	}); err == nil {
		t.Fatal("expected cross-org public folder address rejected")
	}
}

func assertPFMailSendAsAndListMember(t *testing.T, d *SQLDirectory) {
	t.Helper()
	assertPFMailSendAsChecks(t, d)
	if _, err := d.CreateMList("all-pf@pfmail-a.test", mlistTypeNormal, mlistPrivAll); err != nil {
		t.Fatal(err)
	}
	existed, err := d.SetMembers("all-pf@pfmail-a.test", []string{"news@pfmail-a.test", "bob@pfmail-a.test"})
	mustNoErr(t, "set members", err)
	if !existed {
		t.Fatal("expected list existed")
	}
	members, res, err := d.ExpandMList("all-pf@pfmail-a.test", "alice@pfmail-a.test")
	mustNoErr(t, "expand list", err)
	if res != MListOK || len(members) != 2 {
		t.Fatalf("expected public folder in expanded list, got res=%v members=%v", res, members)
	}
}

func assertPFMailSendAsChecks(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, ok, err := d.CheckPublicFolderSendAs("alice@pfmail-a.test", "news@pfmail-a.test", []string{"alice@pfmail-a.test"}); err != nil || !ok {
		t.Fatalf("expected alice Send As allowed, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.CheckPublicFolderSendAs("bob@pfmail-a.test", "news@pfmail-a.test", []string{"bob@pfmail-a.test"}); err != nil || ok {
		t.Fatalf("expected bob Send As denied, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.CheckPublicFolderSendAs("eve@pfmail-b.test", "news@pfmail-a.test", []string{"alice@pfmail-a.test"}); err != nil || ok {
		t.Fatalf("expected cross-org Send As denied, got ok=%v err=%v", ok, err)
	}
}
