package imap

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

func seedIMAPPublicWriteStore(t *testing.T, root string) (*publicfolder.Service, string) {
	t.Helper()
	aliceBox := filepath.Join(root, "alice")
	bobBox := filepath.Join(root, "bob")
	emptyMailbox(t, aliceBox)
	emptyMailbox(t, bobBox)

	pub := publicfolder.New(pubPaths{root: root})
	mustNoErr(t, "provision public store", pub.Provision("local.test"))
	ps, err := pub.OpenForDomain("local.test")
	mustNoErr(t, "open public store", err)
	defer mustClose(t, ps)

	team := mustCreateFolder(t, ps, "Team")
	eng := mustCreateFolder(t, ps, "Engineering")
	posts := mustCreateFolder(t, ps, "Posts")

	grantUser(t, ps, team, "alice@local.test", mapi.RightsOwner)
	grantUser(t, ps, team, "bob@local.test", mapi.RightsReviewer)
	grantUser(t, ps, eng, "alice@local.test", mapi.RightsEditor)
	grantUser(t, ps, posts, "alice@local.test", mapi.RightsAuthor)
	grantUser(t, ps, posts, "bob@local.test", mapi.RightsAuthor)

	if _, err := ps.AppendPost(posts, []byte("Subject: Bob Post\r\nFrom: bob@local.test\r\n\r\nbob body"),
		time.Unix(1700000000, 0), 0, objectstore.PostMeta{CreatorEmail: "bob@local.test"}); err != nil {
		t.Fatalf("seed bob post: %v", err)
	}

	accounts := directory.StaticAccounts{
		"alice@local.test": {Password: "secret", MailboxPath: aliceBox},
		"bob@local.test":   {Password: "secret", MailboxPath: bobBox},
	}
	return pub, publicServer(t, accounts, pub)
}

func TestIMAPPublicSubfolderHierarchyCreateRenameDelete(t *testing.T) {
	_, addr := seedIMAPPublicWriteStore(t, t.TempDir())
	alice := dialLogin(t, addr, "alice@local.test", "secret")
	bob := dialLogin(t, addr, "bob@local.test", "secret")

	wantStatus(t, "CREATE subfolder as Owner", alice, "c1", `CREATE "Public Folders/Team/Backend"`, "OK")
	wantStatus(t, "CREATE top-level denied", alice, "c2", `CREATE "Public Folders/TopDeny"`, "NO")
	wantStatus(t, "CREATE subfolder as Reviewer denied", bob, "c3", `CREATE "Public Folders/Team/Denied"`, "NO")
	wantStatus(t, "CREATE subfolder as Editor without subfolder right denied", alice, "c4", `CREATE "Public Folders/Engineering/Denied"`, "NO")

	listLines := alice.mustOK("l1", `LIST "" "*"`)
	wantLine(t, "Team has children", listLines, `(\HasChildren) "/" "Public Folders/Team"`)
	wantLine(t, "Backend listed without children", listLines, `(\HasNoChildren) "/" "Public Folders/Team/Backend"`)

	// Bob inherited Reviewer visibility from Team.
	wantSelect(t, "Bob selects inherited subfolder", bob, "sb1", `SELECT "Public Folders/Team/Backend"`, "[READ-ONLY]")

	wantStatus(t, "Rename subfolder as Owner", alice, "r1", `RENAME "Public Folders/Team/Backend" "Public Folders/Team/Platform"`, "OK")
	wantSelect(t, "Alice selects renamed subfolder", alice, "sa1", `SELECT "Public Folders/Team/Platform"`, "[READ-WRITE]")

	wantStatus(t, "Bob cannot delete subfolder", bob, "d1", `DELETE "Public Folders/Team/Platform"`, "NO")
	wantStatus(t, "Alice deletes subfolder as Owner", alice, "d2", `DELETE "Public Folders/Team/Platform"`, "OK")
	wantNoLine(t, "Deleted subfolder removed from LIST", alice.mustOK("l2", `LIST "" "*"`), "Platform")
}

func TestIMAPPublicAuthorOwnedEditAndExpunge(t *testing.T) {
	_, addr := seedIMAPPublicWriteStore(t, t.TempDir())
	alice := dialLogin(t, addr, "alice@local.test", "secret")

	if status := alice.appendMsg("a1", `"Public Folders/Posts"`, "Subject: Alice Post\r\nFrom: alice@local.test\r\n\r\nalice body"); status != "OK" {
		t.Fatalf("APPEND to Posts = %s, want OK", status)
	}
	selUn := wantSelect(t, "Author selects Posts READ-WRITE", alice, "s1", `SELECT "Public Folders/Posts"`, "[READ-WRITE]")
	wantLine(t, "Posts has 2 messages", selUn, "2 EXISTS")

	// seq 1 belongs to bob -> Author cannot modify/delete it.
	wantStatus(t, "Author STORE on another user's post fails", alice, "st1", `STORE 1 +FLAGS (\Deleted)`, "NO")
	wantNoLine(t, "Bob post untouched", alice.mustOK("f1", "FETCH 1 (FLAGS)"), `\Deleted`)

	// seq 2 belongs to alice -> Author can mark \Deleted and EXPUNGE it.
	wantStatus(t, "Author STORE on own post succeeds", alice, "st2", `STORE 2 +FLAGS (\Deleted)`, "OK")
	wantStatus(t, "Author EXPUNGE deletes own post", alice, "ex1", "EXPUNGE", "OK")

	after := wantSelect(t, "Posts after EXPUNGE", alice, "s2", `SELECT "Public Folders/Posts"`, "[READ-WRITE]")
	wantLine(t, "Only bob post remains", after, "1 EXISTS")
}
