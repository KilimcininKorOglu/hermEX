package directory

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestValidateServerRejectsHostileInputs(t *testing.T) {
	cases := []Server{
		{ID: -1, Name: "neg"},
		{ID: 256, Name: "high"},
		{ID: 1, Name: "   "},
		{ID: 1, Name: "badhost", Hostname: "bad host.local"},
		{ID: 1, Name: "badurl", InternalHTTPURL: "ftp://pod1:8080"},
		{ID: 1, Name: "authurl", InternalHTTPURL: "http://user:pw@pod1:8080"},
		{ID: 1, Name: "badport", InternalIMAPAddr: "pod1:99999"},
		{ID: 1, Name: "noport", InternalSMTPAddr: "pod1"},
		{ID: 1, Name: "negw", Weight: -1},
		{ID: 1, Name: "bigw", Weight: 70000},
	}
	for idx := range cases {
		if err := ValidateServer(cases[idx]); err == nil {
			t.Errorf("case %d (%+v): expected error, got nil", idx, cases[idx])
		}
	}
}

func TestServersCRUDDefaultInheritanceAndNodeQueries(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	assertServerCRUDAndGuards(t, d)
	assertDomainInheritanceAndNodeFilters(t, d)
}

func assertServerCRUDAndGuards(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if err := d.UpsertServer(Server{
		ID: 0, Name: "primary", Hostname: "pod0.internal",
		InternalHTTPURL: "https://pod0.internal:8080/", Enabled: true, IsDefault: true, Weight: 100,
	}); err != nil {
		t.Fatalf("upsert pod 0: %v", err)
	}
	if err := d.UpsertServer(Server{
		ID: 2, Name: "pod-two", Hostname: "pod2.internal",
		InternalHTTPURL: "https://pod2.internal:8080", InternalIMAPAddr: "pod2.internal:143",
		InternalSMTPAddr: "pod2.internal:25", Enabled: true, IsDefault: true, Weight: 200, Notes: "eu-west",
	}); err != nil {
		t.Fatalf("upsert pod 2: %v", err)
	}
	assertDefaultAndPrimaryGuard(t, d)
}

func assertDefaultAndPrimaryGuard(t *testing.T, d *SQLDirectory) {
	t.Helper()
	p0, ok0, err := d.GetServer(0)
	if err != nil || !ok0 || p0.IsDefault {
		t.Fatalf("pod 0 after pod 2 IsDefault: got=(%+v, %v, %v), want IsDefault=false", p0, ok0, err)
	}
	defID, err := d.DefaultHomeserver()
	if err != nil || defID != 2 {
		t.Fatalf("DefaultHomeserver = (%d, %v), want (2, nil)", defID, err)
	}
	if deleted, dErr := d.DeleteServer(0); deleted || dErr == nil {
		t.Fatalf("DeleteServer(0) = (%v, %v), want refusal", deleted, dErr)
	}
	list, err := d.ListServers()
	if err != nil || len(list) != 2 {
		t.Fatalf("ListServers = (%d, %v), want 2", len(list), err)
	}
}

func assertDomainInheritanceAndNodeFilters(t *testing.T, d *SQLDirectory) {
	t.Helper()
	domID, err := d.CreateDomain("node2.test", filepath.Join(t.TempDir(), "dom"))
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	dd, ok, err := d.GetDomain(domID)
	if err != nil || !ok || dd.Homeserver != 2 {
		t.Fatalf("GetDomain inherited homeserver: (%+v, %v, %v), want 2", dd, ok, err)
	}
	aliceDir := filepath.Join(t.TempDir(), "alice")
	if _, uErr := d.CreateUser("alice@node2.test", "StrongPass!123", aliceDir); uErr != nil {
		t.Fatalf("CreateUser alice: %v", uErr)
	}
	if _, rErr := d.CreateRoom("room@node2.test", "Room 2", filepath.Join(t.TempDir(), "room"), 6, false); rErr != nil {
		t.Fatalf("CreateRoom: %v", rErr)
	}
	assertNodeScopedQueries(t, d, domID, aliceDir)
}

func assertNodeScopedQueries(t *testing.T, d *SQLDirectory, domID int64, aliceDir string) {
	t.Helper()
	if deleted, dErr := d.DeleteServer(2); deleted || !errors.Is(dErr, ErrServerInUse) {
		t.Fatalf("DeleteServer(2) while referenced = (%v, %v), want ErrServerInUse", deleted, dErr)
	}
	path, hs, ok := d.ResolveRoute("alice@node2.test")
	if !ok || hs != 2 || path != aliceDir {
		t.Fatalf("ResolveRoute = (%q, %d, %v), want (%q, 2, true)", path, hs, ok, aliceDir)
	}
	assertNodeListsCountZero(t, d)
	if okUpd, uErr := d.UpdateDomain(domID, DomainUpdate{Status: 0, Homeserver: 0, MaxUser: 0}); uErr != nil || !okUpd {
		t.Fatalf("UpdateDomain move to 0: ok=%v err=%v", okUpd, uErr)
	}
	assertReassignAndDeleteServer2(t, d)
}

func assertNodeListsCountZero(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if dirs2, err := d.MaildirsByHomeserver(2); err != nil || len(dirs2) != 1 {
		t.Fatalf("MaildirsByHomeserver(2) = (%v, %v), want 1", dirs2, err)
	}
	if dirs0, err := d.MaildirsByHomeserver(0); err != nil || len(dirs0) != 0 {
		t.Fatalf("MaildirsByHomeserver(0) = (%v, %v), want 0", dirs0, err)
	}
	if owners2, err := d.MailboxOwnersByHomeserver(2); err != nil || len(owners2) != 1 {
		t.Fatalf("MailboxOwnersByHomeserver(2) = (%v, %v), want 1", owners2, err)
	}
	assertNodeCountsAndSweep(t, d)
}

func assertNodeCountsAndSweep(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if other0, err := d.CountActiveMailboxesOtherHomeserver(0); err != nil || other0 != 1 {
		t.Fatalf("CountActiveMailboxesOtherHomeserver(0) = (%d, %v), want 1", other0, err)
	}
	assertHomeserverForMaildir(t, d)
	if users2, err := d.ListUsersByHomeserver(2); err != nil || len(users2) != 2 {
		t.Fatalf("ListUsersByHomeserver(2) = (%d, %v), want 2", len(users2), err)
	}
	if swept, err := d.SweepRecoverableItemsForHomeserver(time.Now(), 0); err != nil || swept != 0 {
		t.Fatalf("SweepRecoverableItemsForHomeserver(0) = (%d, %v), want (0, nil)", swept, err)
	}
	assertDomainHomeserverAndHooks(t, d)
}

func assertHomeserverForMaildir(t *testing.T, d *SQLDirectory) {
	t.Helper()
	uAlice, uOK, uErr := d.GetUser("alice@node2.test")
	if uErr != nil || !uOK {
		t.Fatalf("GetUser alice: ok=%v err=%v", uOK, uErr)
	}
	if hsDir, okDir, errDir := d.HomeserverForMaildir(uAlice.Maildir); errDir != nil || !okDir || hsDir != 2 {
		t.Fatalf("HomeserverForMaildir(%q) = (%d, %v, %v), want (2, true, nil)", uAlice.Maildir, hsDir, okDir, errDir)
	}
	if _, okMiss, errMiss := d.HomeserverForMaildir("/nonexistent/maildir"); errMiss != nil || okMiss {
		t.Fatalf("HomeserverForMaildir missing = (%v, %v), want (false, nil)", okMiss, errMiss)
	}
}

type recordingClusterHooks struct {
	localNode   int
	provisioned []string
	removedDirs []string
	delegates   map[string][]string
}

func (h *recordingClusterHooks) IsLocalNode(nodeID int) bool { return nodeID == h.localNode }
func (h *recordingClusterHooks) ProvisionRemoteMailbox(_ int, maildir string) error {
	h.provisioned = append(h.provisioned, maildir)
	return nil
}
func (h *recordingClusterHooks) RemoveRemoteMaildir(_ int, maildir string) error {
	h.removedDirs = append(h.removedDirs, maildir)
	return nil
}
func (h *recordingClusterHooks) RemoveRemoteDomainHomedir(_ int, homedir string) error {
	h.removedDirs = append(h.removedDirs, homedir)
	return nil
}
func (h *recordingClusterHooks) GetRemoteDelegates(_ int, userAddr string) ([]string, error) {
	return append([]string(nil), h.delegates[userAddr]...), nil
}
func (h *recordingClusterHooks) SetRemoteDelegates(_ int, userAddr string, list []string, _ bool) error {
	h.delegates[userAddr] = append([]string(nil), list...)
	return nil
}

func assertDomainHomeserverAndHooks(t *testing.T, d *SQLDirectory) {
	t.Helper()
	hs, ok, err := d.DomainHomeserver("node2.test")
	if err != nil || !ok || hs != 2 {
		t.Fatalf("DomainHomeserver(node2.test) = (%d, %v, %v), want (2, true, nil)", hs, ok, err)
	}
	if _, okMiss, errMiss := d.DomainHomeserver("nope.test"); errMiss != nil || okMiss {
		t.Fatalf("DomainHomeserver(nope.test) = (%v, %v), want (false, nil)", okMiss, errMiss)
	}
	hooks := &recordingClusterHooks{localNode: 0, delegates: map[string][]string{}}
	d.SetClusterHooks(hooks)
	t.Cleanup(func() { d.SetClusterHooks(nil) })

	if err := d.UpdatePublicDelegates("alice@node2.test", func(cur []string) []string {
		return append(cur, "room@node2.test")
	}); err != nil {
		t.Fatalf("UpdatePublicDelegates via hook: %v", err)
	}
	gotDel, err := d.Delegates("alice@node2.test")
	if err != nil || len(gotDel) != 1 || gotDel[0] != "room@node2.test" {
		t.Fatalf("Delegates via hook = (%v, %v), want [room@node2.test]", gotDel, err)
	}
}

func assertReassignAndDeleteServer2(t *testing.T, d *SQLDirectory) {
	t.Helper()
	moveUserToNodeZero(t, d, "alice@node2.test")
	moveUserToNodeZero(t, d, "room@node2.test")
	deleted, dErr := d.DeleteServer(2)
	if dErr != nil || !deleted {
		t.Fatalf("DeleteServer(2) after detach = (%v, %v), want (true, nil)", deleted, dErr)
	}
	if NodeLockName(LockDigest, 0) != LockDigest || NodeLockName(LockDigest, 3) != LockDigest+"_node3" {
		t.Fatalf("unexpected NodeLockName formatting")
	}
}

func moveUserToNodeZero(t *testing.T, d *SQLDirectory, username string) {
	t.Helper()
	u, ok, err := d.GetUser(username)
	if err != nil || !ok {
		t.Fatalf("GetUser %s: ok=%v err=%v", username, ok, err)
	}
	if _, uErr := d.UpdateUser(username, UserUpdate{
		Status: u.Status, Lang: u.Lang, Timezone: u.Timezone, DisplayType: u.DisplayType, Homeserver: 0,
		POP3IMAP: u.POP3IMAP, SMTP: u.SMTP, Web: u.Web, EAS: u.EAS, DAV: u.DAV, Sieve: u.Sieve, JMAP: u.JMAP,
	}); uErr != nil {
		t.Fatalf("UpdateUser %s move to 0: %v", username, uErr)
	}
}
