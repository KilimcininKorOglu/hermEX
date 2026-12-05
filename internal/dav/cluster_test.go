package dav

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type davBridgePaths struct{ root string }

func (p davBridgePaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p davBridgePaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type davBridgeServers struct{ srv []directory.Server }

func (s davBridgeServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type davBridgeAccounts struct {
	static directory.StaticAccounts
	routes map[string]int
	shared []directory.SharedMailbox
}

func (a davBridgeAccounts) Resolve(addr string) (string, bool) { return a.static.Resolve(addr) }
func (a davBridgeAccounts) Authenticate(u, p string) (string, bool) {
	return a.static.Authenticate(u, p)
}
func (a davBridgeAccounts) MayImpersonate(c, tgt string) (bool, error) {
	return a.static.MayImpersonate(c, tgt)
}
func (a davBridgeAccounts) SameScope(c, o string) (bool, error) {
	return a.static.SameScope(c, o)
}
func (a davBridgeAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{}, true
}
func (a davBridgeAccounts) SharedMailboxes(string) ([]directory.SharedMailbox, error) {
	return a.shared, nil
}
func (a davBridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	dir, ok := a.static.Resolve(addr)
	return dir, a.routes[strings.ToLower(addr)], ok
}

func TestRemoteDAVScheduleFreeBusyAndSharedHome(t *testing.T) {
	srv, router := setupRemoteDAVEnv(t)
	checkRemoteDAVAccess(t, srv, router)
}

func setupRemoteDAVEnv(t *testing.T) (*Server, *cluster.Router) {
	t.Helper()
	pod2Root := t.TempDir()
	bobDir := filepath.Join(pod2Root, "users", "bob")
	seedRemoteDAVBob(t, bobDir)
	const bob = "bob@hermex.test"
	acct := davBridgeAccounts{
		static: directory.StaticAccounts{
			testUser: {Password: testPass, MailboxPath: filepath.Join(t.TempDir(), "alice")},
			bob:      {Password: testPass, MailboxPath: bobDir},
		},
		routes: map[string]int{testUser: 1, bob: 2},
		shared: []directory.SharedMailbox{{Address: bob, StorePath: bobDir}},
	}
	secret := []byte("dav-cluster-secret-0123456789abc")
	h := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct,
		Paths:    davBridgePaths{root: pod2Root},
		Secret:   secret,
		NodeID:   2,
		FreeBusy: queryRemoteDAVFreeBusy,
	})
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)

	router := cluster.NewRouter(1, false, davBridgeServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: "https://127.0.0.1:1"},
		{ID: 2, Name: "pod2", Enabled: true, InternalHTTPURL: ts.URL},
	}}, acct, nil)
	srv := NewServer(acct, acct, "hermex.test")
	srv.SetBridge(podbridge.NewClient(router, secret, nil))
	return srv, router
}

func seedRemoteDAVBob(t *testing.T, bobDir string) {
	t.Helper()
	seedTimedCalendar(t, bobDir, timedEventICS)
	bobSt, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := bobSt.Close(); cErr != nil {
			t.Errorf("close bob: %v", cErr)
		}
	}()
	if err := bobSt.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.FrightsReadAny | mapi.FrightsFreeBusySimple},
	}); err != nil {
		t.Fatal(err)
	}
	if err := bobSt.ModifyPermissions(int64(mapi.PrivateFIDContacts), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.FrightsReadAny},
	}); err != nil {
		t.Fatal(err)
	}
}

func queryRemoteDAVFreeBusy(st *objectstore.Store, s, e time.Time, det bool) ([]podbridge.FreeBusyEvent, error) {
	evs, err := ews.CalendarFreeBusy(st, s, e, det)
	if err != nil {
		return nil, err
	}
	out := make([]podbridge.FreeBusyEvent, 0, len(evs))
	for _, ev := range evs {
		out = append(out, podbridge.FreeBusyEvent{StartTime: ev.StartTime, EndTime: ev.EndTime, BusyType: ev.BusyType, Status: ev.Status})
	}
	return out, nil
}

func checkRemoteDAVAccess(t *testing.T, srv *Server, router *cluster.Router) {
	t.Helper()
	const bob = "bob@hermex.test"
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	item := srv.attendeeResponse(testUser, "mailto:"+bob, start, end, true, true)
	if !strings.HasPrefix(item.RequestStatus, "2.0") || !strings.Contains(item.CalendarData, "20260615T140000Z/20260615T150000Z") {
		t.Fatalf("remote DAV freebusy = %+v", item)
	}
	cals, err := srv.sharedCalendars(testUser)
	if err != nil || len(cals) != 1 || cals[0].Href == "" {
		t.Fatalf("remote sharedCalendars = (%+v, %v)", cals, err)
	}
	checkRemoteDAVAddressBooksAndDenied(t, srv, router)
}

func checkRemoteDAVAddressBooksAndDenied(t *testing.T, srv *Server, router *cluster.Router) {
	t.Helper()
	books, err := srv.sharedAddressBooks(testUser)
	if err != nil || len(books) != 1 || books[0].Href == "" {
		t.Fatalf("remote sharedAddressBooks = (%+v, %v)", books, err)
	}
	srv.SetBridge(podbridge.NewClient(router, []byte("wrong-secret-0123456789abcdef"), nil))
	if deniedCals, dErr := srv.sharedCalendars(testUser); dErr != nil || len(deniedCals) != 0 {
		t.Fatalf("wrong secret sharedCalendars = (%+v, %v), want empty", deniedCals, dErr)
	}
}
