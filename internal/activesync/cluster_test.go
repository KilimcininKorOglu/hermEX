package activesync

import (
	"bytes"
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
	"hermex/internal/oxcmail"
	"hermex/internal/podbridge"
	"hermex/internal/wbxml"
)

type asBridgePaths struct{ root string }

func (p asBridgePaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p asBridgePaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type asBridgeServers struct{ srv []directory.Server }

func (s asBridgeServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type asBridgeAccounts struct {
	static directory.StaticAccounts
	routes map[string]int
}

func (a asBridgeAccounts) Resolve(addr string) (string, bool) { return a.static.Resolve(addr) }
func (a asBridgeAccounts) Authenticate(u, p string) (string, bool) {
	return a.static.Authenticate(u, p)
}
func (a asBridgeAccounts) MayImpersonate(c, tgt string) (bool, error) {
	return a.static.MayImpersonate(c, tgt)
}
func (a asBridgeAccounts) SameScope(c, o string) (bool, error) {
	return a.static.SameScope(c, o)
}
func (a asBridgeAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{}, true
}
func (a asBridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	dir, ok := a.static.Resolve(addr)
	return dir, a.routes[strings.ToLower(addr)], ok
}

func TestRemoteActiveSyncAvailabilityAndPhoto(t *testing.T) {
	srv, router, bobDir := setupRemoteASEnv(t)
	start := time.Date(2026, 6, 27, 9, 0, 0, 0, time.UTC)
	win := availabilityWindow{start: start, end: start.Add(time.Hour), ok: true}
	e := directory.GALEntry{Address: "bob@hermex.test", StorePath: bobDir, Homeserver: 2}
	sess := &session{user: "alice@hermex.test", mailbox: t.TempDir()}

	node := availabilityNodeWithBridge(srv.Bridge, e, win, sess)
	if node == nil || node.Child(wbxml.RRMergedFreeBusy) == nil || node.Child(wbxml.RRMergedFreeBusy).Text != "22" {
		t.Fatalf("remote MergedFreeBusy = %+v, want 22", node)
	}
	photo := srv.recipientGALPhoto(e, func(string, error) {})
	if !bytes.Equal(photo, []byte("png-remote-as")) {
		t.Fatalf("remote recipientGALPhoto = %q, want png-remote-as", photo)
	}

	// Fail-closed with wrong secret
	srv.SetBridge(podbridge.NewClient(router, []byte("wrong-secret-0123456789abcdef"), nil))
	if badNode := availabilityNodeWithBridge(srv.Bridge, e, win, sess); badNode.Child(wbxml.RRMergedFreeBusy) != nil {
		t.Fatalf("wrong secret returned MergedFreeBusy: %+v", badNode)
	}
}

func setupRemoteASEnv(t *testing.T) (*Server, *cluster.Router, string) {
	t.Helper()
	pod2Root := t.TempDir()
	bobDir := filepath.Join(pod2Root, "users", "bob")
	seedRemoteASMailbox(t, bobDir)
	acct := asBridgeAccounts{
		static: directory.StaticAccounts{
			"alice@hermex.test": {Password: "pw", MailboxPath: t.TempDir()},
			"bob@hermex.test":   {Password: "pw", MailboxPath: bobDir},
		},
		routes: map[string]int{"alice@hermex.test": 1, "bob@hermex.test": 2},
	}
	secret := []byte("as-cluster-secret-0123456789abcd")
	h := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct,
		Paths:    asBridgePaths{root: pod2Root},
		Secret:   secret,
		NodeID:   2,
		FreeBusy: queryRemoteASFreeBusy,
	})
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)

	router := cluster.NewRouter(1, false, asBridgeServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: "https://127.0.0.1:1"},
		{ID: 2, Name: "pod2", Enabled: true, InternalHTTPURL: ts.URL},
	}}, acct, nil)
	srv := NewServer(acct, acct, "mail.hermex.test")
	srv.SetBridge(podbridge.NewClient(router, secret, nil))
	return srv, router, bobDir
}

func seedRemoteASMailbox(t *testing.T, bobDir string) {
	t.Helper()
	bobSt, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := bobSt.Close(); cErr != nil {
			t.Errorf("close bob: %v", cErr)
		}
	}()
	start := time.Date(2026, 6, 27, 9, 0, 0, 0, time.UTC)
	seedASAppointment(t, bobSt, start, start.Add(time.Hour), 2)
	if err := bobSt.SetUserPhoto([]byte("png-remote-as")); err != nil {
		t.Fatal(err)
	}
}

func queryRemoteASFreeBusy(st *objectstore.Store, s, e time.Time, det bool) ([]podbridge.FreeBusyEvent, error) {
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

func seedASAppointment(t *testing.T, st *objectstore.Store, start, end time.Time, status int32) {
	t.Helper()
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole, mapi.NameAppointmentEndWhole, mapi.NameBusyStatus,
	})
	if err != nil {
		t.Fatal(err)
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: "ASBusy"},
		{Tag: mapi.PropTag(uint32(ids[0])<<16 | uint32(mapi.PtSysTime)), Value: mapi.UnixToNTTime(start)},
		{Tag: mapi.PropTag(uint32(ids[1])<<16 | uint32(mapi.PtSysTime)), Value: mapi.UnixToNTTime(end)},
		{Tag: mapi.PropTag(uint32(ids[2])<<16 | uint32(mapi.PtLong)), Value: status},
	}
	if _, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props}); err != nil {
		t.Fatal(err)
	}
}
