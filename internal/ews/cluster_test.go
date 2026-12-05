package ews

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
)

type ewsBridgePaths struct{ root string }

func (p ewsBridgePaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p ewsBridgePaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type ewsBridgeServers struct{ srv []directory.Server }

func (s ewsBridgeServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type ewsBridgeAccounts struct {
	static directory.StaticAccounts
	routes map[string]struct {
		dir string
		hs  int
	}
}

func (a ewsBridgeAccounts) Resolve(addr string) (string, bool) {
	return a.static.Resolve(addr)
}
func (a ewsBridgeAccounts) Authenticate(u, p string) (string, bool) {
	return a.static.Authenticate(u, p)
}
func (a ewsBridgeAccounts) MayImpersonate(c, tgt string) (bool, error) {
	return a.static.MayImpersonate(c, tgt)
}
func (a ewsBridgeAccounts) SameScope(c, o string) (bool, error) {
	return a.static.SameScope(c, o)
}
func (a ewsBridgeAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{}, true
}
func (a ewsBridgeAccounts) SearchGAL(caller, q string, lim int, h uint32) ([]directory.GALEntry, error) {
	return a.static.SearchGAL(caller, q, lim, h)
}
func (a ewsBridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}
func (a ewsBridgeAccounts) DomainHomeserver(string) (int, bool, error) { return 2, true, nil }

func setupRemoteEWSEnv(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	pod1Root := t.TempDir()
	pod2Root := t.TempDir()
	aliceDir := filepath.Join(pod1Root, "users", "alice")
	bobDir := filepath.Join(pod2Root, "users", "bob")
	if st, err := objectstore.Open(aliceDir); err != nil {
		t.Fatal(err)
	} else if cErr := st.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	bobSt, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := bobSt.Close(); cErr != nil {
			t.Errorf("close bob: %v", cErr)
		}
	})

	routes := map[string]struct {
		dir string
		hs  int
	}{
		"alice@hermex.test": {dir: aliceDir, hs: 1},
		"bob@hermex.test":   {dir: bobDir, hs: 2},
	}
	acct := ewsBridgeAccounts{
		static: directory.StaticAccounts{
			"alice@hermex.test": {Password: testPass, MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
		},
		routes: routes,
	}

	pod2Paths := ewsBridgePaths{root: pod2Root}
	pub2 := publicfolder.New(pod2Paths)
	seedEWSPublicFolder(t, pub2)
	seedEWSBobRemote(t, bobSt)

	secret := []byte("ews-podbridge-secret-01234567890")
	h := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct,
		Paths:    pod2Paths,
		Pub:      pub2,
		Secret:   secret,
		NodeID:   2,
		FreeBusy: func(st *objectstore.Store, s, e time.Time, det bool) ([]podbridge.FreeBusyEvent, error) {
			evs, qErr := CalendarFreeBusy(st, s, e, det)
			if qErr != nil {
				return nil, qErr
			}
			out := make([]podbridge.FreeBusyEvent, 0, len(evs))
			for _, ev := range evs {
				item := podbridge.FreeBusyEvent{StartTime: ev.StartTime, EndTime: ev.EndTime, BusyType: ev.BusyType, Status: ev.Status}
				if ev.Details != nil {
					item.Details = &podbridge.FreeBusyDetails{Subject: ev.Details.Subject, Location: ev.Details.Location}
				}
				out = append(out, item)
			}
			return out, nil
		},
	})
	podTS := httptest.NewTLSServer(h)
	t.Cleanup(podTS.Close)

	router := cluster.NewRouter(1, false, ewsBridgeServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: "https://127.0.0.1:1"},
		{ID: 2, Name: "pod2", Enabled: true, InternalHTTPURL: podTS.URL},
	}}, acct, nil)
	router.SetDomainLookup(acct)

	srv := NewServer(acct, acct, "mail.hermex.test")
	srv.Pub = publicfolder.New(ewsBridgePaths{root: pod1Root})
	srv.SetBridge(podbridge.NewClient(router, secret, nil))
	ewsTS := httptest.NewServer(srv.Handler())
	t.Cleanup(ewsTS.Close)
	return ewsTS, srv
}

func seedEWSPublicFolder(t *testing.T, pub *publicfolder.Service) {
	t.Helper()
	fid, err := pub.CreateFolder("hermex.test", "RemoteNews")
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Grant("hermex.test", fid, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny,
	}); err != nil {
		t.Fatal(err)
	}
}

func seedEWSBobRemote(t *testing.T, bobSt *objectstore.Store) {
	t.Helper()
	if err := bobSt.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsFreeBusyDetailed},
	}); err != nil {
		t.Fatal(err)
	}
	if err := bobSt.SetOOFSettings(objectstore.OOFSettings{Enabled: true, InternalReply: "On pod 2"}); err != nil {
		t.Fatal(err)
	}
	if err := bobSt.SetUserPhoto([]byte("jpg-remote-bob")); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 6, 19, 10, 15, 0, 0, time.UTC)
	end := time.Date(2026, 6, 19, 10, 45, 0, 0, time.UTC)
	seedAppointment(t, bobSt.Dir(), start, end, 2, "Pod2Sync", false)
}

func TestRemoteEWSCrossPodAvailabilityMailTipsPhotoAndPublicRoot(t *testing.T) {
	ts, srv := setupRemoteEWSEnv(t)

	out := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if !strings.Contains(out, "Pod2Sync") || !strings.Contains(out, ">Busy</BusyType>") {
		t.Fatalf("remote EWS availability = %s", out)
	}

	tipsBody := wrapRequest(mailTipsBody("alice@hermex.test", "bob@hermex.test"))
	resp, tipsOut := soapPost(t, ts, tipsBody, true)
	wantEq(t, "GetMailTips HTTP", resp.StatusCode, http.StatusOK)
	if !strings.Contains(tipsOut, "On pod 2") {
		t.Fatalf("remote EWS MailTips = %s", tipsOut)
	}

	photoBody := wrapRequest(`<GetUserPhoto xmlns="` + nsMessages + `"><Email>bob@hermex.test</Email><SizeRequested>HR96x96</SizeRequested></GetUserPhoto>`)
	resp, photoOut := soapPost(t, ts, photoBody, true)
	wantEq(t, "GetUserPhoto HTTP", resp.StatusCode, http.StatusOK)
	wantB64 := base64.StdEncoding.EncodeToString([]byte("jpg-remote-bob"))
	if !strings.Contains(photoOut, wantB64) {
		t.Fatalf("remote EWS Photo = %s, want %s", photoOut, wantB64)
	}

	findBody := wrapRequest(`<FindFolder Traversal="Shallow" xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `"><FolderShape><t:BaseShape>Default</t:BaseShape></FolderShape><ParentFolderIds><t:DistinguishedFolderId Id="publicfoldersroot"/></ParentFolderIds></FindFolder>`)
	resp, findOut := soapPost(t, ts, findBody, true)
	wantEq(t, "FindFolder public HTTP", resp.StatusCode, http.StatusOK)
	if !strings.Contains(findOut, "RemoteNews") {
		t.Fatalf("remote EWS FindFolder public = %s", findOut)
	}

	// Fail-closed with wrong internal_pod_secret
	badSum := sha256.Sum256([]byte("bad"))
	srv.SetBridge(podbridge.NewClient(srv.Bridge.Router(), badSum[:], nil))
	outFail := availabilityPostOK(t, ts, availabilityReq("bob@hermex.test", winStart, winEnd, true))
	if strings.Contains(outFail, "Pod2Sync") {
		t.Fatalf("wrong secret disclosed remote availability: %s", outFail)
	}
}
