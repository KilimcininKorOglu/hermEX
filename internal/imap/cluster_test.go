package imap

import (
	"bufio"
	"net"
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

type imapBridgePaths struct{ root string }

func (p imapBridgePaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p imapBridgePaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type imapBridgeServers struct{ srv []directory.Server }

func (s imapBridgeServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type imapBridgeAccounts struct {
	static directory.StaticAccounts
	routes map[string]struct {
		dir string
		hs  int
	}
}

func (a imapBridgeAccounts) Resolve(addr string) (string, bool) {
	return a.static.Resolve(addr)
}
func (a imapBridgeAccounts) Authenticate(u, p string) (string, bool) {
	return a.static.Authenticate(u, p)
}
func (a imapBridgeAccounts) MayImpersonate(c, tgt string) (bool, error) {
	return a.static.MayImpersonate(c, tgt)
}
func (a imapBridgeAccounts) SameScope(c, o string) (bool, error) {
	return a.static.SameScope(c, o)
}
func (a imapBridgeAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{POP3IMAP: true}, true
}
func (a imapBridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}
func (a imapBridgeAccounts) DomainHomeserver(string) (int, bool, error) { return 2, true, nil }

func imapCmd(t *testing.T, br *bufio.Reader, nc net.Conn, tag, cmd string) string {
	t.Helper()
	if _, err := nc.Write([]byte(tag + " " + cmd + "\r\n")); err != nil {
		t.Fatalf("write %s: %v", cmd, err)
	}
	var out strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read %s: %v (so far: %s)", cmd, err, out.String())
		}
		if _, wErr := out.WriteString(line); wErr != nil {
			t.Fatalf("buffer write %s: %v", cmd, wErr)
		}
		if strings.HasPrefix(line, tag+" ") {
			return out.String()
		}
	}
}

func TestRemoteIMAPCrossPodPublicFolders(t *testing.T) {
	ln := setupRemoteIMAPServer(t)
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial imap: %v", err)
	}
	defer func() {
		if cErr := nc.Close(); cErr != nil {
			t.Errorf("close client conn: %v", cErr)
		}
	}()

	br := bufio.NewReader(nc)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("banner: %v", err)
	}
	verifyRemoteIMAPPublicSession(t, br, nc)
}

func setupRemoteIMAPServer(t *testing.T) net.Listener {
	t.Helper()
	pod1Root := t.TempDir()
	pod2Root := t.TempDir()
	aliceDir := filepath.Join(pod1Root, "users", "alice")
	if st, err := objectstore.Open(aliceDir); err != nil {
		t.Fatal(err)
	} else if cErr := st.Close(); cErr != nil {
		t.Fatal(cErr)
	}

	acct := imapBridgeAccounts{
		static: directory.StaticAccounts{
			"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: "pw", MailboxPath: filepath.Join(pod2Root, "users", "bob")},
		},
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: aliceDir, hs: 1},
			"bob@hermex.test":   {dir: filepath.Join(pod2Root, "users", "bob"), hs: 2},
		},
	}

	pod2Paths := imapBridgePaths{root: pod2Root}
	pub2 := publicfolder.New(pod2Paths)
	seedRemoteIMAPPublicFolder(t, pub2)

	secret := []byte("imap-cluster-secret-0123456789ab")
	ts := httptest.NewTLSServer(podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct, Paths: pod2Paths, Pub: pub2, Secret: secret, NodeID: 2,
	}))
	t.Cleanup(ts.Close)

	router := cluster.NewRouter(1, false, imapBridgeServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: "https://127.0.0.1:1"},
		{ID: 2, Name: "pod2", Enabled: true, InternalHTTPURL: ts.URL},
	}}, acct, nil)
	router.SetDomainLookup(acct)

	bridge := podbridge.NewClient(router, secret, nil)
	pub1 := publicfolder.New(imapBridgePaths{root: pod1Root})
	pub1.SetBridge(podbridge.NewPublicFolderBridge(bridge))
	srv := &Server{Auth: acct, Accounts: acct, Hostname: "mail.hermex.test", Pub: pub1}
	srv.SetBridge(bridge)
	return serveOn(t, srv)
}

func seedRemoteIMAPPublicFolder(t *testing.T, pub2 *publicfolder.Service) {
	t.Helper()
	fid, err := pub2.CreateFolder("hermex.test", "SharedBoard")
	if err != nil {
		t.Fatal(err)
	}
	if err := pub2.Grant("hermex.test", fid, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.RightsOwner,
	}); err != nil {
		t.Fatal(err)
	}
	pst, err := pub2.OpenForDomain("hermex.test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := pst.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	rawMsg := []byte("From: bob@hermex.test\r\nSubject: Remote PF Item\r\n\r\nHello remote public")
	if _, err := pst.AppendMessage(fid, rawMsg, time.Now().UTC(), 0); err != nil {
		t.Fatal(err)
	}
}

func verifyRemoteIMAPPublicSession(t *testing.T, br *bufio.Reader, nc net.Conn) {
	t.Helper()
	checks := []struct {
		tag, cmd, want string
	}{
		{"A1", "LOGIN alice@hermex.test pw", "A1 OK"},
		{"A2", `LIST "" "Public Folders/*"`, "SharedBoard"},
		{"A3", `STATUS "Public Folders/SharedBoard" (MESSAGES UIDNEXT)`, "MESSAGES 1"},
		{"A4", `SELECT "Public Folders/SharedBoard"`, "1 EXISTS"},
		{"A5", `FETCH 1 BODY[TEXT]`, "Hello remote public"},
		{"A6", `STORE 1 +FLAGS (\Flagged)`, `\Flagged`},
		{"A7", `MYRIGHTS "Public Folders/SharedBoard"`, "MYRIGHTS"},
		{"A8", `GETACL "Public Folders/SharedBoard"`, "alice@hermex.test"},
		{"A9", `SETACL "Public Folders/SharedBoard" bob@hermex.test lr`, "A9 OK"},
		{"A10", "LOGOUT", "A10 OK"},
	}
	for _, tc := range checks {
		if resp := imapCmd(t, br, nc, tc.tag, tc.cmd); !strings.Contains(resp, tc.want) {
			t.Fatalf("%s (%s) = %s, want %q", tc.tag, tc.cmd, resp, tc.want)
		}
	}
}
