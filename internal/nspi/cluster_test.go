package nspi

import (
	"bytes"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type nspiBridgePaths struct{ root string }

func (p nspiBridgePaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p nspiBridgePaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type nspiBridgeServers struct{ srv []directory.Server }

func (s nspiBridgeServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type nspiBridgeAccounts struct {
	static directory.StaticAccounts
	routes map[string]int
}

func (a nspiBridgeAccounts) Resolve(addr string) (string, bool) { return a.static.Resolve(addr) }
func (a nspiBridgeAccounts) Authenticate(u, p string) (string, bool) {
	return a.static.Authenticate(u, p)
}
func (a nspiBridgeAccounts) SearchGAL(caller, q string, lim int, h uint32) ([]directory.GALEntry, error) {
	return a.static.SearchGAL(caller, q, lim, h)
}
func (a nspiBridgeAccounts) ResolveRoute(addr string) (string, int, bool) {
	dir, ok := a.static.Resolve(addr)
	return dir, a.routes[strings.ToLower(addr)], ok
}

func TestRemoteNSPIGALPhotoAndCert(t *testing.T) {
	s, router, certBytes := setupRemoteNSPIEnv(t)
	checkRemoteNSPIPhotoAndCert(t, s, certBytes)

	s.SetBridge(podbridge.NewClient(router, []byte("wrong-secret-0123456789abcdef"), nil))
	resBad, badRow := decodeGetProps(t, s.GetProps(buildGetProps(stat{curRec: midBase, codePage: 1252},
		[]mapi.PropTag{mapi.PrEmsAbThumbnailPhoto}), "bob@hermex.test"))
	if resBad != ecWarnWithErrors || len(badRow) == 0 {
		t.Fatalf("wrong secret result = %#x row=%+v, want ecWarnWithErrors", resBad, badRow)
	}
}

func setupRemoteNSPIEnv(t *testing.T) (*Server, *cluster.Router, []byte) {
	t.Helper()
	pod2Root := t.TempDir()
	bobDir := filepath.Join(pod2Root, "users", "bob")
	certBytes := []byte{0x30, 0x82, 0x01, 0x0a}
	seedRemoteNSPIMailbox(t, bobDir, certBytes)

	acct := nspiBridgeAccounts{
		static: directory.StaticAccounts{"bob@hermex.test": {Password: "x", MailboxPath: bobDir}},
		routes: map[string]int{"bob@hermex.test": 2},
	}
	secret := []byte("nspi-cluster-secret-0123456789ab")
	ts := httptest.NewTLSServer(podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct, Paths: nspiBridgePaths{root: pod2Root}, Secret: secret, NodeID: 2,
	}))
	t.Cleanup(ts.Close)

	router := cluster.NewRouter(1, false, nspiBridgeServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: "https://127.0.0.1:1"},
		{ID: 2, Name: "pod2", Enabled: true, InternalHTTPURL: ts.URL},
	}}, acct, nil)
	s := NewServer(acct, testGUID)
	s.SetBridge(podbridge.NewClient(router, secret, nil))
	return s, router, certBytes
}

func seedRemoteNSPIMailbox(t *testing.T, bobDir string, certBytes []byte) {
	t.Helper()
	bobSt, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := bobSt.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	if err := bobSt.SetUserPhoto([]byte("nspi-photo")); err != nil {
		t.Fatal(err)
	}
	if err := bobSt.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "browser", Cert: certBytes}); err != nil {
		t.Fatal(err)
	}
}

func checkRemoteNSPIPhotoAndCert(t *testing.T, s *Server, certBytes []byte) {
	t.Helper()
	result, row := decodeGetProps(t, s.GetProps(buildGetProps(stat{curRec: midBase, codePage: 1252},
		[]mapi.PropTag{mapi.PrEmsAbThumbnailPhoto, mapi.PrEmsAbX509Cert}), "bob@hermex.test"))
	if result != ecSuccess {
		t.Fatalf("remote GetProps result = %#x, want ecSuccess", result)
	}
	gotPhoto, ok := row.Get(mapi.PrEmsAbThumbnailPhoto)
	bPhoto, bOK := gotPhoto.([]byte)
	if !ok || !bOK || !bytes.Equal(bPhoto, []byte("nspi-photo")) {
		t.Fatalf("remote photo = %#v (ok=%v)", gotPhoto, ok)
	}
	gotCert, ok := row.Get(mapi.PrEmsAbX509Cert)
	mv, mvOK := gotCert.([][]byte)
	if !ok || !mvOK || len(mv) != 1 || !bytes.Equal(mv[0], certBytes) {
		t.Fatalf("remote cert = %#v (ok=%v)", gotCert, ok)
	}
}
