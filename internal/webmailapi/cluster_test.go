package webmailapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/quarantine"
)

type remoteWebmailPaths struct {
	root string
}

func (p remoteWebmailPaths) MailboxRoots() []string { return []string{filepath.Join(p.root, "users")} }
func (p remoteWebmailPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}

type remoteServerSource struct {
	servers []directory.Server
}

func (s remoteServerSource) ListServers() ([]directory.Server, error) { return s.servers, nil }

type remoteAccounts struct {
	routes map[string]struct {
		dir string
		hs  int
	}
	shared []directory.SharedMailbox
}

func (a remoteAccounts) Resolve(addr string) (string, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	return r.dir, ok
}

func (a remoteAccounts) Authenticate(u, _ string) (string, bool) {
	return a.Resolve(u)
}

func (a remoteAccounts) MayImpersonate(c, target string) (bool, error) {
	return strings.EqualFold(c, target), nil
}

func (a remoteAccounts) SameScope(_, _ string) (bool, error) { return true, nil }

func (a remoteAccounts) ResolveRoute(addr string) (string, int, bool) {
	r, ok := a.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

func (a remoteAccounts) DomainHomeserver(string) (int, bool, error) {
	return 2, true, nil
}

func (a remoteAccounts) SharedMailboxes(string) ([]directory.SharedMailbox, error) {
	return a.shared, nil
}

type remoteWebmailEnv struct {
	srv    *Server
	alice  *objectstore.Store
	bob    *objectstore.Store
	pub    *publicfolder.Service
	cookie *http.Cookie
	ts     *httptest.Server
}

func setupRemoteWebmailEnv(t *testing.T) *remoteWebmailEnv {
	t.Helper()
	pod1Root := t.TempDir()
	pod2Root := t.TempDir()
	aliceDir := filepath.Join(pod1Root, "users", "alice")
	bobDir := filepath.Join(pod2Root, "users", "bob")
	aliceSt := openProvisionedStore(t, aliceDir)
	bobSt := openProvisionedStore(t, bobDir)
	t.Cleanup(func() {
		if err := aliceSt.Close(); err != nil {
			t.Errorf("close alice store: %v", err)
		}
		if err := bobSt.Close(); err != nil {
			t.Errorf("close bob store: %v", err)
		}
	})

	routes := map[string]struct {
		dir string
		hs  int
	}{
		"alice@hermex.test": {dir: aliceDir, hs: 1},
		"bob@hermex.test":   {dir: bobDir, hs: 2},
	}
	acct := remoteAccounts{
		routes: routes,
		shared: []directory.SharedMailbox{{Address: "bob@hermex.test", StorePath: bobDir}},
	}
	secret := []byte("webmail-cluster-secret-0123456789")
	pod2Paths := remoteWebmailPaths{root: pod2Root}
	pub2 := publicfolder.New(pod2Paths)
	seedRemotePublicFolder(t, pub2)
	seedRemoteBobState(t, bobSt)

	pod2Handler := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: acct,
		Paths:    pod2Paths,
		Pub:      pub2,
		Secret:   secret,
		NodeID:   2,
		FreeBusy: func(st *objectstore.Store, s, e time.Time, det bool) ([]podbridge.FreeBusyEvent, error) {
			return mapFreeBusyEvents(st, s, e, det)
		},
	})
	ts := httptest.NewTLSServer(pod2Handler)
	t.Cleanup(ts.Close)

	src := remoteServerSource{servers: []directory.Server{
		{ID: 1, Name: "pod1", InternalHTTPURL: "https://127.0.0.1:1", Enabled: true},
		{ID: 2, Name: "pod2", InternalHTTPURL: ts.URL, Enabled: true},
	}}
	router := cluster.NewRouter(1, false, src, acct, nil)
	router.SetDomainLookup(acct)
	bridge := podbridge.NewClient(router, secret, nil)

	pub1 := publicfolder.New(remoteWebmailPaths{root: pod1Root})
	pub1.SetBridge(podbridge.NewPublicFolderBridge(bridge))

	webSecret := []byte("webmail-session-secret-0123456789")
	srv := NewServer(acct, acct, nil, "mail.hermex.test", webSecret, "", false)
	srv.Pub = pub1
	srv.DigestSecret = []byte("digest-release-secret-0123456789")
	srv.SetBridge(bridge)

	tok := mustMintToken(t, webSecret, sessionClaims{Email: "alice@hermex.test", Mailbox: aliceDir, Jti: "jti-1", Exp: time.Now().Add(time.Hour).Unix()})
	return &remoteWebmailEnv{
		srv:    srv,
		alice:  aliceSt,
		bob:    bobSt,
		pub:    pub2,
		cookie: &http.Cookie{Name: sessionCookie, Value: tok},
		ts:     ts,
	}
}

func openProvisionedStore(t *testing.T, dir string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	return st
}

func mapFreeBusyEvents(st *objectstore.Store, s, e time.Time, det bool) ([]podbridge.FreeBusyEvent, error) {
	evs, err := ews.CalendarFreeBusy(st, s, e, det)
	if err != nil {
		return nil, err
	}
	out := make([]podbridge.FreeBusyEvent, 0, len(evs))
	for _, ev := range evs {
		out = append(out, podbridge.FreeBusyEvent{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		})
	}
	return out, nil
}

func seedRemotePublicFolder(t *testing.T, pub *publicfolder.Service) int64 {
	t.Helper()
	fid, err := pub.CreateFolder("hermex.test", "TeamAnnouncements")
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	if err := pub.Grant("hermex.test", fid, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny,
	}); err != nil {
		t.Fatalf("Grant public folder: %v", err)
	}
	pst, err := pub.OpenForDomain("hermex.test")
	if err != nil {
		t.Fatalf("OpenForDomain: %v", err)
	}
	defer func() {
		if cErr := pst.Close(); cErr != nil {
			t.Errorf("close public store: %v", cErr)
		}
	}()
	raw := []byte("From: bob@hermex.test\r\nSubject: Cluster Notice\r\n\r\nHello cluster")
	if _, err := pst.AppendMessage(fid, raw, time.Now().UTC(), 0); err != nil {
		t.Fatalf("AppendMessage public: %v", err)
	}
	return fid
}

func seedRemoteBobState(t *testing.T, bobSt *objectstore.Store) {
	t.Helper()
	if err := bobSt.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "alice@hermex.test", Rights: mapi.FrightsFreeBusySimple},
	}); err != nil {
		t.Fatalf("calendar grant: %v", err)
	}
	if err := bobSt.SetStoreOwners([]string{"alice@hermex.test"}); err != nil {
		t.Fatalf("SetStoreOwners: %v", err)
	}
	cert := generateSelfSignedSMIMECert(t, "bob@hermex.test")
	if err := bobSt.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "browser", Cert: cert}); err != nil {
		t.Fatalf("SetSmimeIdentity: %v", err)
	}
	if err := bobSt.SetOpenPGPIdentity(objectstore.OpenPGPIdentity{PublicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n-----END PGP PUBLIC KEY BLOCK-----"}); err != nil {
		t.Fatalf("SetOpenPGPIdentity: %v", err)
	}
}

func generateSelfSignedSMIMECert(t *testing.T, email string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: email},
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

func TestRemoteWebmailCrossPodCapabilities(t *testing.T) {
	env := setupRemoteWebmailEnv(t)
	checkRemoteCertAndPGP(t, env)
	checkRemoteRecallAndQuarantine(t, env)
	checkRemoteSharedAndPublicFolders(t, env)
	checkRemoteFreeBusy(t, env)
	checkRemoteFailClosedCases(t, env)
}

func checkRemoteFailClosedCases(t *testing.T, env *remoteWebmailEnv) {
	t.Helper()
	badRouter := env.srv.Bridge.Router()
	env.srv.SetBridge(podbridge.NewClient(badRouter, []byte("wrong-secret-0123456789abcdef"), nil))
	if key, ok := env.srv.publishedOpenPGPKey("bob@hermex.test"); ok || key != "" {
		t.Fatalf("wrong secret OpenPGP = (%q, %v), want empty false", key, ok)
	}
	if status := env.srv.recallFromRecipient("bob@hermex.test", "<x@hermex.test>", "alice@hermex.test"); status != "unavailable" {
		t.Fatalf("wrong secret recall = %q, want unavailable", status)
	}
}

func checkRemoteCertAndPGP(t *testing.T, env *remoteWebmailEnv) {
	t.Helper()
	h := env.srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/smime/recipient?address=bob@hermex.test", nil)
	req.AddCookie(env.cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("remote recipient-cert = %d %s", rec.Code, rec.Body.String())
	}
	if key, ok := env.srv.publishedOpenPGPKey("bob@hermex.test"); !ok || !strings.Contains(key, "PGP PUBLIC KEY") {
		t.Fatalf("remote publishedOpenPGPKey = (%q, %v)", key, ok)
	}
}

func checkRemoteRecallAndQuarantine(t *testing.T, env *remoteWebmailEnv) {
	t.Helper()
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-ID: <recall-1@hermex.test>\r\nSubject: Hi\r\n\r\nBody")
	if _, err := env.bob.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now().UTC(), 0); err != nil {
		t.Fatalf("Append inbox: %v", err)
	}
	if got := env.srv.recallFromRecipient("bob@hermex.test", "<recall-1@hermex.test>", "alice@hermex.test"); got != "recalled" {
		t.Fatalf("remote recallFromRecipient = %q, want recalled", got)
	}

	jInfo, err := env.bob.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("From: x@ext.test\r\nSubject: Spam\r\n\r\nhi"), time.Now().UTC(), 0)
	if err != nil {
		t.Fatalf("Append junk: %v", err)
	}
	tok, err := quarantine.Mint(env.srv.DigestSecret, quarantine.Claims{
		Mailbox: "bob@hermex.test", UID: jInfo.UID, Expiry: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("quarantine.Mint: %v", err)
	}
	form := url.Values{"t": {tok}}
	req := httptest.NewRequest(http.MethodPost, "/quarantine/release", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Released") {
		t.Fatalf("remote quarantine release = %d %s", rec.Code, rec.Body.String())
	}
}

func checkRemoteSharedAndPublicFolders(t *testing.T, env *remoteWebmailEnv) {
	t.Helper()
	h := env.srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mailboxes/shared-as-owner", nil)
	req.AddCookie(env.cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bob@hermex.test") {
		t.Fatalf("remote shared-as-owner = %d %s", rec.Code, rec.Body.String())
	}

	reqPF := httptest.NewRequest(http.MethodGet, "/api/v1/public-folders", nil)
	reqPF.AddCookie(env.cookie)
	recPF := httptest.NewRecorder()
	h.ServeHTTP(recPF, reqPF)
	var listResp struct {
		Folders []publicFolderJSON `json:"folders"`
	}
	if err := json.Unmarshal(recPF.Body.Bytes(), &listResp); err != nil || len(listResp.Folders) != 1 {
		t.Fatalf("remote public-folders = %d %s err=%v", recPF.Code, recPF.Body.String(), err)
	}
	fid := listResp.Folders[0].ID
	reqMsgs := httptest.NewRequest(http.MethodGet, "/api/v1/public-folders/"+itoa64(fid)+"/messages", nil)
	reqMsgs.AddCookie(env.cookie)
	recMsgs := httptest.NewRecorder()
	h.ServeHTTP(recMsgs, reqMsgs)
	if recMsgs.Code != http.StatusOK || !strings.Contains(recMsgs.Body.String(), "Cluster Notice") {
		t.Fatalf("remote public-folder messages = %d %s", recMsgs.Code, recMsgs.Body.String())
	}

	reqMsg := httptest.NewRequest(http.MethodGet, "/api/v1/public-message?fid="+itoa64(fid)+"&uid=1", nil)
	reqMsg.AddCookie(env.cookie)
	recMsg := httptest.NewRecorder()
	h.ServeHTTP(recMsg, reqMsg)
	if recMsg.Code != http.StatusOK || !strings.Contains(recMsg.Body.String(), "Hello cluster") {
		t.Fatalf("remote public-message = %d %s", recMsg.Code, recMsg.Body.String())
	}
}

func checkRemoteFreeBusy(t *testing.T, env *remoteWebmailEnv) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Hour)
	seedBusyBlock(t, env.bob.Dir(), now.Add(time.Hour), now.Add(2*time.Hour), 2)
	q := url.Values{
		"start": {now.Format(time.RFC3339)},
		"end":   {now.Add(4 * time.Hour).Format(time.RFC3339)},
		"users": {"bob@hermex.test"},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/calendar/freebusy?"+q.Encode(), nil)
	req.AddCookie(env.cookie)
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)
	var fb struct {
		FreeBusy []freeBusyJSON `json:"freeBusy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fb); err != nil || len(fb.FreeBusy) != 1 || len(fb.FreeBusy[0].Busy) != 1 {
		t.Fatalf("remote freebusy = %d %s err=%v", rec.Code, rec.Body.String(), err)
	}
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
