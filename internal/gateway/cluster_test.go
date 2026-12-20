package gateway

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
)

type fakeClusterStore struct {
	servers []directory.Server
	routes  map[string]int
	domains map[string]int
	locked  map[string]bool
}

func (f *fakeClusterStore) IsMailboxLocked(email string) (bool, error) {
	return f.locked[strings.ToLower(strings.TrimSpace(email))], nil
}

func (f *fakeClusterStore) DomainHomeserver(domain string) (int, bool, error) {
	hs, ok := f.domains[strings.ToLower(domain)]
	return hs, ok, nil
}

func (f *fakeClusterStore) ListServers() ([]directory.Server, error) {
	out := make([]directory.Server, len(f.servers))
	copy(out, f.servers)
	return out, nil
}

func (f *fakeClusterStore) ResolveRoute(addr string) (string, int, bool) {
	hs, ok := f.routes[strings.ToLower(addr)]
	return "/data/" + addr, hs, ok
}

func mintTestWebmailCookie(t *testing.T, secret []byte, email string, exp time.Time) *http.Cookie {
	t.Helper()
	payload, err := json.Marshal(struct {
		Email string `json:"email"`
		Exp   int64  `json:"exp"`
	}{Email: email, Exp: exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	b := base64.RawURLEncoding.EncodeToString(payload)
	m := hmac.New(sha256.New, secret)
	if _, err := m.Write([]byte(b)); err != nil {
		t.Fatal(err)
	}
	sig := base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	return &http.Cookie{Name: webmailSessionCookie, Value: b + "." + sig}
}

func startGatewayPod(t *testing.T, nodeID int, edgeOnly bool, internalSecret, webmailSecret []byte, store *fakeClusterStore, localTag string) *httptest.Server {
	t.Helper()
	router := cluster.NewRouter(nodeID, edgeOnly, store, store, nil)
	localNext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.ToLower(r.URL.Path), "/_internal/cluster/") {
			if _, err := io.WriteString(w, "internal:"+localTag); err != nil {
				t.Errorf("write internal: %v", err)
			}
			return
		}
		if _, err := io.WriteString(w, localTag+" host="+r.Host+" xff="+r.Header.Get("X-Forwarded-For")+" hop="+r.Header.Get(cluster.HeaderHop)); err != nil {
			t.Errorf("write local: %v", err)
		}
	})
	h := WithClusterProxy(ClusterProxyConfig{
		Router:         router,
		InternalSecret: internalSecret,
		WebmailSecret:  webmailSecret,
	}, localNext)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func TestGatewayClusterRoutesRemoteUsersAndPreservesHeaders(t *testing.T) {
	podSecret := []byte("pod-secret-value")
	webSecret := []byte("web-secret-value")
	store := &fakeClusterStore{
		routes: map[string]int{
			"alice@hermex.test": 0,
			"bob@hermex.test":   1,
		},
	}
	pod1 := startGatewayPod(t, 1, false, podSecret, webSecret, store, "pod1")
	store.servers = []directory.Server{
		{ID: 0, Name: "pod0", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true, IsDefault: true},
		{ID: 1, Name: "pod1", InternalHTTPURL: pod1.URL, Enabled: true},
	}
	pod0 := startGatewayPod(t, 0, false, podSecret, webSecret, store, "pod0")

	assertPodRoute(t, pod0.URL+"/ews/exchange.asmx", "bob@hermex.test", nil, "", "pod1")
	assertPodRoute(t, pod0.URL+"/mapi/emsmdb/?MailboxId=bob@hermex.test", "", nil, "", "pod1")
	assertPodRoute(t, pod0.URL+"/ews/exchange.asmx", "", nil, "bob@hermex.test", "pod1")
	assertPodRoute(t, pod0.URL+"/dav/calendars/bob@hermex.test/Calendar/", "", nil, "", "pod1")
	ck := mintTestWebmailCookie(t, webSecret, "bob@hermex.test", time.Now().Add(time.Hour))
	assertPodRoute(t, pod0.URL+"/api/v1/mail", "", ck, "", "pod1")
	assertPodRoute(t, pod0.URL+"/ews/exchange.asmx", "alice@hermex.test", nil, "", "pod0")
}

func assertPodRoute(t *testing.T, urlStr, basicUser string, ck *http.Cookie, anchor, wantPod string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "mail.hermesdns.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.25")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, "pw")
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	if anchor != "" {
		req.Header.Set("X-AnchorMailbox", anchor)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s: %v", urlStr, err)
	}
	defer closeBody(t, resp)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.HasPrefix(got, wantPod) || !strings.Contains(got, "host=mail.hermesdns.com") || !strings.Contains(got, "xff=198.51.100.25") {
		t.Fatalf("%s got %q, want prefix %s + host + xff", urlStr, got, wantPod)
	}
}

func TestGatewayClusterSecurityLoopsAndDisabledNodes(t *testing.T) {
	podSecret := []byte("pod-secret-value")
	webSecret := []byte("web-secret-value")
	store := &fakeClusterStore{
		routes: map[string]int{"alice@hermex.test": 0, "bob@hermex.test": 1, "off@hermex.test": 2},
	}
	pod1 := startGatewayPod(t, 1, false, podSecret, webSecret, store, "pod1")
	store.servers = []directory.Server{
		{ID: 1, Name: "pod1", InternalHTTPURL: pod1.URL, Enabled: true},
		{ID: 2, Name: "pod2", InternalHTTPURL: pod1.URL, Enabled: false},
	}
	pod0 := startGatewayPod(t, 0, false, podSecret, webSecret, store, "pod0")

	assertInternalEndpointGuards(t, pod0.URL, podSecret)
	assertForgedCookieAndLoop(t, pod0.URL, podSecret)
	assertDisabledPod503(t, pod0.URL)
}

func assertInternalEndpointGuards(t *testing.T, baseURL string, podSecret []byte) {
	t.Helper()
	resp, err := http.Post(baseURL+"/_internal/cluster/deliver", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned /_internal/cluster/deliver = %d, want 403", resp.StatusCode)
	}
	signedReq, err := http.NewRequest(http.MethodPost, baseURL+"/_internal/cluster/deliver", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.StampOutboundHTTP(signedReq, podSecret, 0, "10.0.0.1", time.Now()); err != nil {
		t.Fatal(err)
	}
	sResp, err := http.DefaultClient.Do(signedReq)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, sResp)
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("signed /_internal/cluster/deliver = %d, want 200", sResp.StatusCode)
	}
}

func assertForgedCookieAndLoop(t *testing.T, baseURL string, podSecret []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/mail", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(mintTestWebmailCookie(t, []byte("wrong-web-secret"), "bob@hermex.test", time.Now().Add(time.Hour)))
	req.Header.Set(cluster.HeaderHop, "99")
	req.Header.Set(cluster.HeaderInternalAuth, "forged")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, rErr := io.ReadAll(resp.Body)
	closeBody(t, resp)
	if rErr != nil || !strings.HasPrefix(string(b), "pod0") || !strings.Contains(string(b), "hop=") {
		t.Fatalf("forged cookie/hop should stay local with stripped hop header, got %q", string(b))
	}

	loopReq, err := http.NewRequest(http.MethodGet, baseURL+"/ews/exchange.asmx", nil)
	if err != nil {
		t.Fatal(err)
	}
	loopReq.SetBasicAuth("bob@hermex.test", "pw")
	if err := cluster.StampOutboundHTTP(loopReq, podSecret, cluster.MaxHops-1, "1.2.3.4", time.Now()); err != nil {
		t.Fatal(err)
	}
	lResp, err := http.DefaultClient.Do(loopReq)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, lResp)
	if lResp.StatusCode != http.StatusLoopDetected {
		t.Fatalf("hop >= MaxHops = %d, want 508", lResp.StatusCode)
	}
}

func assertDisabledPod503(t *testing.T, baseURL string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/ews/exchange.asmx", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("off@hermex.test", "pw")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled node = %d, want 503", resp.StatusCode)
	}
}

func newStreamPodServer(t *testing.T, store *fakeClusterStore, podSecret []byte, release <-chan struct{}) *httptest.Server {
	t.Helper()
	pod1Router := cluster.NewRouter(1, false, store, store, nil)
	h := WithClusterProxy(ClusterProxyConfig{Router: pod1Router, InternalSecret: podSecret}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fl, hasFlush := w.(http.Flusher)
		if _, err := io.WriteString(w, "chunk-one\n"); err != nil {
			t.Errorf("write chunk 1: %v", err)
		}
		if hasFlush {
			fl.Flush()
		}
		<-release
		if _, err := io.WriteString(w, "chunk-two\n"); err != nil {
			t.Errorf("write chunk 2: %v", err)
		}
		if hasFlush {
			fl.Flush()
		}
	}))
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func TestGatewayClusterStreamsChunkedAcrossPods(t *testing.T) {
	podSecret := []byte("pod-secret-value")
	store := &fakeClusterStore{routes: map[string]int{"bob@hermex.test": 1}}
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()

	pod1 := newStreamPodServer(t, store, podSecret, release)
	store.servers = []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: pod1.URL, Enabled: true}}

	pod0Router := cluster.NewRouter(0, true, store, store, nil)
	pod0 := httptest.NewServer(WithClusterProxy(ClusterProxyConfig{Router: pod0Router, InternalSecret: podSecret}, http.NotFoundHandler()))
	defer pod0.Close()

	req, err := http.NewRequest(http.MethodGet, pod0.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("bob@hermex.test", "pw")
	resp, err := (&http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 2 * time.Second}}).Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer closeBody(t, resp)
	assertStreamChunks(t, resp.Body, unblock)
}

func assertStreamChunks(t *testing.T, body io.Reader, unblock func()) {
	t.Helper()
	rd := bufio.NewReader(body)
	first, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(first, "chunk-one") {
		t.Fatalf("first chunk = (%q, %v), want chunk-one", first, err)
	}
	unblock()
	second, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(second, "chunk-two") {
		t.Fatalf("second chunk = (%q, %v), want chunk-two", second, err)
	}
}

func TestGatewayClusterCrossUserSharedDAVImpersonationAndPublicFolders(t *testing.T) {
	podSecret := []byte("pod-secret-value")
	webSecret := []byte("web-secret-value")
	store := &fakeClusterStore{
		routes:  map[string]int{"alice@hermex.test": 0, "bob@hermex.test": 1},
		domains: map[string]int{"hermex.test": 1},
	}
	pod1 := httptest.NewServer(WithClusterProxy(ClusterProxyConfig{
		Router: cluster.NewRouter(1, false, store, store, nil), InternalSecret: podSecret, WebmailSecret: webSecret,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, "pod1:"+r.URL.Path+":"+string(bodyBytes)); err != nil {
			t.Fatal(err)
		}
	})))
	defer pod1.Close()
	store.servers = []directory.Server{
		{ID: 0, Name: "pod0", InternalHTTPURL: "http://127.0.0.1:0", Enabled: true},
		{ID: 1, Name: "pod1", InternalHTTPURL: pod1.URL, Enabled: true},
	}
	pod0 := startGatewayPod(t, 0, false, podSecret, webSecret, store, "pod0")
	aliceCookie := mintTestWebmailCookie(t, webSecret, "alice@hermex.test", time.Now().Add(time.Hour))

	assertGatewayReply(t, http.MethodGet, pod0.URL+"/api/v1/messages?owner=bob@hermex.test", "", aliceCookie, nil, "pod1:/api/v1/messages:")
	assertGatewayReply(t, http.MethodGet, pod0.URL+"/dav/calendars/bob@hermex.test/Calendar/", "", nil, func(req *http.Request) {
		req.SetBasicAuth("alice@hermex.test", "pw")
	}, "pod1:/dav/calendars/bob@hermex.test/Calendar/:")
	assertGatewayReply(t, http.MethodGet, pod0.URL+"/api/v1/public-folders", "", aliceCookie, nil, "pod1:/api/v1/public-folders:")

	soap := `<Envelope><Header><ExchangeImpersonation><ConnectingSID><PrimarySmtpAddress>bob@hermex.test</PrimarySmtpAddress></ConnectingSID></ExchangeImpersonation></Header><Body>PAYLOAD</Body></Envelope>`
	assertGatewayPostReply(t, pod0.URL+"/EWS/Exchange.asmx", soap, "pod1:/EWS/Exchange.asmx:"+soap)
}

func assertGatewayReply(t *testing.T, method, rawURL, body string, ck *http.Cookie, mod func(*http.Request), want string) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	if mod != nil {
		mod(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != want {
		t.Fatalf("%s = (%q, %v), want %q", rawURL, got, err, want)
	}
}

func assertGatewayPostReply(t *testing.T, rawURL, body, want string) {
	t.Helper()
	assertGatewayReply(t, http.MethodPost, rawURL, body, nil, func(req *http.Request) {
		req.SetBasicAuth("alice@hermex.test", "pw")
	}, want)
}

func TestGatewayRejectsLockedMailboxWith503(t *testing.T) {
	podSecret := []byte("gw-lock-secret")
	webSecret := []byte("gw-lock-web-secret")
	store := &fakeClusterStore{
		routes: map[string]int{"alice@hermex.test": 0},
		locked: map[string]bool{"alice@hermex.test": true},
	}
	pod0 := startGatewayPod(t, 0, false, podSecret, webSecret, store, "pod0")
	ck := mintTestWebmailCookie(t, webSecret, "alice@hermex.test", time.Now().Add(time.Hour))
	req, err := http.NewRequest(http.MethodGet, pod0.URL+"/api/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(ck)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header on locked mailbox 503 response")
	}
}

func TestGatewayReturns503WhenCircuitBreakerOpen(t *testing.T) {
	podSecret := []byte("gw-cb-secret")
	webSecret := []byte("gw-cb-web-secret")
	store := &fakeClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true}},
		routes:  map[string]int{"bob@hermex.test": 1},
	}
	router := cluster.NewRouter(0, false, store, store, nil)
	for i := 0; i < 3; i++ {
		router.RecordNodeFailure(1, "down")
	}
	h := WithClusterProxy(ClusterProxyConfig{
		Router: router, InternalSecret: podSecret, WebmailSecret: webSecret,
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(h)
	defer ts.Close()

	ck := mintTestWebmailCookie(t, webSecret, "bob@hermex.test", time.Now().Add(time.Hour))
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(ck)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("status=%d retry-after=%q, want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func TestIsSymmetricGlobalPathIncludesSCIM(t *testing.T) {
	if !isSymmetricGlobalPath("/scim/v2/users") || !isSymmetricGlobalPath("/scim/v2/groups") {
		t.Fatal("SCIM paths must be treated as symmetric global paths")
	}
}

func TestGatewayReadyzAndMaintenanceRedirect(t *testing.T) {
	podSecret := []byte("pod-secret-value")
	webSecret := []byte("web-secret-value")
	store := &fakeClusterStore{
		routes: map[string]int{"alice@hermex.test": 0, "maint@hermex.test": 0},
	}
	pod1 := startGatewayPod(t, 1, false, podSecret, webSecret, store, "pod1")
	store.servers = []directory.Server{
		{ID: 0, Name: "pod0", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true, IsDefault: true, DrainState: directory.PodDrainStateMaintenance},
		{ID: 1, Name: "pod1", InternalHTTPURL: pod1.URL, Enabled: true, DrainState: directory.PodDrainStateActive},
	}
	pod0 := startGatewayPod(t, 0, false, podSecret, webSecret, store, "pod0")

	rResp, err := http.Get(pod0.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, rResp)
	if rResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("pod0 /readyz in maintenance = %d, want 503", rResp.StatusCode)
	}
	// Symmetric global path on maintenance pod 0 forwards to active pod 1.
	assertPodRoute(t, pod0.URL+"/api/v1/branding", "", nil, "", "pod1")

	// User homed on maintenance pod 0 without failover gets 503 + Retry-After.
	ck := mintTestWebmailCookie(t, webSecret, "maint@hermex.test", time.Now().Add(time.Hour))
	req, err := http.NewRequest(http.MethodGet, pod0.URL+"/api/v1/mail", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(ck)
	mResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, mResp)
	if mResp.StatusCode != http.StatusServiceUnavailable || mResp.Header.Get("Retry-After") == "" {
		t.Fatalf("maint user status=%d retry-after=%q, want 503 with Retry-After", mResp.StatusCode, mResp.Header.Get("Retry-After"))
	}
}
