package jmap

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type jmapFakeUser struct {
	pass string
	mbox string
	jmap bool
	siev bool
}

type jmapFakeDir struct {
	mu       sync.Mutex
	users    map[string]jmapFakeUser
	aliases  map[string][]string
	shared   map[string][]directory.SharedMailbox
	gal      []directory.GALEntry
	rooms    []directory.GALEntry
	jmapCfg  directory.JMAPSettings
	sieveCfg directory.SieveSettings
	subs     map[string]directory.JMAPPushSubscription
}

func newFakeJMAPDir(t *testing.T) (*jmapFakeDir, string, string) {
	t.Helper()
	aliceMbox := filepath.Join(t.TempDir(), "alice")
	bobMbox := filepath.Join(t.TempDir(), "bob")
	for _, p := range []string{aliceMbox, bobMbox} {
		st, err := objectstore.Open(p)
		if err != nil {
			t.Fatalf("open store %s: %v", p, err)
		}
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close store %s: %v", p, cerr)
		}
	}
	d := &jmapFakeDir{
		users: map[string]jmapFakeUser{
			"alice@test.example": {pass: "pw-alice", mbox: aliceMbox, jmap: true, siev: true},
			"bob@test.example":   {pass: "pw-bob", mbox: bobMbox, jmap: true, siev: true},
			"nojmap@test.example": {
				pass: "pw-nojmap", mbox: filepath.Join(t.TempDir(), "nojmap"), jmap: false, siev: false,
			},
		},
		aliases: map[string][]string{
			"alice@test.example": {"alice@test.example", "support@test.example"},
		},
		jmapCfg: directory.JMAPSettings{
			MaxRequestBytes:       2 << 20,
			MaxUploadBytes:        1 << 20,
			MaxConcurrentRequests: 4,
			MaxCallsInRequest:     8,
			MaxObjectsInGet:       200,
			MaxObjectsInSet:       200,
			PushEnabled:           true,
			WebSocketEnabled:      true,
			MaxSizeBlobSet:        50 << 20,
			MaxPushSubscriptions:  20,
		},
		sieveCfg: directory.SieveSettings{
			RuleMode:       directory.SieveRuleModeSieveFirst,
			MaxScriptBytes: 32768,
			MaxScripts:     10,
			MaxActions:     32,
			MaxRedirects:   4,
		},
		subs: map[string]directory.JMAPPushSubscription{},
	}
	return d, aliceMbox, bobMbox
}

func (d *jmapFakeDir) Authenticate(user, pass string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u, ok := d.users[strings.ToLower(user)]
	if !ok || u.pass != pass {
		return "", false
	}
	return u.mbox, true
}

func (d *jmapFakeDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u, ok := d.users[strings.ToLower(user)]
	if !ok {
		return directory.ServicePrivileges{}, false
	}
	return directory.ServicePrivileges{JMAP: u.jmap, Sieve: u.siev}, true
}

func (d *jmapFakeDir) Resolve(addr string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	low := strings.ToLower(addr)
	if u, ok := d.users[low]; ok {
		return u.mbox, true
	}
	if low == "support@test.example" {
		return d.users["alice@test.example"].mbox, true
	}
	return "", false
}

func (d *jmapFakeDir) Identities(user string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ids, ok := d.aliases[strings.ToLower(user)]; ok {
		return append([]string(nil), ids...), nil
	}
	return []string{strings.ToLower(user)}, nil
}

func extractJSONString(t *testing.T, body []byte, field string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	v, ok := m[field].(string)
	if !ok {
		t.Fatalf("field %q missing/non-string in %v", field, m)
	}
	return v
}

func (d *jmapFakeDir) GetJMAPSettings() (directory.JMAPSettings, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.jmapCfg, true, nil
}

func (d *jmapFakeDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sieveCfg, true, nil
}

func (d *jmapFakeDir) CreateJMAPPushSubscription(sub directory.JMAPPushSubscription) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subs[sub.Username+"|"+sub.ID] = sub
	return nil
}

func (d *jmapFakeDir) GetJMAPPushSubscription(user, id string) (directory.JMAPPushSubscription, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.subs[strings.ToLower(user)+"|"+id]
	return s, ok, nil
}

func (d *jmapFakeDir) ListJMAPPushSubscriptions(user string) ([]directory.JMAPPushSubscription, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	prefix := strings.ToLower(user) + "|"
	var out []directory.JMAPPushSubscription
	for k, v := range d.subs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (d *jmapFakeDir) VerifyJMAPPushSubscription(user, id, code string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := strings.ToLower(user) + "|" + id
	s, ok := d.subs[k]
	if !ok || s.VerificationCode != code {
		return false, nil
	}
	s.Verified = true
	d.subs[k] = s
	return true, nil
}

func (d *jmapFakeDir) UpdateJMAPPushSubscription(user, id string, expiresAt int64, types []string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := strings.ToLower(user) + "|" + id
	s, ok := d.subs[k]
	if !ok {
		return false, nil
	}
	s.Types = types
	s.ExpiresAt = expiresAt
	d.subs[k] = s
	return true, nil
}

func (d *jmapFakeDir) DeleteJMAPPushSubscription(user, id string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := strings.ToLower(user) + "|" + id
	_, ok := d.subs[k]
	delete(d.subs, k)
	return ok, nil
}

func (d *jmapFakeDir) ListActiveJMAPPushSubscriptions(nowUnix int64) ([]directory.JMAPPushSubscription, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []directory.JMAPPushSubscription
	for _, s := range d.subs {
		if s.Verified && (s.ExpiresAt == 0 || s.ExpiresAt > nowUnix) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *jmapFakeDir) DeleteExpiredJMAPPushSubscriptions(nowUnix int64) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var count int64
	for k, s := range d.subs {
		if s.ExpiresAt > 0 && s.ExpiresAt <= nowUnix {
			delete(d.subs, k)
			count++
		}
	}
	return count, nil
}

func (d *jmapFakeDir) ScopedMailboxes(caller string) ([]directory.SharedMailbox, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]directory.SharedMailbox(nil), d.shared[strings.ToLower(caller)]...), nil
}

func (d *jmapFakeDir) SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if caller == "" && query == "" && limit < 0 && hide == 0 {
		return nil, nil
	}
	return append([]directory.GALEntry(nil), d.gal...), nil
}

func (d *jmapFakeDir) ListRooms(caller string) ([]directory.GALEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if caller == "" {
		return nil, nil
	}
	return append([]directory.GALEntry(nil), d.rooms...), nil
}

func jmapDo(t *testing.T, srv *Server, method, target, user, pass string, body []byte, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func jmapCall(t *testing.T, srv *Server, user, pass string, calls [][]any) Response {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"using":       []string{CapCore, CapMail, CapSubmission, CapVacationResponse, CapSieve, CapQuota},
		"methodCalls": calls,
	})
	if err != nil {
		t.Fatalf("marshal jmap call: %v", err)
	}
	rr := jmapDo(t, srv, http.MethodPost, "/jmap/api", user, pass, payload, "application/json")
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /jmap/api status = %d body=%s", rr.Code, rr.Body.String())
	}
	var out Response
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JMAP response: %v body=%s", err, rr.Body.String())
	}
	return out
}

func TestJMAPWellKnownSessionAuthAndFailClosed(t *testing.T) {
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	if aliceMbox == "" || bobMbox == "" {
		t.Fatal("missing mailbox paths")
	}
	srv := NewServer(dir, dir, dir, "mail.test.example")
	srv.Limiter = authlimit.New(3, time.Minute, time.Minute)

	verifySessionRedirectsAndAuthRefusals(t, srv)
	okSess := jmapDo(t, srv, http.MethodGet, "/jmap/session", "alice@test.example", "pw-alice", nil, "")
	if okSess.Code != http.StatusOK {
		t.Fatalf("session status = %d body=%s", okSess.Code, okSess.Body.String())
	}
	var sess Session
	if err := json.Unmarshal(okSess.Body.Bytes(), &sess); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if sess.Username != "alice@test.example" || sess.PrimaryAccounts[CapMail] == "" || sess.APIURL != "/jmap/api" {
		t.Fatalf("unexpected session: %+v", sess)
	}
}

func verifySessionRedirectsAndAuthRefusals(t *testing.T, srv *Server) {
	t.Helper()
	wk := jmapDo(t, srv, http.MethodGet, "/.well-known/jmap", "", "", nil, "")
	if wk.Code != http.StatusTemporaryRedirect && wk.Code != http.StatusPermanentRedirect {
		t.Fatalf("well-known status = %d, want redirect", wk.Code)
	}
	if loc := wk.Header().Get("Location"); !strings.HasSuffix(loc, "/jmap/session") {
		t.Fatalf("well-known Location = %q", loc)
	}
	unauth := jmapDo(t, srv, http.MethodGet, "/jmap/session", "", "", nil, "")
	if unauth.Code != http.StatusUnauthorized || unauth.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauth session = %d hdr=%q", unauth.Code, unauth.Header().Get("WWW-Authenticate"))
	}
	revoked := jmapDo(t, srv, http.MethodGet, "/jmap/session", "nojmap@test.example", "pw-nojmap", nil, "")
	if revoked.Code != http.StatusForbidden {
		t.Fatalf("revoked JMAP user status = %d, want 403", revoked.Code)
	}
}

func TestJMAPCoreEchoResultRefBlobsSSEAndPushSSRF(t *testing.T) {
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	if aliceMbox == "" || bobMbox == "" {
		t.Fatal("missing mailbox paths")
	}
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")
	bobID := AccountIDFor("bob@test.example")

	// Core/echo + ResultReference across invocations.
	resp := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Core/echo", map[string]any{"hello": "world", "list": []map[string]any{{"id": "x1"}}}, "c0"},
		{"Core/echo", map[string]any{"#picked": map[string]any{"resultOf": "c0", "name": "Core/echo", "path": "/list/*/id"}}, "c1"},
	})
	if len(resp.MethodResponses) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resp.MethodResponses))
	}
	c1Args, ok := resp.MethodResponses[1][1].(map[string]any)
	if !ok {
		t.Fatalf("c1 args type %T", resp.MethodResponses[1][1])
	}
	picked, ok := c1Args["picked"].([]any)
	if !ok || len(picked) != 1 || picked[0] != "x1" {
		t.Fatalf("ResultReference resolved to %#v, want [x1]", c1Args["picked"])
	}

	verifyBlobUploadDownloadAndPush(t, srv, acctID, bobID)
}

func verifyBlobUploadDownloadAndPush(t *testing.T, srv *Server, acctID, bobID string) {
	t.Helper()
	blobID := verifyBlobUploadAndCrossDownload(t, srv, acctID, bobID)
	dl := jmapDo(t, srv, http.MethodGet, "/jmap/download/"+acctID+"/"+blobID+"/script.sieve", "alice@test.example", "pw-alice", nil, "")
	if dl.Code != http.StatusOK || dl.Body.String() != "require \"copy\";\n" {
		t.Fatalf("download status=%d body=%q", dl.Code, dl.Body.String())
	}

	// SSRF guard: PushSubscription/set MUST refuse http:// or loopback IP without persisting.
	pushResp := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"PushSubscription/set", map[string]any{
			"create": map[string]any{
				"p1": map[string]any{"deviceClientId": "dev1", "url": "http://127.0.0.1:9999/hook"},
			},
		}, "p0"},
	})
	setRes, ok := pushResp.MethodResponses[0][1].(map[string]any)
	if !ok {
		t.Fatalf("push res type %T", pushResp.MethodResponses[0][1])
	}
	if createdMap, ok := setRes["created"].(map[string]any); ok && createdMap["p1"] != nil {
		t.Fatalf("loopback push subscription was created: %v", setRes)
	}

	sse := jmapDo(t, srv, http.MethodGet, "/jmap/eventsource?types=*&closeafter=state&ping=0", "alice@test.example", "pw-alice", nil, "")
	if sse.Code != http.StatusOK || !strings.Contains(sse.Body.String(), "event: state") {
		sc := bufio.NewScanner(strings.NewReader(sse.Body.String()))
		sc.Scan()
		t.Fatalf("eventsource code=%d body=%q", sse.Code, sse.Body.String())
	}
}

func verifyBlobUploadAndCrossDownload(t *testing.T, srv *Server, acctID, bobID string) string {
	t.Helper()
	up := jmapDo(t, srv, http.MethodPost, "/jmap/upload/"+acctID, "alice@test.example", "pw-alice",
		[]byte("require \"copy\";\n"), "application/sieve")
	if up.Code != http.StatusCreated && up.Code != http.StatusOK {
		t.Fatalf("upload status = %d body=%s", up.Code, up.Body.String())
	}
	var upOut map[string]any
	if err := json.Unmarshal(up.Body.Bytes(), &upOut); err != nil {
		t.Fatal(err)
	}
	blobID, ok := upOut["blobId"].(string)
	if !ok || blobID == "" {
		t.Fatalf("missing blobId in %v", upOut)
	}
	crossDL := jmapDo(t, srv, http.MethodGet, "/jmap/download/"+acctID+"/"+blobID+"/script.sieve", "bob@test.example", "pw-bob", nil, "")
	if crossDL.Code == http.StatusOK {
		t.Fatalf("cross-account download succeeded as bob (%s)", bobID)
	}
	return blobID
}
