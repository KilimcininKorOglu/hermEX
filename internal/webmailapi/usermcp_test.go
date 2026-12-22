package webmailapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/oauth2auth"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type fakeUserMCPDir struct {
	mu       sync.Mutex
	settings directory.UserMCPSettings
	users    map[string]fakeUMCPUser
	tokens   map[string]directory.UserMCPTokenInfo
	nextTok  int64
	audits   []directory.AuditEvent
	shared   map[string][]directory.SharedMailbox
	keys     map[string]directory.OAuthSigningKey
	clients  map[string]directory.OAuthClient
	codes    map[string]directory.OAuthAuthCode
	grants   map[int64]directory.OAuthGrant
	nextGr   int64
}

type fakeUMCPUser struct {
	id         int64
	mailbox    string
	mustChange bool
	active     bool
}

func newFakeUserMCPDir(aliceBox, bobBox, teamBox string) *fakeUserMCPDir {
	return &fakeUserMCPDir{
		settings: directory.DefaultUserMCPSettings(),
		users: map[string]fakeUMCPUser{
			"alice@umcp.test": {id: 1, mailbox: aliceBox, active: true},
			"bob@umcp.test":   {id: 2, mailbox: bobBox, active: true},
			"team@umcp.test":  {id: 3, mailbox: teamBox, active: true},
		},
		tokens: make(map[string]directory.UserMCPTokenInfo),
		shared: map[string][]directory.SharedMailbox{
			"alice@umcp.test": {{Address: "team@umcp.test", StorePath: teamBox}},
		},
		keys:    make(map[string]directory.OAuthSigningKey),
		clients: make(map[string]directory.OAuthClient),
		codes:   make(map[string]directory.OAuthAuthCode),
		grants:  make(map[int64]directory.OAuthGrant),
	}
}

func (f *fakeUserMCPDir) Authenticate(user, _ string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[strings.ToLower(user)]
	return u.mailbox, ok && u.active
}

func (f *fakeUserMCPDir) Resolve(addr string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[strings.ToLower(addr)]
	return u.mailbox, ok
}

func (f *fakeUserMCPDir) SharedMailboxes(caller string) ([]directory.SharedMailbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]directory.SharedMailbox(nil), f.shared[strings.ToLower(caller)]...), nil
}

func (f *fakeUserMCPDir) GetUserMCPSettings() (directory.UserMCPSettings, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, true, nil
}

func (f *fakeUserMCPDir) CreateUserMCPToken(userID int64, name string, scopes []string, expiresAt int64) (string, directory.UserMCPTokenInfo, error) {
	norm, err := directory.ParseUserMCPScopes(scopes)
	if err != nil {
		return "", directory.UserMCPTokenInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextTok++
	raw := fmt.Sprintf("%ssecret_%d", directory.UserMCPTokenPrefix, f.nextTok)
	username := f.usernameLocked(userID)
	info := directory.UserMCPTokenInfo{
		ID: f.nextTok, UserID: userID, Username: username, Name: name,
		Prefix: raw[:14], Scopes: norm, CreatedAt: time.Now().Unix(), ExpiresAt: expiresAt,
	}
	f.tokens[raw] = info
	return raw, info, nil
}

func (f *fakeUserMCPDir) usernameLocked(uid int64) string {
	for k, v := range f.users {
		if v.id == uid {
			return k
		}
	}
	return ""
}

func (f *fakeUserMCPDir) ListUserMCPTokens(userID int64, all bool) ([]directory.UserMCPTokenInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []directory.UserMCPTokenInfo{}
	for _, info := range f.tokens {
		if all || info.UserID == userID {
			out = append(out, info)
		}
	}
	return out, nil
}

func (f *fakeUserMCPDir) DeleteUserMCPToken(id, ownerUserID int64, allowAny bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for raw, info := range f.tokens {
		if info.ID == id && (allowAny || info.UserID == ownerUserID) {
			delete(f.tokens, raw)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeUserMCPDir) AuthenticateUserMCPToken(rawToken string) (directory.UserMCPTokenAuth, bool, error) {
	if !strings.HasPrefix(rawToken, directory.UserMCPTokenPrefix) {
		return directory.UserMCPTokenAuth{}, false, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.tokens[rawToken]
	if !ok {
		return directory.UserMCPTokenAuth{}, false, nil
	}
	u := f.users[info.Username]
	if !u.active || u.mustChange || (info.ExpiresAt > 0 && time.Now().Unix() >= info.ExpiresAt) {
		return directory.UserMCPTokenAuth{}, false, nil
	}
	return directory.UserMCPTokenAuth{
		TokenID: info.ID, TokenName: info.Name, UserID: info.UserID,
		Username: info.Username, Mailbox: u.mailbox, Scopes: info.Scopes,
	}, true, nil
}

func (f *fakeUserMCPDir) LookupActiveUserMailboxForMCP(email string) (int64, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[strings.ToLower(email)]
	if !ok || !u.active || u.mustChange {
		return 0, "", false, nil
	}
	return u.id, u.mailbox, true, nil
}

func (f *fakeUserMCPDir) UserID(username string) (int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[strings.ToLower(username)]
	return u.id, ok, nil
}

func (f *fakeUserMCPDir) UserEmailByID(uid int64) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := f.usernameLocked(uid)
	return name, name != "", nil
}

func (f *fakeUserMCPDir) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ev.ID = int64(len(f.audits) + 1)
	ev.OccurredAt = time.Now().Unix()
	f.audits = append(f.audits, ev)
	return ev.ID, nil
}

func (f *fakeUserMCPDir) ListUserMCPAuditEvents(email string, limit int) ([]directory.AuditEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []directory.AuditEvent{}
	for i := len(f.audits) - 1; i >= 0 && len(out) < limit; i-- {
		if strings.EqualFold(f.audits[i].Actor, email) && f.audits[i].Source == directory.AuditSourceUserMCP {
			out = append(out, f.audits[i])
		}
	}
	return out, nil
}

func (f *fakeUserMCPDir) ListOAuthSigningKeys() ([]directory.OAuthSigningKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []directory.OAuthSigningKey{}
	for _, k := range f.keys {
		out = append(out, k)
	}
	return out, nil
}

func (f *fakeUserMCPDir) SaveOAuthSigningKey(k directory.OAuthSigningKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[k.KID] = k
	return nil
}

func (f *fakeUserMCPDir) ProvidersForUserDomain(_ string) ([]directory.OAuthProvider, bool, error) {
	return nil, true, nil
}

func (f *fakeUserMCPDir) IsOAuthJTIActive(jti string, now int64) (int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, g := range f.grants {
		if g.TokenJTI == jti && !g.Revoked && g.ExpiresAt > now {
			return id, true, nil
		}
	}
	return 0, false, nil
}

func (f *fakeUserMCPDir) TouchOAuthGrant(grantID, now int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g, ok := f.grants[grantID]; ok {
		g.LastUsedAt = now
		f.grants[grantID] = g
	}
}

func (f *fakeUserMCPDir) GetOAuthClientByClientID(cid string) (directory.OAuthClient, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[cid]
	return c, ok, nil
}

func (f *fakeUserMCPDir) StoreOAuthAuthCode(c directory.OAuthAuthCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[c.CodeHash] = c
	return nil
}

func (f *fakeUserMCPDir) ConsumeOAuthAuthCode(hash string, _ int64) (directory.OAuthAuthCode, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.codes[hash]
	if !ok || c.Used {
		return directory.OAuthAuthCode{}, false, nil
	}
	c.Used = true
	f.codes[hash] = c
	return c, true, nil
}

func (f *fakeUserMCPDir) CreateOAuthGrant(g directory.OAuthGrant) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextGr++
	g.ID = f.nextGr
	f.grants[g.ID] = g
	return g.ID, nil
}

func (f *fakeUserMCPDir) RotateOAuthGrant(_, _, _ string, _, _ int64) (directory.OAuthGrant, bool, error) {
	return directory.OAuthGrant{}, false, nil
}

func (f *fakeUserMCPDir) RevokeOAuthGrantByToken(_ string) (bool, error) {
	return false, nil
}

type umcpBearerRT struct {
	token string
	base  http.RoundTripper
}

func (rt umcpBearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if rt.token != "" {
		clone.Header.Set("Authorization", "Bearer "+rt.token)
	}
	return rt.base.RoundTrip(clone)
}

func setupUserMCPTestEnv(t *testing.T) (*Server, *fakeUserMCPDir, *httptest.Server, []byte, int64) {
	t.Helper()
	root := t.TempDir()
	aliceBox := filepath.Join(root, "alice")
	bobBox := filepath.Join(root, "bob")
	teamBox := filepath.Join(root, "team")
	seedInboxMessage(t, aliceBox, "Big Secret Body", "HEADER "+strings.Repeat("X", 8192))
	seedInboxMessage(t, teamBox, "Team Only", "team message")
	if st, err := objectstore.Open(bobBox); err != nil {
		t.Fatal(err)
	} else {
		closeStore(st)
	}

	dir := newFakeUserMCPDir(aliceBox, bobBox, teamBox)
	dir.settings.MaxBodyBytes = 4096
	secret := []byte("user-mcp-test-secret-bytes-123456")
	srv := NewServer(dir, dir, nil, "mail.umcp.test", secret, "", false)
	verifier := oauth2auth.NewVerifier(dir, "mail.umcp.test", nil)
	oauthSrv := oauth2auth.NewServer(dir, verifier)
	srv.SetOAuthServer(oauthSrv, verifier)

	pubSvc := publicfolder.New(fakePaths{root: root})
	pfID, pfUID := seedPublicFolder(t, pubSvc, "umcp.test", "Announcements", "alice@umcp.test")
	if pfUID == 0 {
		t.Fatal("seedPublicFolder returned zero UID")
	}
	srv.Pub = pubSvc

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, dir, ts, secret, pfID
}

func seedInboxMessage(t *testing.T, box, subject, body string) {
	t.Helper()
	st, err := objectstore.Open(box)
	if err != nil {
		t.Fatalf("open %s: %v", box, err)
	}
	raw := []byte("From: sender@umcp.test\r\nTo: alice@umcp.test\r\nSubject: " + subject + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body)
	if _, err := st.AppendMessage(mapi.PrivateFIDInbox, raw, time.Now(), 0); err != nil {
		closeStore(st)
		t.Fatalf("append msg: %v", err)
	}
	closeStore(st)
}

func connectUMCP(t *testing.T, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "umcp-test", Version: "1.0.0"}, nil)
	tr := &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		DisableStandaloneSSE: true,
		HTTPClient:           &http.Client{Transport: umcpBearerRT{token: token, base: http.DefaultTransport}},
	}
	sess, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatalf("connect /mcp/user: %v", err)
	}
	t.Cleanup(func() {
		if cErr := sess.Close(); cErr != nil {
			t.Logf("close session: %v", cErr)
		}
	})
	return sess
}

func callUMCPText(t *testing.T, sess *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", tool, err)
	}
	if len(res.Content) == 0 {
		return "", res.IsError
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		return "", res.IsError
	}
	return tc.Text, res.IsError
}

func TestUserMCPRFC9728AndTokenSeparation(t *testing.T) {
	srv, dir, ts, secret, pfID := setupUserMCPTestEnv(t)
	if pfID <= 0 {
		t.Fatal("expected public folder id")
	}
	assertRFC9728Metadata(t, ts.URL)
	assertUnauthorizedAndAdminRejected(t, ts.URL)
	assertAccountMCPTokenIDOR(t, srv, dir, secret)
}

func assertRFC9728Metadata(t *testing.T, baseURL string) {
	t.Helper()
	resp := doHTTPClose(t, http.MethodGet, baseURL+"/.well-known/oauth-protected-resource/mcp/user", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RFC 9728 status = %d", resp.StatusCode)
	}
	var meta map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["resource"] != "https://mail.umcp.test/mcp/user" {
		t.Fatalf("unexpected resource: %v", meta["resource"])
	}
}

func assertUnauthorizedAndAdminRejected(t *testing.T, baseURL string) {
	t.Helper()
	unauthResp := doHTTPClose(t, http.MethodPost, baseURL+"/mcp/user", "", `{}`)
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected 401 with resource_metadata, got %d %q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}
	adminResp := doHTTPClose(t, http.MethodPost, baseURL+"/mcp/user", "hxmcp_admin_secret_12345", `{}`)
	if adminResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin token accepted on /mcp/user: %d", adminResp.StatusCode)
	}
}

func doHTTPClose(t *testing.T, method, urlStr, bearer, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := resp.Body.Close(); cErr != nil {
			t.Logf("close resp: %v", cErr)
		}
	})
	return resp
}

func assertAccountMCPTokenIDOR(t *testing.T, srv *Server, dir *fakeUserMCPDir, secret []byte) {
	t.Helper()
	aliceTok, err := mintToken(secret, sessionClaims{Email: "alice@umcp.test", Mailbox: dir.users["alice@umcp.test"].mailbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	bobTok, err := mintToken(secret, sessionClaims{Email: "bob@umcp.test", Mailbox: dir.users["bob@umcp.test"].mailbox, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	// Minting mcp:mail.send while allow_send=false must fail with 403.
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/account/mcp/tokens", strings.NewReader(`{"name":"x","scopes":["mcp:mail.send"],"ttl_days":7}`))
	reqBad.AddCookie(&http.Cookie{Name: sessionCookie, Value: aliceTok})
	recBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("mint mcp:mail.send while disabled got %d: %s", recBad.Code, recBad.Body.String())
	}
	// Mint valid token as alice and confirm bob cannot revoke it.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/account/mcp/tokens", strings.NewReader(`{"name":"ok","scopes":["mcp:mail.read"],"ttl_days":7}`))
	reqOK.AddCookie(&http.Cookie{Name: sessionCookie, Value: aliceTok})
	recOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("mint valid token got %d: %s", recOK.Code, recOK.Body.String())
	}
	var created struct {
		Info directory.UserMCPTokenInfo `json:"info"`
	}
	if err := json.NewDecoder(recOK.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	reqBob := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/account/mcp/tokens/%d", created.Info.ID), nil)
	reqBob.AddCookie(&http.Cookie{Name: sessionCookie, Value: bobTok})
	recBob := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusNotFound {
		t.Fatalf("bob cross-user revoke got %d", recBob.Code)
	}
}

func TestUserMCPScopesTruncationSoftDeleteAndAudit(t *testing.T) {
	_, dir, ts, _, pfID := setupUserMCPTestEnv(t)
	raw, _, err := dir.CreateUserMCPToken(1, "Reader", []string{
		directory.UserMCPScopeMailRead,
		directory.UserMCPScopeMailDraft,
		directory.UserMCPScopeMailSend,
		directory.UserMCPScopeMailOrganize,
		directory.UserMCPScopePublicFolders,
	}, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	sess := connectUMCP(t, ts.URL+"/mcp/user", raw)
	listed, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool, len(listed.Tools))
	for _, tl := range listed.Tools {
		names[tl.Name] = true
	}
	if names["send_mail"] {
		t.Fatal("send_mail exposed while allow_send=false")
	}
	if names["list_shared_mailboxes"] {
		t.Fatal("list_shared_mailboxes exposed without mcp:shared scope")
	}

	assertMailTruncationDraftAndDelete(t, sess, dir, pfID, raw)
}

func assertMailTruncationDraftAndDelete(t *testing.T, sess *mcp.ClientSession, dir *fakeUserMCPDir, pfID int64, rawTok string) {
	t.Helper()
	msgID := firstInboxMessageID(t, sess)
	getTxt, isErr := callUMCPText(t, sess, "get_mail", map[string]any{"id": msgID})
	if isErr || !strings.Contains(getTxt, `"body_truncated":true`) {
		t.Fatalf("expected truncated body: err=%v len=%d", isErr, len(getTxt))
	}
	if _, badDraft := callUMCPText(t, sess, "draft_mail", map[string]any{
		"to": []string{"bob@umcp.test"}, "subject": "too big", "body": strings.Repeat("Z", 5000),
	}); !badDraft {
		t.Fatal("oversized draft_mail was not rejected")
	}
	assertSoftDeleteAndBoundaryChecks(t, sess, msgID, pfID)
	assertAuditSanitized(t, dir, rawTok)
}

func firstInboxMessageID(t *testing.T, sess *mcp.ClientSession) string {
	t.Helper()
	listTxt, isErr := callUMCPText(t, sess, "list_mail", map[string]any{"folder": "inbox"})
	if isErr || !strings.Contains(listTxt, "Big Secret Body") {
		t.Fatalf("list_mail failed: err=%v text=%s", isErr, listTxt)
	}
	var lm struct {
		Emails []struct {
			ID string `json:"id"`
		} `json:"emails"`
	}
	if err := json.Unmarshal([]byte(listTxt), &lm); err != nil || len(lm.Emails) == 0 {
		t.Fatalf("parse list_mail: %v", err)
	}
	return lm.Emails[0].ID
}

func assertSoftDeleteAndBoundaryChecks(t *testing.T, sess *mcp.ClientSession, msgID string, pfID int64) {
	t.Helper()
	if _, delErr := callUMCPText(t, sess, "delete_mail", map[string]any{"id": msgID}); delErr {
		t.Fatal("delete_mail soft-delete failed")
	}
	trashTxt, isErr := callUMCPText(t, sess, "list_mail", map[string]any{"folder": "trash"})
	if isErr || !strings.Contains(trashTxt, "Big Secret Body") {
		t.Fatalf("soft-deleted message missing from trash: %v %s", isErr, trashTxt)
	}
	pfTxt, pfErr := callUMCPText(t, sess, "list_public_messages", map[string]any{"fid": pfID})
	if pfErr || !strings.Contains(pfTxt, "subject") {
		t.Fatalf("list_public_messages failed: %v %s", pfErr, pfTxt)
	}
	if _, shErr := callUMCPText(t, sess, "list_mail", map[string]any{"folder": "inbox", "owner": "team@umcp.test"}); !shErr {
		t.Fatal("shared mailbox access allowed without mcp:shared")
	}
}

func assertAuditSanitized(t *testing.T, dir *fakeUserMCPDir, rawTok string) {
	t.Helper()
	dir.mu.Lock()
	defer dir.mu.Unlock()
	if len(dir.audits) == 0 {
		t.Fatal("no user_mcp audit events recorded")
	}
	for _, ev := range dir.audits {
		if ev.Source != directory.AuditSourceUserMCP || ev.Category != "user_mcp" {
			t.Fatalf("unexpected audit source/category: %s/%s", ev.Source, ev.Category)
		}
		if strings.Contains(ev.DetailsJSON, rawTok) || strings.Contains(ev.DetailsJSON, "XXXX") {
			t.Fatalf("sensitive data leaked in audit details: %s", ev.DetailsJSON)
		}
	}
}

func TestUserMCPOAuthKillSwitchAndRateLimit(t *testing.T) {
	srv, dir, ts, secret, pfID := setupUserMCPTestEnv(t)
	if len(secret) == 0 || pfID <= 0 {
		t.Fatal("unexpected zero env values")
	}
	dir.clients["ai-app"] = directory.OAuthClient{
		ClientID: "ai-app", Name: "AI", RedirectURIs: "http://localhost/cb",
		Scopes: "mail mcp:mail.read", IsPublic: true, Enabled: true,
	}
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"
	sum := sha256.Sum256([]byte(verifier))
	ch := base64.RawURLEncoding.EncodeToString(sum[:])

	mailCode, err := srv.oauthSrv.IssueAuthorizationCode(1, oauth2auth.AuthorizeRequest{
		Client: dir.clients["ai-app"], RedirectURI: "http://localhost/cb", Scopes: []string{"mail"},
		CodeChallenge: ch, CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	mailTok, err := srv.oauthSrv.ExchangeCode("ai-app", "", mailCode, "http://localhost/cb", verifier)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp/user", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+mailTok.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			t.Logf("close resp: %v", cErr)
		}
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("mail-only OAuth token accepted on /mcp/user: %d", resp.StatusCode)
	}

	assertKillSwitchAndRateLimit(t, srv, dir, ts)
}

func assertKillSwitchAndRateLimit(t *testing.T, srv *Server, dir *fakeUserMCPDir, ts *httptest.Server) {
	t.Helper()
	raw, _, err := dir.CreateUserMCPToken(1, "RL", []string{directory.UserMCPScopeMailRead}, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	resetUMCPSettingsCache(srv, dir, true, 1)
	doHTTPClose(t, http.MethodPost, ts.URL+"/mcp/user", raw, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	resp2 := doHTTPClose(t, http.MethodPost, ts.URL+"/mcp/user", raw, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second call within minute, got %d", resp2.StatusCode)
	}
	resetUMCPSettingsCache(srv, dir, false, 60)
	resp3 := doHTTPClose(t, http.MethodPost, ts.URL+"/mcp/user", raw, `{}`)
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when disabled, got %d", resp3.StatusCode)
	}
}

func resetUMCPSettingsCache(srv *Server, dir *fakeUserMCPDir, enabled bool, rate int) {
	dir.mu.Lock()
	dir.settings.Enabled = enabled
	dir.settings.RateLimitPerMin = rate
	dir.mu.Unlock()
	srv.userMCPMu.Lock()
	srv.userMCPCachedSet = false
	srv.userMCPMu.Unlock()
}
