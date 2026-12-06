package webmailapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/oauth2auth"
)

type oauthTestDir struct {
	*sfAuth
	userIDs  map[string]int64
	domains  map[string]directory.OAuthDomainBinding
	clients  map[string]directory.OAuthClient
	keys     map[string]directory.OAuthSigningKey
	codes    map[string]directory.OAuthAuthCode
	grants   []directory.OAuthGrant
	nextID   int64
	lastAuth directory.OAuthGrant
}

func newOAuthTestDir(t *testing.T) *oauthTestDir {
	t.Helper()
	return &oauthTestDir{
		sfAuth: &sfAuth{accounts: directory.StaticAccounts{
			"u@example.com":     {Password: "pw", MailboxPath: freshMailbox(t)},
			"other@example.com": {Password: "pw", MailboxPath: freshMailbox(t)},
		}},
		userIDs: map[string]int64{"u@example.com": 11, "other@example.com": 22},
		domains: map[string]directory.OAuthDomainBinding{},
		clients: map[string]directory.OAuthClient{
			"thunderbird": {
				ID: 1, ClientID: "thunderbird", Name: "Thunderbird",
				RedirectURIs: "http://localhost/cb", Scopes: "openid email profile offline_access imap",
				IsPublic: true, Enabled: true,
			},
		},
		keys:  map[string]directory.OAuthSigningKey{},
		codes: map[string]directory.OAuthAuthCode{},
	}
}

func (d *oauthTestDir) UserID(username string) (int64, bool, error) {
	id, ok := d.userIDs[strings.ToLower(strings.TrimSpace(username))]
	return id, ok, nil
}

func (d *oauthTestDir) UserEmailByID(uid int64) (string, bool, error) {
	for k, v := range d.userIDs {
		if v == uid {
			return k, true, nil
		}
	}
	return "", false, nil
}

func (d *oauthTestDir) ProvidersForUserDomain(string) ([]directory.OAuthProvider, bool, error) {
	return nil, true, nil
}

func (d *oauthTestDir) SaveOAuthSigningKey(k directory.OAuthSigningKey) error {
	d.keys[k.KID] = k
	return nil
}

func (d *oauthTestDir) ListOAuthSigningKeys() ([]directory.OAuthSigningKey, error) {
	out := make([]directory.OAuthSigningKey, 0, len(d.keys))
	for _, k := range d.keys {
		out = append(out, k)
	}
	return out, nil
}

func (d *oauthTestDir) GetOAuthClientByClientID(cid string) (directory.OAuthClient, bool, error) {
	c, ok := d.clients[cid]
	return c, ok, nil
}

func (d *oauthTestDir) StoreOAuthAuthCode(c directory.OAuthAuthCode) error {
	d.codes[c.CodeHash] = c
	return nil
}

func (d *oauthTestDir) ConsumeOAuthAuthCode(hash string, now int64) (directory.OAuthAuthCode, bool, error) {
	c, ok := d.codes[hash]
	if !ok || c.Used || c.ExpiresAt <= now {
		return directory.OAuthAuthCode{}, false, nil
	}
	c.Used = true
	d.codes[hash] = c
	return c, true, nil
}

func (d *oauthTestDir) CreateOAuthGrant(g directory.OAuthGrant) (int64, error) {
	d.nextID++
	g.ID = d.nextID
	if email, ok := d.UserEmailByIDNoErr(g.UserID); ok {
		g.UserEmail = email
	}
	d.grants = append(d.grants, g)
	d.lastAuth = g
	return g.ID, nil
}

func (d *oauthTestDir) UserEmailByIDNoErr(uid int64) (string, bool) {
	for k, v := range d.userIDs {
		if v == uid {
			return k, true
		}
	}
	return "", false
}

func (d *oauthTestDir) RotateOAuthGrant(oldHash, newHash, newJTI string, newExp, _ int64) (directory.OAuthGrant, bool, error) {
	for i := range d.grants {
		if d.grants[i].RefreshTokenHash == oldHash && !d.grants[i].Revoked {
			d.grants[i].RefreshTokenHash = newHash
			d.grants[i].TokenJTI = newJTI
			d.grants[i].ExpiresAt = newExp
			return d.grants[i], true, nil
		}
	}
	return directory.OAuthGrant{}, false, nil
}

func (d *oauthTestDir) IsOAuthJTIActive(jti string, now int64) (int64, bool, error) {
	for i := range d.grants {
		if d.grants[i].TokenJTI == jti && !d.grants[i].Revoked && d.grants[i].ExpiresAt > now {
			return d.grants[i].ID, true, nil
		}
	}
	return 0, false, nil
}

func (d *oauthTestDir) TouchOAuthGrant(int64, int64) {}

func (d *oauthTestDir) ListOAuthGrants(user string) ([]directory.OAuthGrant, error) {
	var out []directory.OAuthGrant
	for i := range d.grants {
		if strings.EqualFold(d.grants[i].UserEmail, user) && !d.grants[i].Revoked {
			out = append(out, d.grants[i])
		}
	}
	return out, nil
}

func (d *oauthTestDir) RevokeOAuthGrantByID(user string, id int64) (bool, error) {
	for i := range d.grants {
		if d.grants[i].ID == id && strings.EqualFold(d.grants[i].UserEmail, user) && !d.grants[i].Revoked {
			d.grants[i].Revoked = true
			d.grants[i].RefreshTokenHash = ""
			return true, nil
		}
	}
	return false, nil
}

func (d *oauthTestDir) RevokeOAuthGrantByToken(hashOrJTI string) (bool, error) {
	for i := range d.grants {
		g := d.grants[i]
		if !g.Revoked && (g.RefreshTokenHash == hashOrJTI || g.TokenJTI == hashOrJTI) {
			d.grants[i].Revoked = true
			d.grants[i].RefreshTokenHash = ""
			return true, nil
		}
	}
	return false, nil
}

func setupOAuthWebmail(t *testing.T) (*Server, *oauthTestDir, http.Handler) {
	t.Helper()
	dir := newOAuthTestDir(t)
	srv := NewServer(dir, dir.accounts, nil, "mail.oauth.test", []byte("secret-key-at-least-32-bytes-long!"), "", false)
	ver := oauth2auth.NewVerifier(dir, "mail.oauth.test", nil)
	oaSrv := oauth2auth.NewServer(dir, ver)
	srv.SetOAuthServer(oaSrv, ver)
	return srv, dir, srv.Handler()
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func signInCookieFor(t *testing.T, h http.Handler, email, password string) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s = %d: %s", email, rec.Code, rec.Body.String())
	}
	return rec.Result().Cookies()
}

func doWithCookies(h http.Handler, method, target, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWebmailOAuthDiscoveryJWKSAndAuthorizeRedirect(t *testing.T) {
	_, _, h := setupOAuthWebmail(t)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		rec := doWithCookies(h, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token_endpoint":"https://mail.oauth.test/oauth2/token"`) {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	jwksRec := doWithCookies(h, http.MethodGet, "/.well-known/jwks.json", "", nil)
	if jwksRec.Code != http.StatusOK || !strings.Contains(jwksRec.Body.String(), `"kty":"RSA"`) {
		t.Fatalf("JWKS = %d %s", jwksRec.Code, jwksRec.Body.String())
	}

	badRec := doWithCookies(h, http.MethodGet, "/oauth2/authorize?response_type=code&client_id=thunderbird&redirect_uri=http://localhost/cb", "", nil)
	if badRec.Code != http.StatusBadRequest || badRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing PKCE = %d Cache-Control=%q", badRec.Code, badRec.Header().Get("Cache-Control"))
	}

	chal := pkceS256Challenge("verifier-value-that-is-at-least-43-characters-long-12345")
	q := "response_type=code&client_id=thunderbird&redirect_uri=" + url.QueryEscape("http://localhost/cb") + "&scope=openid+email+offline_access&state=st1&code_challenge=" + chal + "&code_challenge_method=S256"
	okRec := doWithCookies(h, http.MethodGet, "/oauth2/authorize?"+q, "", nil)
	if okRec.Code != http.StatusFound || okRec.Header().Get("Location") != "/oauth/consent?"+q {
		t.Fatalf("authorize redirect = %d loc=%q", okRec.Code, okRec.Header().Get("Location"))
	}
}

func TestWebmailOAuthPKCEConsentTokenUserInfoAndRevoke(t *testing.T) {
	_, dir, h := setupOAuthWebmail(t)
	verifier := "verifier-value-that-is-at-least-43-characters-long-99999"
	rawQ := "response_type=code&client_id=thunderbird&redirect_uri=" + url.QueryEscape("http://localhost/cb") +
		"&scope=openid+email+offline_access&state=xyz&code_challenge=" + pkceS256Challenge(verifier) + "&code_challenge_method=S256"

	assertConsentGates(t, h, dir, rawQ)
	cookies := signInCookieFor(t, h, "u@example.com", "pw")
	code := driveConsentDenyAndApprove(t, h, rawQ, cookies)

	tokResp := exchangeWebmailOAuthCode(t, h, code, verifier)
	refreshed := refreshWebmailOAuthToken(t, h, tokResp.RefreshToken)
	verifyUserInfoAndGrants(t, h, refreshed.AccessToken, cookies)
	verifyRevokeStopsAccess(t, h, dir, refreshed.AccessToken)
}

func assertConsentGates(t *testing.T, h http.Handler, dir *oauthTestDir, rawQ string) {
	t.Helper()
	if rec := doWithCookies(h, http.MethodGet, "/api/v1/oauth/consent?"+rawQ, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth consent info = %d, want 401", rec.Code)
	}
	dir.enabled = true
	dir.secret = "JBSWY3DPEHPK3PXP"
	pending := signInCookieFor(t, h, "u@example.com", "pw")
	if rec := doWithCookies(h, http.MethodGet, "/api/v1/oauth/consent?"+rawQ, "", pending); rec.Code != http.StatusForbidden {
		t.Fatalf("pending 2FA consent info = %d, want 403", rec.Code)
	}
	dir.enabled = false
}

func driveConsentDenyAndApprove(t *testing.T, h http.Handler, rawQ string, cookies []*http.Cookie) string {
	t.Helper()
	denyBody, err := json.Marshal(map[string]string{"query": rawQ, "decision": "deny"})
	if err != nil {
		t.Fatal(err)
	}
	denyRec := doWithCookies(h, http.MethodPost, "/api/v1/oauth/consent", string(denyBody), cookies)
	if denyRec.Code != http.StatusOK || !strings.Contains(denyRec.Body.String(), "error=access_denied") {
		t.Fatalf("consent deny = %d %s", denyRec.Code, denyRec.Body.String())
	}

	appBody, err := json.Marshal(map[string]string{"query": rawQ, "decision": "approve"})
	if err != nil {
		t.Fatal(err)
	}
	appRec := doWithCookies(h, http.MethodPost, "/api/v1/oauth/consent", string(appBody), cookies)
	var appOut struct {
		RedirectURL string `json:"redirect_url"`
	}
	if appRec.Code != http.StatusOK || json.Unmarshal(appRec.Body.Bytes(), &appOut) != nil {
		t.Fatalf("consent approve = %d %s", appRec.Code, appRec.Body.String())
	}
	parsedRedir, err := url.Parse(appOut.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	code := parsedRedir.Query().Get("code")
	if code == "" || parsedRedir.Query().Get("state") != "xyz" {
		t.Fatalf("bad approve redirect %q", appOut.RedirectURL)
	}
	return code
}

func refreshWebmailOAuthToken(t *testing.T, h http.Handler, refreshTok string) oauth2auth.TokenResponse {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"thunderbird"},
		"refresh_token": {refreshTok},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out oauth2auth.TokenResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.AccessToken == "" {
		t.Fatalf("refresh = %d %s", rec.Code, rec.Body.String())
	}
	return out
}

func exchangeWebmailOAuthCode(t *testing.T, h http.Handler, code, verifier string) oauth2auth.TokenResponse {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"thunderbird"},
		"code":          {code},
		"redirect_uri":  {"http://localhost/cb"},
		"code_verifier": {verifier},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token exchange = %d Cache=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	var out oauth2auth.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.AccessToken == "" || out.RefreshToken == "" || out.IDToken == "" {
		t.Fatalf("token response parse err=%v out=%+v", err, out)
	}
	return out
}

func verifyUserInfoAndGrants(t *testing.T, h http.Handler, accessTok string, uCookies []*http.Cookie) {
	t.Helper()
	uiReq := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+accessTok)
	uiRec := httptest.NewRecorder()
	h.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), `"email":"u@example.com"`) {
		t.Fatalf("userinfo = %d %s", uiRec.Code, uiRec.Body.String())
	}

	otherCookies := signInCookieFor(t, h, "other@example.com", "pw")
	if rec := doWithCookies(h, http.MethodDelete, "/api/v1/account/oauth-grants/1", "", otherCookies); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-user grant delete = %d, want 404", rec.Code)
	}
	grantsRec := doWithCookies(h, http.MethodGet, "/api/v1/account/oauth-grants", "", uCookies)
	if grantsRec.Code != http.StatusOK || !strings.Contains(grantsRec.Body.String(), "Thunderbird") {
		t.Fatalf("account grants list = %d %s", grantsRec.Code, grantsRec.Body.String())
	}
}

func verifyRevokeStopsAccess(t *testing.T, h http.Handler, dir *oauthTestDir, accessTok string) {
	t.Helper()
	revForm := url.Values{"token": {accessTok}}.Encode()
	revReq := httptest.NewRequest(http.MethodPost, "/oauth2/revoke", strings.NewReader(revForm))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revRec := httptest.NewRecorder()
	h.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", revRec.Code)
	}
	if gid, active, jErr := dir.IsOAuthJTIActive(dir.lastAuth.TokenJTI, time.Now().Unix()); jErr != nil || active || gid != 0 {
		t.Fatalf("grant stayed active after /oauth2/revoke: gid=%d active=%v err=%v", gid, active, jErr)
	}

	uiPostReq := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
	uiPostReq.Header.Set("Authorization", "Bearer "+accessTok)
	uiPostRec := httptest.NewRecorder()
	h.ServeHTTP(uiPostRec, uiPostReq)
	if uiPostRec.Code != http.StatusUnauthorized || !strings.Contains(uiPostRec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("userinfo after revoke = %d hdr=%q", uiPostRec.Code, uiPostRec.Header().Get("WWW-Authenticate"))
	}
}
