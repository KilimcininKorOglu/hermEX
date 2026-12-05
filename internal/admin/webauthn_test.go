package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/webauthn"
)

type waAdminDir struct {
	*fakeDir
	handles    map[string][]byte
	creds      []directory.WebAuthnCredential
	nextCredID int64
	challenges map[string]directory.WebAuthnChallenge
	inactive   map[string]bool
	userIDs    map[string]int64
}

func newWAAdminDir() *waAdminDir {
	return &waAdminDir{
		fakeDir: &fakeDir{
			authOK: true, password: "correct", uid: 7,
			roles:      []directory.AdminRole{{Role: directory.AdminSystem}},
			perms:      []directory.Permission{{Name: directory.PermSystemAdmin}},
			userDetail: directory.UserDetail{ID: 7, Username: "admin@hermex.test", DomainID: 1, Maildir: "/mail/admin"},
		},
		handles:    map[string][]byte{"admin@hermex.test": []byte("admin-handle-7"), "user@hermex.test": []byte("user-handle-9")},
		challenges: map[string]directory.WebAuthnChallenge{},
		inactive:   map[string]bool{},
		userIDs:    map[string]int64{"admin@hermex.test": 7, "user@hermex.test": 9},
	}
}

func (d *waAdminDir) UserID(login string) (int64, bool, error) {
	id, ok := d.userIDs[strings.ToLower(strings.TrimSpace(login))]
	return id, ok, nil
}

func (d *waAdminDir) GetOrCreateWebAuthnHandle(user string) ([]byte, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if h, ok := d.handles[u]; ok {
		return h, nil
	}
	h, err := webauthn.NewUserHandle()
	if err != nil {
		return nil, err
	}
	d.handles[u] = h
	return h, nil
}

func (d *waAdminDir) CreateWebAuthnCredential(user string, cred directory.WebAuthnCredential) (int64, error) {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return 0, directory.ErrTooManyWebAuthnCredentials
	}
	d.nextCredID++
	cred.ID = d.nextCredID
	cred.UserID = uid
	d.creds = append(d.creds, cred)
	return cred.ID, nil
}

func (d *waAdminDir) ListWebAuthnCredentials(user string) ([]directory.WebAuthnCredential, error) {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return nil, err
	}
	var out []directory.WebAuthnCredential
	for _, c := range d.creds {
		if c.UserID == uid {
			out = append(out, c)
		}
	}
	return out, nil
}

func (d *waAdminDir) GetWebAuthnCredentialByID(credID []byte) (directory.WebAuthnCredential, string, int64, []byte, bool, error) {
	for _, c := range d.creds {
		if string(c.CredentialID) == string(credID) {
			for owner, uid := range d.userIDs {
				if uid == c.UserID {
					return c, owner, uid, d.handles[owner], true, nil
				}
			}
		}
	}
	return directory.WebAuthnCredential{}, "", 0, nil, false, nil
}

func (d *waAdminDir) UpdateWebAuthnCredentialUsage(id int64, newSignCount uint32, backupState bool, now int64) (bool, error) {
	for i := range d.creds {
		if d.creds[i].ID != id {
			continue
		}
		cur := d.creds[i].SignCount
		if (cur != 0 || newSignCount != 0) && newSignCount <= cur {
			return false, nil
		}
		d.creds[i].SignCount = newSignCount
		d.creds[i].BackupState = backupState
		d.creds[i].LastUsedAt = now
		return true, nil
	}
	return false, nil
}

func (d *waAdminDir) RenameWebAuthnCredential(user string, id int64, name string) (bool, error) {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return false, err
	}
	for i := range d.creds {
		if d.creds[i].ID == id && d.creds[i].UserID == uid {
			d.creds[i].Name = name
			return true, nil
		}
	}
	return false, nil
}

func (d *waAdminDir) DeleteWebAuthnCredential(user string, id int64) (bool, error) {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return false, err
	}
	for i := range d.creds {
		if d.creds[i].ID == id && d.creds[i].UserID == uid {
			d.creds = append(d.creds[:i], d.creds[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (d *waAdminDir) HasWebAuthnCredentials(user string) (bool, error) {
	list, err := d.ListWebAuthnCredentials(user)
	return len(list) > 0, err
}

func (d *waAdminDir) CreateWebAuthnChallenge(ch directory.WebAuthnChallenge) error {
	d.challenges[ch.ID] = ch
	return nil
}

func (d *waAdminDir) ConsumeWebAuthnChallenge(id, purpose string, now int64) (directory.WebAuthnChallenge, bool, error) {
	ch, ok := d.challenges[id]
	if !ok {
		return directory.WebAuthnChallenge{}, false, nil
	}
	delete(d.challenges, id)
	if ch.Purpose != purpose || ch.ExpiresAt < now {
		return directory.WebAuthnChallenge{}, false, nil
	}
	return ch, true, nil
}

func (d *waAdminDir) ResolveActiveUserForPasskey(user string) (string, bool, bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if d.inactive[u] {
		return "", false, false, nil
	}
	return "/mail/" + u, false, true, nil
}

func (d *waAdminDir) EnsureRecoveryCodes(string, []string) (bool, error) { return false, nil }
func (d *waAdminDir) ReplaceRecoveryCodes(string, []string) error        { return nil }
func (d *waAdminDir) ClearUserSecondFactor(user string) error {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return err
	}
	var kept []directory.WebAuthnCredential
	for _, c := range d.creds {
		if c.UserID != uid {
			kept = append(kept, c)
		}
	}
	d.creds = kept
	return nil
}

func seedEC256Cred(t *testing.T, d *waAdminDir, user, credIDStr string) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthn.EncodeCBOR(map[int64]any{
		1: 2, 3: webauthn.AlgES256, -1: 1, -2: pubRaw[1:33], -3: pubRaw[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateWebAuthnCredential(user, directory.WebAuthnCredential{
		CredentialID: []byte(credIDStr),
		PublicKey:    cose,
		Alg:          webauthn.AlgES256,
		Name:         "Admin Key",
		RPID:         "hermex.test",
	}); err != nil {
		t.Fatal(err)
	}
	return priv
}

func buildAdminAssertion(t *testing.T, priv *ecdsa.PrivateKey, credID, handle []byte, rpID, origin, challenge string, uv bool, signCount uint32) map[string]any {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01)
	if uv {
		flags |= 0x04
	}
	var ad []byte
	ad = append(ad, rpHash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, signCount)
	cdJSON, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdJSON)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	idB64 := base64.RawURLEncoding.EncodeToString(credID)
	resp := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(handle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(handle)
	}
	return map[string]any{"id": idB64, "rawId": idB64, "type": "public-key", "response": resp}
}

func postAdminHostJSON(t *testing.T, ts *httptest.Server, client *http.Client, path, host, session, csrfCookieVal, csrfHdr, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Content-Type", "application/json")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrfCookieVal != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrfCookieVal})
	}
	if csrfHdr != "" {
		req.Header.Set(csrfHeader, csrfHdr)
	}
	resp, err := client.Do(req)
	mustNoErr(t, err, "post "+path)
	return resp
}

func cookiesFromResp(resp *http.Response) (session, csrf string) {
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			session = c.Value
		}
		if c.Name == csrfCookie {
			csrf = c.Value
		}
	}
	return session, csrf
}

func TestAdminPasskeyLoginAndCrossSubdomainRP(t *testing.T) {
	d := newWAAdminDir()
	adminKey := seedEC256Cred(t, d, "admin@hermex.test", "adm-cred-1")
	nonAdminKey := seedEC256Cred(t, d, "user@hermex.test", "usr-cred-1")
	ts := adminServer(t, d)
	client := ts.Client()

	code := attemptAdminPasskey(t, ts, client, adminKey, []byte("adm-cred-1"), d.handles["admin@hermex.test"], "admin.hermex.test", false, 1)
	if code != http.StatusUnauthorized {
		t.Fatalf("UV=0 admin passkey login = %d, want 401", code)
	}
	code = attemptAdminPasskey(t, ts, client, nonAdminKey, []byte("usr-cred-1"), d.handles["user@hermex.test"], "admin.hermex.test", true, 1)
	if code != http.StatusUnauthorized {
		t.Fatalf("non-admin passkey login = %d, want 401", code)
	}
	code = attemptAdminPasskey(t, ts, client, adminKey, []byte("adm-cred-1"), d.handles["admin@hermex.test"], "admin.hermex.test", true, 2)
	if code != http.StatusOK {
		t.Fatalf("valid admin passkey login = %d, want 200", code)
	}
}

func attemptAdminPasskey(t *testing.T, ts *httptest.Server, client *http.Client, priv *ecdsa.PrivateKey, credID, handle []byte, host string, uv bool, count uint32) int {
	t.Helper()
	begResp := postAdminHostJSON(t, ts, client, "/admin/webauthn/login/begin", host, "", "", "", `{}`)
	body := wantBody(t, begResp, http.StatusOK, "admin webauthn login begin")
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	mustNoErr(t, json.Unmarshal([]byte(body), &beg), "decode begin")
	ass := buildAdminAssertion(t, priv, credID, handle, beg.PublicKey.RPID, "https://"+host, beg.PublicKey.Challenge, uv, count)
	finPayload, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "credential": ass})
	if err != nil {
		t.Fatal(err)
	}
	finResp := postAdminHostJSON(t, ts, client, "/admin/webauthn/login/finish", host, "", "", "", string(finPayload))
	closeBody(t, finResp.Body)
	return finResp.StatusCode
}

func TestAdminPending2FAWebAuthnAndUserMgmt(t *testing.T) {
	d := newWAAdminDir()
	adminKey := seedEC256Cred(t, d, "admin@hermex.test", "adm-cred-2")
	otherKey := seedEC256Cred(t, d, "user@hermex.test", "usr-cred-2")
	ts := adminServer(t, d)
	client := &http.Client{}

	loginResp, err := client.Post(ts.URL+"/admin/login", "application/json",
		strings.NewReader(`{"login":"admin@hermex.test","password":"correct"}`))
	mustNoErr(t, err, "api login")
	pendingSess, pendingCSRF := cookiesFromResp(loginResp)
	loginBody := wantBody(t, loginResp, http.StatusOK, "api login")
	var loginOut map[string]any
	mustNoErr(t, json.Unmarshal([]byte(loginBody), &loginOut), "decode login")
	if loginOut["secondFactorRequired"] != true || pendingSess == "" || pendingCSRF == "" {
		t.Fatalf("expected secondFactorRequired with cookies, got %+v", loginOut)
	}
	if noCSRF := postAdminHostJSON(t, ts, client, "/admin/webauthn/2fa/begin", "admin.hermex.test", pendingSess, pendingCSRF, "", `{}`); noCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("2fa begin without CSRF = %d, want 403", noCSRF.StatusCode)
	}
	verifyWrongKeyRejected(t, ts, client, otherKey, d.handles["user@hermex.test"], pendingSess, pendingCSRF)
	sess, csrf := completeAdmin2FAWebAuthn(t, ts, client, adminKey, d.handles["admin@hermex.test"], pendingSess, pendingCSRF)
	verifyAdminUserWebAuthnREST(t, ts, sess, csrf)
}

func verifyWrongKeyRejected(t *testing.T, ts *httptest.Server, client *http.Client, otherKey *ecdsa.PrivateKey, handle []byte, pendingSess, pendingCSRF string) {
	t.Helper()
	begOtherResp := postAdminHostJSON(t, ts, client, "/admin/webauthn/2fa/begin", "admin.hermex.test", pendingSess, pendingCSRF, pendingCSRF, `{}`)
	begOtherBody := wantBody(t, begOtherResp, http.StatusOK, "admin 2fa begin other")
	var begOther struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	mustNoErr(t, json.Unmarshal([]byte(begOtherBody), &begOther), "decode 2fa begin other")
	wrongAss := buildAdminAssertion(t, otherKey, []byte("usr-cred-2"), handle, begOther.PublicKey.RPID, "https://admin.hermex.test", begOther.PublicKey.Challenge, false, 1)
	wrongPayload, err := json.Marshal(map[string]any{"challengeId": begOther.ChallengeID, "credential": wrongAss})
	if err != nil {
		t.Fatal(err)
	}
	wrongFin := postAdminHostJSON(t, ts, client, "/admin/webauthn/2fa/finish", "admin.hermex.test", pendingSess, pendingCSRF, pendingCSRF, string(wrongPayload))
	wantStatus(t, wrongFin, http.StatusUnauthorized, "other user key rejected for 2fa")
}

func completeAdmin2FAWebAuthn(t *testing.T, ts *httptest.Server, client *http.Client, adminKey *ecdsa.PrivateKey, handle []byte, pendingSess, pendingCSRF string) (string, string) {
	t.Helper()
	begResp := postAdminHostJSON(t, ts, client, "/admin/webauthn/2fa/begin", "admin.hermex.test", pendingSess, pendingCSRF, pendingCSRF, `{}`)
	body := wantBody(t, begResp, http.StatusOK, "admin 2fa begin")
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	mustNoErr(t, json.Unmarshal([]byte(body), &beg), "decode 2fa begin")
	ass := buildAdminAssertion(t, adminKey, []byte("adm-cred-2"), handle, beg.PublicKey.RPID, "https://admin.hermex.test", beg.PublicKey.Challenge, false, 1)
	finPayload, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "credential": ass})
	if err != nil {
		t.Fatal(err)
	}
	finResp := postAdminHostJSON(t, ts, client, "/admin/webauthn/2fa/finish", "admin.hermex.test", pendingSess, pendingCSRF, pendingCSRF, string(finPayload))
	sess, newCSRF := cookiesFromResp(finResp)
	wantBody(t, finResp, http.StatusOK, "admin 2fa finish")
	return sess, newCSRF
}

func verifyAdminUserWebAuthnREST(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	getResp := authedGET(t, ts, "/admin/users/admin@hermex.test/webauthn", sess)
	getBody := wantBody(t, getResp, http.StatusOK, "get user webauthn")
	if !strings.Contains(getBody, "Admin Key") {
		t.Fatalf("unexpected webauthn list body: %s", getBody)
	}
	delResp := authedReq(t, ts, http.MethodDelete, "/admin/users/admin@hermex.test/webauthn/1", sess, csrf, "")
	wantStatus(t, delResp, http.StatusNoContent, "delete user webauthn")
	clrResp := authedReq(t, ts, http.MethodDelete, "/admin/users/admin@hermex.test/2fa", sess, csrf, "")
	wantStatus(t, clrResp, http.StatusNoContent, "clear user 2fa")
}
