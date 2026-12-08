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
	"time"

	"hermex/internal/directory"
	"hermex/internal/totp"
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
	totpOn     map[string]bool
	recovery   map[string][]string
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
		totpOn:     map[string]bool{},
		recovery:   map[string][]string{},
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

func (d *waAdminDir) EnsureRecoveryCodes(user string, hashes []string) (bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if len(d.recovery[u]) > 0 {
		return false, nil
	}
	d.recovery[u] = append([]string(nil), hashes...)
	return true, nil
}

func (d *waAdminDir) ReplaceRecoveryCodes(user string, hashes []string) error {
	u := strings.ToLower(strings.TrimSpace(user))
	d.recovery[u] = append([]string(nil), hashes...)
	return nil
}

func (d *waAdminDir) TOTPEnrollment(user string) (directory.TOTPEnrollment, bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if !d.totpOn[u] {
		return directory.TOTPEnrollment{}, false, nil
	}
	return directory.TOTPEnrollment{Secret: "JBSWY3DPEHPK3PXP", Enabled: true}, true, nil
}

func (d *waAdminDir) BeginTOTPEnrollment(string, string) error   { return nil }
func (d *waAdminDir) ActivateTOTP(string, int64, []string) error { return nil }
func (d *waAdminDir) DisableTOTP(user string) error {
	delete(d.totpOn, strings.ToLower(strings.TrimSpace(user)))
	return nil
}
func (d *waAdminDir) ConsumeTOTPStep(string, int64) (bool, error) { return false, nil }
func (d *waAdminDir) ConsumeRecoveryCode(user, code string) (bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	hashes := d.recovery[u]
	idx := totp.MatchRecoveryCode(hashes, code)
	if idx < 0 {
		return false, nil
	}
	d.recovery[u] = append(hashes[:idx], hashes[idx+1:]...)
	return true, nil
}
func (d *waAdminDir) RecoveryCodesRemaining(user string) (int, error) {
	return len(d.recovery[strings.ToLower(strings.TrimSpace(user))]), nil
}

func (d *waAdminDir) ClearUserSecondFactor(user string) error {
	uid, ok, err := d.UserID(user)
	if err != nil || !ok {
		return err
	}
	u := strings.ToLower(strings.TrimSpace(user))
	delete(d.totpOn, u)
	delete(d.recovery, u)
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

func buildAdminAttestation(t *testing.T, credID, handle []byte, rpID, origin, challenge string) (*ecdsa.PrivateKey, map[string]any) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err, "generate p256 key")
	pubRaw, err := priv.PublicKey.Bytes()
	mustNoErr(t, err, "public key bytes")
	cose, err := webauthn.EncodeCBOR(map[int64]any{
		1: 2, 3: webauthn.AlgES256, -1: 1, -2: pubRaw[1:33], -3: pubRaw[33:65],
	})
	mustNoErr(t, err, "encode cose")
	rpHash := sha256.Sum256([]byte(rpID))
	var ad []byte
	ad = append(ad, rpHash[:]...)
	ad = append(ad, 0x01|0x04|0x08|0x10|0x40)
	ad = binary.BigEndian.AppendUint32(ad, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(credID)))
	ad = append(ad, credID...)
	ad = append(ad, cose...)
	attObj, err := webauthn.EncodeCBOR(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": ad,
	})
	mustNoErr(t, err, "encode attestation object")
	cdJSON, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	mustNoErr(t, err, "marshal clientDataJSON")
	idB64 := base64.RawURLEncoding.EncodeToString(credID)
	att := map[string]any{
		"id":         idB64,
		"rawId":      idB64,
		"type":       "public-key",
		"transports": []string{"internal"},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"userHandle":        base64.RawURLEncoding.EncodeToString(handle),
		},
	}
	return priv, att
}

func loginHostAdmin(t *testing.T, ts *httptest.Server, host string) (string, string) {
	t.Helper()
	resp := postAdminHostJSON(t, ts, ts.Client(), "/admin/login", host, "", "", "",
		`{"login":"admin@hermex.test","password":"correct"}`)
	sess, csrf := cookiesFromResp(resp)
	wantBody(t, resp, http.StatusOK, "host admin login")
	return sess, csrf
}

func doAdminHostReq(t *testing.T, ts *httptest.Server, method, path, host, sess, csrfVal, csrfHdr, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	mustNoErr(t, err, "new request "+path)
	req.Host = host
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Content-Type", "application/json")
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrfVal != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrfVal})
	}
	if csrfHdr != "" {
		req.Header.Set(csrfHeader, csrfHdr)
	}
	resp, err := ts.Client().Do(req)
	mustNoErr(t, err, "do "+path)
	return resp
}

type regBeginPayload struct {
	ChallengeID string `json:"challengeId"`
	PublicKey   struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
}

func beginSelfEnrollment(t *testing.T, ts *httptest.Server, host, sess, csrf string) regBeginPayload {
	t.Helper()
	resp := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{"password":"correct"}`)
	raw := wantBody(t, resp, http.StatusOK, "self register begin")
	var out regBeginPayload
	mustNoErr(t, json.Unmarshal([]byte(raw), &out), "decode register begin")
	return out
}

func finishSelfEnrollment(t *testing.T, ts *httptest.Server, host, sess, csrf, challengeID, name string, att map[string]any) (int64, []string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"challengeId": challengeID,
		"name":        name,
		"credential":  att,
	})
	mustNoErr(t, err, "marshal register finish")
	resp := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/finish", host, sess, csrf, csrf, string(payload))
	raw := wantBody(t, resp, http.StatusOK, "self register finish")
	var out struct {
		Credential struct {
			ID   int64  `json:"id"`
			RPID string `json:"rpId"`
		} `json:"credential"`
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	mustNoErr(t, json.Unmarshal([]byte(raw), &out), "decode register finish")
	return out.Credential.ID, out.RecoveryCodes
}

func verifySelfEnrollHostileGuards(t *testing.T, ts *httptest.Server, host, sess, csrf string) {
	t.Helper()
	unauth := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, "", "", "", `{"password":"correct"}`)
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth register begin")
	noCSRF := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, "", `{"password":"correct"}`)
	wantStatus(t, noCSRF, http.StatusForbidden, "no csrf register begin")
	badPW := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{"password":"wrong"}`)
	wantStatus(t, badPW, http.StatusUnauthorized, "wrong pw register begin")
}

func verifyPendingSessionRejectedOnSelfRegister(t *testing.T, ts *httptest.Server, d *waAdminDir, host string) {
	t.Helper()
	d.totpOn["admin@hermex.test"] = true
	pendingResp := postAdminHostJSON(t, ts, ts.Client(), "/admin/login", host, "", "", "", `{"login":"admin@hermex.test","password":"correct"}`)
	pSess, pCSRF := cookiesFromResp(pendingResp)
	closeBody(t, pendingResp.Body)
	pBlock := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, pSess, pCSRF, pCSRF, `{"password":"correct"}`)
	wantStatus(t, pBlock, http.StatusForbidden, "pending 2fa cannot self-enroll")
	delete(d.totpOn, "admin@hermex.test")
}

func TestAdminSelfEnrollmentFullLifecycle(t *testing.T) {
	d := newWAAdminDir()
	// Non-system admin (read-only tier) must be allowed to enroll its own passkey.
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	ts := adminServer(t, d)
	host := "admin.other-domain.org"

	sess, csrf := loginHostAdmin(t, ts, host)
	verifySelfEnrollHostileGuards(t, ts, host, sess, csrf)
	verifyPendingSessionRejectedOnSelfRegister(t, ts, d, host)

	beg := beginSelfEnrollment(t, ts, host, sess, csrf)
	if beg.PublicKey.RP.ID != "other-domain.org" {
		t.Fatalf("rp.id = %q, want other-domain.org", beg.PublicKey.RP.ID)
	}
	handle := d.handles["admin@hermex.test"]
	priv, att := buildAdminAttestation(t, []byte("self-cred-1"), handle, beg.PublicKey.RP.ID, "https://"+host, beg.PublicKey.Challenge)
	credID, codes := finishSelfEnrollment(t, ts, host, sess, csrf, beg.ChallengeID, "Admin MacBook", att)
	if credID == 0 || len(codes) != totp.RecoveryCodeCount {
		t.Fatalf("expected enrolled cred and %d recovery codes, got id=%d codes=%d", totp.RecoveryCodeCount, credID, len(codes))
	}

	// Challenge replay must fail and not store a second credential.
	finPayload, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "name": "Replay", "credential": att})
	mustNoErr(t, err, "marshal replay")
	replayResp := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/finish", host, sess, csrf, csrf, string(finPayload))
	wantStatus(t, replayResp, http.StatusUnauthorized, "replay challenge rejected")
	if len(d.creds) != 1 {
		t.Fatalf("cred count after replay = %d, want 1", len(d.creds))
	}

	verifySelfListRenameRecoveryAndDelete(t, ts, d, host, sess, csrf, priv, handle, credID, codes[0])
}

func verifySelfListRenameRecoveryAndDelete(t *testing.T, ts *httptest.Server, d *waAdminDir, host, sess, csrf string, priv *ecdsa.PrivateKey, handle []byte, credID int64, firstCode string) {
	t.Helper()
	listRaw := wantBody(t, doAdminHostReq(t, ts, http.MethodGet, "/admin/webauthn/credentials", host, sess, "", "", ""), http.StatusOK, "list self credentials")
	if !strings.Contains(listRaw, `"currentRpId":"other-domain.org"`) || !strings.Contains(listRaw, `"matchesCurrentRp":true`) || !strings.Contains(listRaw, "Admin MacBook") {
		t.Fatalf("unexpected self webauthn list: %s", listRaw)
	}
	renResp := doAdminHostReq(t, ts, http.MethodPatch, "/admin/webauthn/credentials/1", host, sess, csrf, csrf, `{"name":"Renamed Admin Key"}`)
	wantStatus(t, renResp, http.StatusOK, "rename self credential")
	if d.creds[0].Name != "Renamed Admin Key" {
		t.Fatalf("cred name = %q, want Renamed Admin Key", d.creds[0].Name)
	}
	regenResp := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/recovery-codes", host, sess, csrf, csrf, `{"password":"correct"}`)
	regenRaw := wantBody(t, regenResp, http.StatusOK, "regenerate recovery codes")
	if strings.Contains(regenRaw, firstCode) || !strings.Contains(regenRaw, `"recoveryCodes"`) {
		t.Fatalf("expected replaced recovery codes, got %s", regenRaw)
	}
	if code := attemptAdminPasskey(t, ts, ts.Client(), priv, []byte("self-cred-1"), handle, host, true, 1); code != http.StatusOK {
		t.Fatalf("passwordless login after self-enroll = %d, want 200", code)
	}
	verifySelfDeleteWithStepUp(t, ts, d, host, sess, csrf, credID)
}

func verifySelfDeleteWithStepUp(t *testing.T, ts *httptest.Server, d *waAdminDir, host, sess, csrf string, credID int64) {
	t.Helper()
	badDel := doAdminHostReq(t, ts, http.MethodDelete, "/admin/webauthn/credentials/1", host, sess, csrf, csrf, `{"password":"wrong"}`)
	wantStatus(t, badDel, http.StatusUnauthorized, "delete wrong password refused")
	if len(d.creds) != 1 || credID == 0 {
		t.Fatalf("refused delete mutated store")
	}
	okDel := doAdminHostReq(t, ts, http.MethodDelete, "/admin/webauthn/credentials/1", host, sess, csrf, csrf, `{"password":"correct"}`)
	wantStatus(t, okDel, http.StatusOK, "delete self credential")
	if len(d.creds) != 0 {
		t.Fatalf("creds remaining after delete = %d, want 0", len(d.creds))
	}
}

func TestAdminSelfEnrollmentSSOBypass(t *testing.T) {
	d := newWAAdminDir()
	ts := adminServer(t, d)
	host := "admin.sso-domain.org"
	sess, csrf := loginHostAdmin(t, ts, host)
	emptyBlocked := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{}`)
	wantStatus(t, emptyBlocked, http.StatusUnauthorized, "empty password blocked without SSO bypass")

	// Enable SSO provider with DisablePasswordLogin and attach active admin SSO session.
	provID, err := d.CreateSSOProvider(directory.SSOProvider{
		Slug:                 "okta",
		Name:                 "Okta",
		ProviderType:         "oidc",
		Issuer:               "https://idp.example.com",
		Enabled:              true,
		AdminEnabled:         true,
		DisablePasswordLogin: true,
	})
	mustNoErr(t, err, "create sso provider")
	clParsed, err := verifyToken([]byte("test-secret"), sess)
	mustNoErr(t, err, "verify admin token")
	// Expired SSO session must fall back to requiring password.
	mustNoErr(t, d.SaveSSOSession(directory.SSOSession{
		SessionJTI: clParsed.Jti,
		ProviderID: provID,
		Target:     directory.SSOTargetAdmin,
		UserID:     7,
		UserEmail:  "admin@hermex.test",
		ExpiresAt:  time.Now().Add(-time.Minute).Unix(),
	}), "save expired sso session")
	expiredBlocked := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{}`)
	wantStatus(t, expiredBlocked, http.StatusUnauthorized, "expired SSO session rejected on empty password")

	// Webmail-target SSO session must not bypass Admin Panel step-up.
	mustNoErr(t, d.SaveSSOSession(directory.SSOSession{
		SessionJTI: clParsed.Jti,
		ProviderID: provID,
		Target:     directory.SSOTargetWebmail,
		UserID:     7,
		UserEmail:  "admin@hermex.test",
		ExpiresAt:  time.Now().Add(time.Hour).Unix(),
	}), "save webmail sso session")
	webmailBlocked := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{}`)
	wantStatus(t, webmailBlocked, http.StatusUnauthorized, "webmail SSO session rejected on admin step-up")

	// Valid active Admin SSO session + DisablePasswordLogin bypasses password step-up.
	mustNoErr(t, d.SaveSSOSession(directory.SSOSession{
		SessionJTI: clParsed.Jti,
		ProviderID: provID,
		Target:     directory.SSOTargetAdmin,
		UserID:     7,
		UserEmail:  "admin@hermex.test",
		ExpiresAt:  time.Now().Add(time.Hour).Unix(),
	}), "save admin sso session")

	begOK := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/register/begin", host, sess, csrf, csrf, `{}`)
	wantStatus(t, begOK, http.StatusOK, "SSO password-disabled admin allowed empty password step-up")
}

func TestAdminMultiRPIDIsolationAnd2FAFallback(t *testing.T) {
	d := newWAAdminDir()
	d.totpOn["admin@hermex.test"] = true
	_, err := d.CreateWebAuthnCredential("admin@hermex.test", directory.WebAuthnCredential{
		CredentialID: []byte("mail-domain-cred"),
		PublicKey:    []byte("unused"),
		Alg:          webauthn.AlgES256,
		Name:         "Mail Portal Passkey",
		RPID:         "example-a.com",
	})
	mustNoErr(t, err, "seed foreign rp credential")
	ts := adminServer(t, d)

	adminHost := "admin.example-b.org"
	pResp := postAdminHostJSON(t, ts, ts.Client(), "/admin/login", adminHost, "", "", "", `{"login":"admin@hermex.test","password":"correct"}`)
	pSess, pCSRF := cookiesFromResp(pResp)
	closeBody(t, pResp.Body)

	// Second-factor UI page must hide Passkey button and render other RP hint.
	sfHTML := wantBody(t, doAdminHostReq(t, ts, http.MethodGet, "/admin/ui/second-factor", adminHost, pSess, pCSRF, "", ""), http.StatusOK, "second factor page")
	if strings.Contains(sfHTML, "data-webauthn-2fa") {
		t.Fatalf("second-factor page exposed passkey button when no credential matches example-b.org")
	}
	if !strings.Contains(sfHTML, "example-b.org") {
		t.Fatalf("expected second-factor fallback hint mentioning example-b.org, got: %s", sfHTML)
	}

	// 2FA begin on example-b.org must return 409 rather than leaking example-a.com credential ID.
	twoFABeg := postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/2fa/begin", adminHost, pSess, pCSRF, pCSRF, `{}`)
	wantStatus(t, twoFABeg, http.StatusConflict, "2fa begin rejected when no cred matches current RP")

	// Clear pending 2FA via recovery code, then verify register/begin omits foreign RP credential.
	codes, hashes, err := totp.NewRecoveryCodes()
	mustNoErr(t, err, "new recovery codes")
	mustNoErr(t, d.ReplaceRecoveryCodes("admin@hermex.test", hashes), "seed recovery codes")
	sfResp := postAdminHostJSON(t, ts, ts.Client(), "/admin/2fa/verify", adminHost, pSess, pCSRF, pCSRF, `{"code":"`+codes[0]+`"}`)
	sess, csrf := cookiesFromResp(sfResp)
	wantBody(t, sfResp, http.StatusOK, "upgrade session with recovery code")
	regBeg := beginSelfEnrollment(t, ts, adminHost, sess, csrf)
	if len(regBeg.PublicKey.ExcludeCredentials) != 0 {
		t.Fatalf("excludeCredentials leaked foreign RP credential: %+v", regBeg.PublicKey.ExcludeCredentials)
	}

	// Enroll admin.example-b.org passkey; now 2fa/begin must include ONLY admin credential.
	_, att := buildAdminAttestation(t, []byte("admin-b-cred"), d.handles["admin@hermex.test"], regBeg.PublicKey.RP.ID, "https://"+adminHost, regBeg.PublicKey.Challenge)
	finishSelfEnrollment(t, ts, adminHost, sess, csrf, regBeg.ChallengeID, "Admin B Key", att)

	pResp2 := postAdminHostJSON(t, ts, ts.Client(), "/admin/login", adminHost, "", "", "", `{"login":"admin@hermex.test","password":"correct"}`)
	pSess2, pCSRF2 := cookiesFromResp(pResp2)
	closeBody(t, pResp2.Body)
	twoFABody := wantBody(t, postAdminHostJSON(t, ts, ts.Client(), "/admin/webauthn/2fa/begin", adminHost, pSess2, pCSRF2, pCSRF2, `{}`), http.StatusOK, "2fa begin after admin enrollment")
	wantB64 := base64.RawURLEncoding.EncodeToString([]byte("admin-b-cred"))
	foreignB64 := base64.RawURLEncoding.EncodeToString([]byte("mail-domain-cred"))
	if !strings.Contains(twoFABody, wantB64) || strings.Contains(twoFABody, foreignB64) {
		t.Fatalf("allowCredentials not scoped to example-b.org: %s", twoFABody)
	}
}

func TestAdminAccountPageRendersWebAuthnPanel(t *testing.T) {
	d := newWAAdminDir()
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	ts := adminServer(t, d)
	host := "admin.panel-test.org"
	sess, _ := loginHostAdmin(t, ts, host)

	pageHTML := wantBody(t, doAdminHostReq(t, ts, http.MethodGet, "/admin/ui/change-password", host, sess, "", "", ""), http.StatusOK, "account page")
	if !strings.Contains(pageHTML, "data-webauthn-account") || !strings.Contains(pageHTML, "panel-test.org") || !strings.Contains(pageHTML, "webauthn.js") {
		t.Fatalf("account page missing self-enrollment UI markers")
	}
	panelHTML := wantBody(t, doAdminHostReq(t, ts, http.MethodGet, "/admin/ui/account/webauthn/panel", host, sess, "", "", ""), http.StatusOK, "account webauthn panel")
	if !strings.Contains(panelHTML, "panel-test.org") {
		t.Fatalf("panel partial missing RP ID: %s", panelHTML)
	}
}
