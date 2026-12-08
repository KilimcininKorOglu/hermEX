package webmailapi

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
	"hermex/internal/totp"
	"hermex/internal/webauthn"
)

type waAuth struct {
	*sfAuth
	nextCredID int64
	handles    map[string][]byte
	creds      []directory.WebAuthnCredential
	challenges map[string]directory.WebAuthnChallenge
	privs      map[string]directory.ServicePrivileges
	inactive   map[string]bool
	userIDs    map[string]int64
}

func newWAAuth(t *testing.T) *waAuth {
	t.Helper()
	return &waAuth{
		sfAuth: &sfAuth{
			accounts: directory.StaticAccounts{
				"alice@hermex.test": {Password: "pw", MailboxPath: freshMailbox(t)},
				"bob@hermex.test":   {Password: "pw2", MailboxPath: freshMailbox(t)},
			},
		},
		handles:    map[string][]byte{},
		challenges: map[string]directory.WebAuthnChallenge{},
		privs:      map[string]directory.ServicePrivileges{"alice@hermex.test": {Web: true}, "bob@hermex.test": {Web: true}},
		inactive:   map[string]bool{},
		userIDs:    map[string]int64{"alice@hermex.test": 1, "bob@hermex.test": 2},
	}
}

func (a *waAuth) UserID(login string) (int64, bool, error) {
	id, ok := a.userIDs[strings.ToLower(strings.TrimSpace(login))]
	return id, ok, nil
}

func (a *waAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	p, ok := a.privs[strings.ToLower(strings.TrimSpace(user))]
	return p, ok
}

func (a *waAuth) GetOrCreateWebAuthnHandle(user string) ([]byte, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if h, ok := a.handles[u]; ok {
		return h, nil
	}
	h, err := webauthn.NewUserHandle()
	if err != nil {
		return nil, err
	}
	a.handles[u] = h
	return h, nil
}

func (a *waAuth) CreateWebAuthnCredential(user string, cred directory.WebAuthnCredential) (int64, error) {
	uid, ok, err := a.UserID(user)
	if err != nil || !ok {
		return 0, directory.ErrTooManyWebAuthnCredentials
	}
	a.nextCredID++
	cred.ID = a.nextCredID
	cred.UserID = uid
	a.creds = append(a.creds, cred)
	return cred.ID, nil
}

func (a *waAuth) ListWebAuthnCredentials(user string) ([]directory.WebAuthnCredential, error) {
	uid, ok, err := a.UserID(user)
	if err != nil || !ok {
		return nil, err
	}
	var out []directory.WebAuthnCredential
	for _, c := range a.creds {
		if c.UserID == uid {
			out = append(out, c)
		}
	}
	return out, nil
}

func (a *waAuth) GetWebAuthnCredentialByID(credID []byte) (directory.WebAuthnCredential, string, int64, []byte, bool, error) {
	for _, c := range a.creds {
		if string(c.CredentialID) == string(credID) {
			for owner, uid := range a.userIDs {
				if uid == c.UserID {
					return c, owner, uid, a.handles[owner], true, nil
				}
			}
		}
	}
	return directory.WebAuthnCredential{}, "", 0, nil, false, nil
}

func (a *waAuth) UpdateWebAuthnCredentialUsage(id int64, newSignCount uint32, backupState bool, now int64) (bool, error) {
	for i := range a.creds {
		if a.creds[i].ID != id {
			continue
		}
		cur := a.creds[i].SignCount
		if (cur != 0 || newSignCount != 0) && newSignCount <= cur {
			return false, nil
		}
		a.creds[i].SignCount = newSignCount
		a.creds[i].BackupState = backupState
		a.creds[i].LastUsedAt = now
		return true, nil
	}
	return false, nil
}

func (a *waAuth) RenameWebAuthnCredential(user string, id int64, name string) (bool, error) {
	uid, ok, err := a.UserID(user)
	if err != nil || !ok {
		return false, err
	}
	for i := range a.creds {
		if a.creds[i].ID == id && a.creds[i].UserID == uid {
			a.creds[i].Name = name
			return true, nil
		}
	}
	return false, nil
}

func (a *waAuth) DeleteWebAuthnCredential(user string, id int64) (bool, error) {
	uid, ok, err := a.UserID(user)
	if err != nil || !ok {
		return false, err
	}
	for i := range a.creds {
		if a.creds[i].ID == id && a.creds[i].UserID == uid {
			a.creds = append(a.creds[:i], a.creds[i+1:]...)
			if len(a.creds) == 0 && !a.enabled {
				a.codes = nil
			}
			return true, nil
		}
	}
	return false, nil
}

func (a *waAuth) HasWebAuthnCredentials(user string) (bool, error) {
	list, err := a.ListWebAuthnCredentials(user)
	return len(list) > 0, err
}

func (a *waAuth) CreateWebAuthnChallenge(ch directory.WebAuthnChallenge) error {
	a.challenges[ch.ID] = ch
	return nil
}

func (a *waAuth) ConsumeWebAuthnChallenge(id, purpose string, now int64) (directory.WebAuthnChallenge, bool, error) {
	ch, ok := a.challenges[id]
	if !ok {
		return directory.WebAuthnChallenge{}, false, nil
	}
	delete(a.challenges, id)
	if ch.Purpose != purpose || ch.ExpiresAt < now {
		return directory.WebAuthnChallenge{}, false, nil
	}
	return ch, true, nil
}

func (a *waAuth) ResolveActiveUserForPasskey(user string) (string, bool, bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	if a.inactive[u] {
		return "", false, false, nil
	}
	acc, ok := a.accounts[u]
	if !ok {
		return "", false, false, nil
	}
	return acc.MailboxPath, false, true, nil
}

func (a *waAuth) EnsureRecoveryCodes(_ string, hashes []string) (bool, error) {
	if len(a.codes) > 0 {
		return false, nil
	}
	a.codes = hashes
	return true, nil
}

func (a *waAuth) ReplaceRecoveryCodes(_ string, hashes []string) error {
	a.codes = hashes
	return nil
}

func (a *waAuth) ClearUserSecondFactor(string) error {
	a.secret, a.enabled, a.codes, a.creds = "", false, nil, nil
	return nil
}

func TestWaAuthImplementsStore(t *testing.T) {
	var store directory.WebAuthnStore = newWAAuth(t)
	has, err := store.HasWebAuthnCredentials("alice@hermex.test")
	if err != nil || has {
		t.Fatalf("HasWebAuthnCredentials = (%v, %v), want (false, nil)", has, err)
	}
}

func waClient(auth *waAuth, host string) requestFunc {
	srv := NewServer(auth, auth.accounts, nil, "mail.hermex.test", []byte("wa-test-secret"), "", true)
	var jar []*http.Cookie
	return func(method, target, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Host = host
		req.TLS = &tls.ConnectionState{}
		for _, c := range jar {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if set := rec.Result().Cookies(); len(set) > 0 {
			jar = set
		}
		return rec
	}
}

type fakeAuthenticatorDevice struct {
	priv       *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	signCount  uint32
}

func newFakeDevice(t *testing.T, id string) *fakeAuthenticatorDevice {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeAuthenticatorDevice{priv: priv, credID: []byte(id)}
}

func (d *fakeAuthenticatorDevice) buildAttestation(t *testing.T, rpID, origin, challenge, userHandleB64 string) map[string]any {
	t.Helper()
	if userHandleB64 != "" {
		uh, err := base64.RawURLEncoding.DecodeString(userHandleB64)
		if err != nil {
			t.Fatal(err)
		}
		d.userHandle = uh
	}
	pubRaw, err := d.priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthn.EncodeCBOR(map[int64]any{
		1: 2, 3: webauthn.AlgES256, -1: 1, -2: pubRaw[1:33], -3: pubRaw[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	var ad []byte
	ad = append(ad, rpHash[:]...)
	ad = append(ad, 0x01|0x04|0x08|0x10|0x40)
	ad = binary.BigEndian.AppendUint32(ad, d.signCount)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(d.credID)))
	ad = append(ad, d.credID...)
	ad = append(ad, cose...)
	attObj, err := webauthn.EncodeCBOR(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": ad,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdJSON, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	if err != nil {
		t.Fatal(err)
	}
	idB64 := base64.RawURLEncoding.EncodeToString(d.credID)
	return map[string]any{
		"id":         idB64,
		"rawId":      idB64,
		"type":       "public-key",
		"transports": []string{"internal"},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	}
}

func (d *fakeAuthenticatorDevice) buildAssertion(t *testing.T, rpID, origin, challenge string, uv bool, nextCount uint32) map[string]any {
	t.Helper()
	d.signCount = nextCount
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01)
	if uv {
		flags |= 0x04
	}
	var ad []byte
	ad = append(ad, rpHash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, d.signCount)
	cdJSON, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdJSON)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	sum := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, d.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	idB64 := base64.RawURLEncoding.EncodeToString(d.credID)
	resp := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(d.userHandle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(d.userHandle)
	}
	return map[string]any{
		"id":       idB64,
		"rawId":    idB64,
		"type":     "public-key",
		"response": resp,
	}
}

func enrollWebAuthnAlice(t *testing.T, do requestFunc, dev *fakeAuthenticatorDevice) (int64, []string) {
	t.Helper()
	sfLogin(t, do)
	if rec := do(http.MethodPost, "/api/v1/account/webauthn/register/begin", `{"password":"wrong"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("begin wrong pw = %d, want 401", rec.Code)
	}
	rec := do(http.MethodPost, "/api/v1/account/webauthn/register/begin", `{"password":"pw"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("register begin = %d: %s", rec.Code, rec.Body.String())
	}
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &beg); err != nil {
		t.Fatal(err)
	}
	if beg.PublicKey.RP.ID != "hermex.test" {
		t.Fatalf("rpId = %q, want hermex.test", beg.PublicKey.RP.ID)
	}
	att := dev.buildAttestation(t, beg.PublicKey.RP.ID, "https://mail.hermex.test", beg.PublicKey.Challenge, beg.PublicKey.User.ID)
	finReq, err := json.Marshal(map[string]any{
		"challengeId": beg.ChallengeID,
		"name":        "MacBook Passkey",
		"credential":  att,
	})
	if err != nil {
		t.Fatal(err)
	}
	fin := do(http.MethodPost, "/api/v1/account/webauthn/register/finish", string(finReq))
	if fin.Code != http.StatusOK {
		t.Fatalf("register finish = %d: %s", fin.Code, fin.Body.String())
	}
	var out struct {
		Credential struct {
			ID int64 `json:"id"`
		} `json:"credential"`
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	if err := json.Unmarshal(fin.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Credential.ID == 0 || len(out.RecoveryCodes) != totp.RecoveryCodeCount {
		t.Fatalf("unexpected register output: %+v", out)
	}
	return out.Credential.ID, out.RecoveryCodes
}

func TestWebAuthnRegisterListRenameDeleteAndRecovery(t *testing.T) {
	auth := newWAAuth(t)
	do := waClient(auth, "mail.hermex.test")
	dev := newFakeDevice(t, "alice-key-1")
	credID, codes := enrollWebAuthnAlice(t, do, dev)

	listRec := do(http.MethodGet, "/api/v1/account/webauthn", "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "MacBook Passkey") {
		t.Fatalf("list = %d %s", listRec.Code, listRec.Body.String())
	}
	renRec := do(http.MethodPatch, "/api/v1/account/webauthn/1", `{"name":"Desk Key"}`)
	if renRec.Code != http.StatusOK {
		t.Fatalf("rename = %d %s", renRec.Code, renRec.Body.String())
	}
	regenRec := do(http.MethodPost, "/api/v1/account/2fa/recovery-codes", `{"password":"pw"}`)
	if regenRec.Code != http.StatusOK || strings.Contains(regenRec.Body.String(), codes[0]) {
		t.Fatalf("regen recovery = %d %s", regenRec.Code, regenRec.Body.String())
	}
	if credID == 0 {
		t.Fatal("credID zero")
	}
	if delBad := do(http.MethodDelete, "/api/v1/account/webauthn/1", `{"password":"wrong"}`); delBad.Code != http.StatusUnauthorized {
		t.Fatalf("delete bad pw = %d, want 401", delBad.Code)
	}
	if delOK := do(http.MethodDelete, "/api/v1/account/webauthn/1", `{"password":"pw"}`); delOK.Code != http.StatusOK {
		t.Fatalf("delete ok = %d %s", delOK.Code, delOK.Body.String())
	}
}

func verifyPending2FAFlags(t *testing.T, do requestFunc) {
	t.Helper()
	loginOut := sfLogin(t, do)
	if loginOut["secondFactorRequired"] != true || loginOut["hasWebauthn"] != true || loginOut["hasTotp"] != false {
		t.Fatalf("unexpected pending flags: %+v", loginOut)
	}
	if blocked := do(http.MethodGet, "/api/v1/folders", ""); blocked.Code != http.StatusForbidden {
		t.Fatalf("pending session accessed mailbox: %d", blocked.Code)
	}
}

func TestWebAuthn2FAAndPasswordlessLoginSecurity(t *testing.T) {
	auth := newWAAuth(t)
	setupClient := waClient(auth, "mail.hermex.test")
	dev := newFakeDevice(t, "alice-key-2")
	_, codes := enrollWebAuthnAlice(t, setupClient, dev)

	do := waClient(auth, "mail.hermex.test")
	verifyPending2FAFlags(t, do)
	begRec := do(http.MethodPost, "/api/v1/auth/webauthn/2fa/begin", "")
	if begRec.Code != http.StatusOK {
		t.Fatalf("2fa begin = %d %s", begRec.Code, begRec.Body.String())
	}
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begRec.Body.Bytes(), &beg); err != nil {
		t.Fatal(err)
	}
	ass := dev.buildAssertion(t, beg.PublicKey.RPID, "https://mail.hermex.test", beg.PublicKey.Challenge, false, 1)
	finReq, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "credential": ass})
	if err != nil {
		t.Fatal(err)
	}
	if finRec := do(http.MethodPost, "/api/v1/auth/webauthn/2fa/finish", string(finReq)); finRec.Code != http.StatusOK {
		t.Fatalf("2fa finish = %d %s", finRec.Code, finRec.Body.String())
	}
	if okRec := do(http.MethodGet, "/api/v1/account/webauthn", ""); okRec.Code != http.StatusOK {
		t.Fatalf("upgraded session failed: %d", okRec.Code)
	}

	recClient := waClient(auth, "mail.hermex.test")
	sfLogin(t, recClient)
	if rec := recClient(http.MethodPost, "/api/v1/auth/2fa/verify", `{"code":"`+codes[0]+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("recovery login with webauthn-only = %d %s", rec.Code, rec.Body.String())
	}

	verifyPasswordlessPasskeyLogin(t, auth, dev)
}

func doPasskeyLoginAttempt(t *testing.T, client requestFunc, dev *fakeAuthenticatorDevice, uv bool, nextCount uint32) int {
	t.Helper()
	begRec := client(http.MethodPost, "/api/v1/auth/webauthn/login/begin", "")
	if begRec.Code != http.StatusOK {
		t.Fatalf("login begin = %d %s", begRec.Code, begRec.Body.String())
	}
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begRec.Body.Bytes(), &beg); err != nil {
		t.Fatal(err)
	}
	ass := dev.buildAssertion(t, beg.PublicKey.RPID, "https://mail.hermex.test", beg.PublicKey.Challenge, uv, nextCount)
	body, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "credential": ass})
	if err != nil {
		t.Fatal(err)
	}
	return client(http.MethodPost, "/api/v1/auth/webauthn/login/finish", string(body)).Code
}

func verifyPasswordlessPasskeyLogin(t *testing.T, auth *waAuth, dev *fakeAuthenticatorDevice) {
	t.Helper()
	passClient := waClient(auth, "mail.hermex.test")
	if code := doPasskeyLoginAttempt(t, passClient, dev, false, 2); code != http.StatusUnauthorized {
		t.Fatalf("UV=0 passkey login = %d, want 401", code)
	}
	if code := doPasskeyLoginAttempt(t, passClient, dev, true, 3); code != http.StatusOK {
		t.Fatalf("UV=1 passkey login = %d, want 200", code)
	}
	if code := doPasskeyLoginAttempt(t, passClient, dev, true, 2); code != http.StatusUnauthorized {
		t.Fatalf("cloned signCount login = %d, want 401", code)
	}
	auth.privs["alice@hermex.test"] = directory.ServicePrivileges{Web: false}
	if code := doPasskeyLoginAttempt(t, waClient(auth, "mail.hermex.test"), dev, true, 4); code != http.StatusForbidden {
		t.Fatalf("Web=false passkey login = %d, want 403", code)
	}
}

func TestWebAuthnMultiRPIDScoping(t *testing.T) {
	auth := newWAAuth(t)
	if _, err := auth.CreateWebAuthnCredential("alice@hermex.test", directory.WebAuthnCredential{
		CredentialID: []byte("admin-only-cred"),
		PublicKey:    []byte("unused"),
		Alg:          webauthn.AlgES256,
		Name:         "Admin Portal Key",
		RPID:         "other-admin.org",
	}); err != nil {
		t.Fatal(err)
	}
	do := waClient(auth, "mail.hermex.test")
	loginOut := sfLogin(t, do)
	if loginOut["secondFactorRequired"] != true || loginOut["hasWebauthn"] != false || loginOut["otherRpWebauthn"] != true {
		t.Fatalf("expected hasWebauthn=false, otherRpWebauthn=true on mail.hermex.test login; got %+v", loginOut)
	}
	meRec := do(http.MethodGet, "/api/v1/auth/me", "")
	var meOut map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &meOut); err != nil {
		t.Fatal(err)
	}
	if meOut["has_webauthn"] != false || meOut["other_rp_webauthn"] != true {
		t.Fatalf("unexpected /auth/me pending RP flags: %+v", meOut)
	}
	if rec := do(http.MethodPost, "/api/v1/auth/webauthn/2fa/begin", ""); rec.Code != http.StatusConflict {
		t.Fatalf("2fa/begin without matching RP cred = %d, want 409", rec.Code)
	}
	verifyWebMailEnrollAlongsideForeignRP(t)
}

func verifyWebMailEnrollAlongsideForeignRP(t *testing.T) {
	t.Helper()
	auth := newWAAuth(t)
	if _, err := auth.CreateWebAuthnCredential("alice@hermex.test", directory.WebAuthnCredential{
		CredentialID: []byte("admin-only-cred"),
		PublicKey:    []byte("unused"),
		Alg:          webauthn.AlgES256,
		Name:         "Admin Portal Key",
		RPID:         "other-admin.org",
	}); err != nil {
		t.Fatal(err)
	}
	codes, hashes, err := totp.NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ReplaceRecoveryCodes("alice@hermex.test", hashes); err != nil {
		t.Fatal(err)
	}
	do := waClient(auth, "mail.hermex.test")
	sfLogin(t, do)
	if ver := do(http.MethodPost, "/api/v1/auth/2fa/verify", `{"code":"`+codes[0]+`"}`); ver.Code != http.StatusOK {
		t.Fatalf("recovery code 2fa verify = %d %s", ver.Code, ver.Body.String())
	}
	begRec := do(http.MethodPost, "/api/v1/account/webauthn/register/begin", `{"password":"pw"}`)
	if begRec.Code != http.StatusOK {
		t.Fatalf("register/begin = %d %s", begRec.Code, begRec.Body.String())
	}
	foreignB64 := base64.RawURLEncoding.EncodeToString([]byte("admin-only-cred"))
	if strings.Contains(begRec.Body.String(), foreignB64) {
		t.Fatalf("excludeCredentials leaked foreign RP credential: %s", begRec.Body.String())
	}
	enrollMatchingRPCredAndVerify2FA(t, auth, do, begRec.Body.Bytes(), foreignB64)
}

func enrollMatchingRPCredAndVerify2FA(t *testing.T, auth *waAuth, do requestFunc, begBody []byte, foreignB64 string) {
	t.Helper()
	dev := newFakeDevice(t, "webmail-cred-1")
	var beg struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(begBody, &beg); err != nil {
		t.Fatal(err)
	}
	att := dev.buildAttestation(t, beg.PublicKey.RP.ID, "https://mail.hermex.test", beg.PublicKey.Challenge, beg.PublicKey.User.ID)
	finReq, err := json.Marshal(map[string]any{"challengeId": beg.ChallengeID, "name": "Mail Key", "credential": att})
	if err != nil {
		t.Fatal(err)
	}
	if finRec := do(http.MethodPost, "/api/v1/account/webauthn/register/finish", string(finReq)); finRec.Code != http.StatusOK {
		t.Fatalf("register/finish = %d %s", finRec.Code, finRec.Body.String())
	}
	p2 := waClient(auth, "mail.hermex.test")
	p2Out := sfLogin(t, p2)
	if p2Out["hasWebauthn"] != true {
		t.Fatalf("expected hasWebauthn=true after matching RP enroll, got %+v", p2Out)
	}
	beg2FA := p2(http.MethodPost, "/api/v1/auth/webauthn/2fa/begin", "")
	wantB64 := base64.RawURLEncoding.EncodeToString([]byte("webmail-cred-1"))
	if beg2FA.Code != http.StatusOK || !strings.Contains(beg2FA.Body.String(), wantB64) || strings.Contains(beg2FA.Body.String(), foreignB64) {
		t.Fatalf("2fa/begin after enroll = %d %s", beg2FA.Code, beg2FA.Body.String())
	}
}
