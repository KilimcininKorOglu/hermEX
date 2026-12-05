package admin

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/webauthn"
)

const adminChallengeTTL = 5 * time.Minute

type adminWebAuthnCredJSON struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	RPID           string   `json:"rpId"`
	Alg            int64    `json:"alg"`
	Transports     []string `json:"transports,omitempty"`
	BackupEligible bool     `json:"backupEligible"`
	BackupState    bool     `json:"backupState"`
	CreatedAt      int64    `json:"createdAt"`
	LastUsedAt     int64    `json:"lastUsedAt"`
}

// UserSecondFactorStatus summarizes an account's enrolled 2FA methods for
// administrators without exposing secrets or private keys.
type UserSecondFactorStatus struct {
	Email             string                  `json:"email"`
	TOTPEnabled       bool                    `json:"totpEnabled"`
	WebAuthnCount     int                     `json:"webauthnCount"`
	RecoveryRemaining int                     `json:"recoveryRemaining"`
	Credentials       []adminWebAuthnCredJSON `json:"credentials"`
}

func (s *Server) webauthnStore() (directory.WebAuthnStore, bool) {
	ws, ok := s.dir.(directory.WebAuthnStore)
	return ws, ok
}

func (s *Server) newAdminChallenge(ws directory.WebAuthnStore, r *http.Request, userID int64, purpose string) (directory.WebAuthnChallenge, error) {
	rp, err := webauthn.ResolveRP(r, r.TLS != nil, "hermEX Admin")
	if err != nil {
		return directory.WebAuthnChallenge{}, err
	}
	chalStr, err := webauthn.NewChallenge()
	if err != nil {
		return directory.WebAuthnChallenge{}, err
	}
	ch := directory.WebAuthnChallenge{
		ID:        newSessionID(),
		UserID:    userID,
		Purpose:   purpose,
		RPID:      rp.ID,
		Origin:    rp.Origin,
		Challenge: chalStr,
		ExpiresAt: time.Now().Add(adminChallengeTTL).Unix(),
	}
	if err := ws.CreateWebAuthnChallenge(ch); err != nil {
		return directory.WebAuthnChallenge{}, err
	}
	return ch, nil
}

func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, "") {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	ch, err := s.newAdminChallenge(ws, r, 0, "admin_login")
	if err != nil {
		http.Error(w, "invalid relying party host", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{
		"challengeId": ch.ID,
		"publicKey":   webauthn.BuildRequestOptions(ch.RPID, ch.Challenge, nil, true),
	})
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, "") {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	var req struct {
		ChallengeID string                     `json:"challengeId"`
		Credential  webauthn.AssertionResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	login, uid, roles, verified := s.verifyAdminPasskeyLogin(w, r, ws, addr, req.ChallengeID, req.Credential)
	if !verified {
		return
	}
	s.limiter.Succeed(addr, login)
	s.adoptSignInPrefs(r, login)
	session, csrf := s.issueSession(login, uid)
	setSessionCookies(w, session, csrf)
	writeJSON(w, map[string]any{"login": login, "roles": roles, "csrfToken": csrf})
}

func (s *Server) verifyAdminPasskeyLogin(w http.ResponseWriter, r *http.Request, ws directory.WebAuthnStore, addr, challengeID string, resp webauthn.AssertionResponse) (string, int64, []directory.AdminRole, bool) {
	ch, cred, owner, handle, ok := s.lookupAdminAssertion(w, ws, addr, "", challengeID, "admin_login", 0, resp.RawID)
	if !ok {
		return "", 0, nil, false
	}
	if !adminHandleMatches(resp.Response.UserHandle, handle) || !s.verifyAdminAssertion(ws, cred, resp, ch, true) {
		s.limiter.Fail(addr, owner)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return "", 0, nil, false
	}
	serve.SetUser(r, owner)
	_, mustChange, active, err := ws.ResolveActiveUserForPasskey(owner)
	if err != nil || !active || mustChange {
		s.limiter.Fail(addr, owner)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return "", 0, nil, false
	}
	uid, roles, adminOK, err := s.adminAuthority(owner)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return "", 0, nil, false
	}
	if !adminOK {
		s.limiter.Fail(addr, owner)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return "", 0, nil, false
	}
	return owner, uid, roles, true
}

func (s *Server) adminAuthority(login string) (int64, []directory.AdminRole, bool, error) {
	id, found, err := s.dir.UserID(login)
	if err != nil || !found {
		return 0, nil, false, err
	}
	perms, err := s.dir.EffectivePermissions(id)
	if err != nil {
		return 0, nil, false, err
	}
	if !slices.ContainsFunc(perms, isPanelPermission) {
		return 0, nil, false, nil
	}
	roles, err := s.dir.AdminRoles(id)
	if err != nil {
		return 0, nil, false, err
	}
	return id, roles, true, nil
}

func (s *Server) handleWebAuthn2FABegin(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.pendingClaims(r)
	if !ok {
		http.Error(w, "no pending session", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	creds, err := ws.ListWebAuthnCredentials(cl.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if len(creds) == 0 {
		http.Error(w, "no security keys enrolled", http.StatusConflict)
		return
	}
	ch, err := s.newAdminChallenge(ws, r, cl.UserID, "admin_2fa")
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	ids := make([][]byte, 0, len(creds))
	for _, c := range creds {
		ids = append(ids, c.CredentialID)
	}
	writeJSON(w, map[string]any{
		"challengeId": ch.ID,
		"publicKey":   webauthn.BuildRequestOptions(ch.RPID, ch.Challenge, ids, false),
	})
}

func (s *Server) handleWebAuthn2FAFinish(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.pendingClaims(r)
	if !ok {
		http.Error(w, "no pending session", http.StatusUnauthorized)
		return
	}
	serve.SetUser(r, cl.Login)
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, cl.Login) {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	var req struct {
		ChallengeID string                     `json:"challengeId"`
		Credential  webauthn.AssertionResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if !s.verifyAdminPending2FA(w, ws, addr, cl, req.ChallengeID, req.Credential) {
		return
	}
	s.limiter.Succeed(addr, cl.Login)
	session, csrf := s.issueSession(cl.Login, cl.UserID)
	setSessionCookies(w, session, csrf)
	writeJSON(w, map[string]any{"login": cl.Login, "csrfToken": csrf})
}

func (s *Server) verifyAdminPending2FA(w http.ResponseWriter, ws directory.WebAuthnStore, addr string, cl claims, challengeID string, resp webauthn.AssertionResponse) bool {
	ch, cred, owner, _, ok := s.lookupAdminAssertion(w, ws, addr, cl.Login, challengeID, "admin_2fa", cl.UserID, resp.RawID)
	if !ok {
		return false
	}
	if !strings.EqualFold(owner, cl.Login) || !s.verifyAdminAssertion(ws, cred, resp, ch, false) {
		s.limiter.Fail(addr, cl.Login)
		http.Error(w, "security key verification failed", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) lookupAdminAssertion(w http.ResponseWriter, ws directory.WebAuthnStore, addr, login, challengeID, purpose string, wantUID int64, rawIDB64 string) (directory.WebAuthnChallenge, directory.WebAuthnCredential, string, []byte, bool) {
	ch, found, err := ws.ConsumeWebAuthnChallenge(challengeID, purpose, time.Now().Unix())
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	if !found || (wantUID > 0 && ch.UserID != wantUID) {
		s.limiter.Fail(addr, login)
		http.Error(w, "invalid or expired challenge", http.StatusUnauthorized)
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	rawID, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(rawIDB64, "="))
	if err != nil || len(rawID) == 0 {
		s.limiter.Fail(addr, login)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	cred, owner, _, handle, credFound, err := ws.GetWebAuthnCredentialByID(rawID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	if !credFound {
		s.limiter.Fail(addr, login)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	return ch, cred, owner, handle, true
}

func adminHandleMatches(b64 string, want []byte) bool {
	if b64 == "" {
		return true
	}
	got, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(b64, "="))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Server) verifyAdminAssertion(ws directory.WebAuthnStore, cred directory.WebAuthnCredential, resp webauthn.AssertionResponse, ch directory.WebAuthnChallenge, requireUV bool) bool {
	stored := webauthn.StoredCredential{
		CredentialID: cred.CredentialID,
		PublicKey:    cred.PublicKey,
		Alg:          cred.Alg,
		SignCount:    cred.SignCount,
	}
	va, err := webauthn.VerifyAssertion(resp, stored, ch.Challenge, ch.RPID, ch.Origin, requireUV)
	if err != nil {
		return false
	}
	updated, err := ws.UpdateWebAuthnCredentialUsage(cred.ID, va.SignCount, va.BackupState, time.Now().Unix())
	return err == nil && updated
}

func (s *Server) buildUserSecondFactorStatus(email string) (UserSecondFactorStatus, error) {
	out := UserSecondFactorStatus{Email: email, Credentials: []adminWebAuthnCredJSON{}}
	creds, err := s.dir.ListWebAuthnCredentials(email)
	if err != nil {
		return out, err
	}
	for _, c := range creds {
		out.Credentials = append(out.Credentials, adminWebAuthnCredJSON{
			ID:             c.ID,
			Name:           c.Name,
			RPID:           c.RPID,
			Alg:            c.Alg,
			Transports:     c.Transports,
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
			CreatedAt:      c.CreatedAt,
			LastUsedAt:     c.LastUsedAt,
		})
	}
	out.WebAuthnCount = len(out.Credentials)
	if hasTOTP, _, sfErr := directory.SecondFactorKinds(s.dir, email); sfErr == nil {
		out.TOTPEnabled = hasTOTP
	}
	if sf, ok := s.dir.(directory.SecondFactorStore); ok {
		if n, rErr := sf.RecoveryCodesRemaining(email); rErr == nil {
			out.RecoveryRemaining = n
		}
	}
	return out, nil
}

func (s *Server) handleGetUserWebAuthn(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	st, err := s.buildUserSecondFactorStatus(u.Username)
	if err != nil {
		s.fail(w, "could not read user passkeys", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleDeleteUserWebAuthn(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid credential id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteWebAuthnCredential(u.Username, id)
	if err != nil {
		s.fail(w, "could not delete passkey", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "passkey not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "user.webauthn.delete", logging.Fields{
		"target": u.Username, "credential_id": id,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleClearUserSecondFactor(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if err := s.dir.ClearUserSecondFactor(u.Username); err != nil {
		s.fail(w, "could not clear user two-factor authentication", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "user.2fa.clear", logging.Fields{"target": u.Username})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) addUserWebAuthn(data map[string]any, email string) {
	st, err := s.buildUserSecondFactorStatus(email)
	if err != nil {
		data["WebAuthnError"] = s.notice("userWebAuthn.unread", err)
		return
	}
	data["WebAuthn"] = st
}

func (s *Server) handleUIUserDeleteWebAuthn(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	email := r.PathValue("email")
	id, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	u, found, err := s.dir.GetUser(email)
	if err != nil || idErr != nil {
		s.render(w, r, "user-webauthn", map[string]any{
			"Email": email, "CSRF": csrfCookieValue(r), "WebAuthnError": "userWebAuthn.deleteFailed",
		})
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if deleted, err := s.dir.DeleteWebAuthnCredential(u.Username, id); err != nil || !deleted {
		s.render(w, r, "user-webauthn", map[string]any{
			"Email": u.Username, "CSRF": csrfCookieValue(r), "WebAuthnError": "userWebAuthn.deleteFailed",
		})
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "user.webauthn.delete", logging.Fields{"target": u.Username, "credential_id": id})
	data := map[string]any{"Email": u.Username, "CSRF": csrfCookieValue(r)}
	s.addUserWebAuthn(data, u.Username)
	s.render(w, r, "user-webauthn", data)
}

func (s *Server) handleUIUserClearSecondFactor(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.render(w, r, "user-webauthn", map[string]any{
			"Email": email, "CSRF": csrfCookieValue(r), "WebAuthnError": s.notice("userWebAuthn.clearFailed", err),
		})
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if err := s.dir.ClearUserSecondFactor(u.Username); err != nil {
		s.render(w, r, "user-webauthn", map[string]any{
			"Email": u.Username, "CSRF": csrfCookieValue(r), "WebAuthnError": s.notice("userWebAuthn.clearFailed", err),
		})
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "user.2fa.clear", logging.Fields{"target": u.Username})
	data := map[string]any{"Email": u.Username, "CSRF": csrfCookieValue(r)}
	s.addUserWebAuthn(data, u.Username)
	s.render(w, r, "user-webauthn", data)
}
