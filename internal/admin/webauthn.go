package admin

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/serve"
	"hermex/internal/totp"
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

type selfWebAuthnCredJSON struct {
	ID               int64    `json:"id"`
	Name             string   `json:"name"`
	RPID             string   `json:"rpId"`
	MatchesCurrentRP bool     `json:"matchesCurrentRp"`
	Alg              int64    `json:"alg"`
	Transports       []string `json:"transports,omitempty"`
	BackupEligible   bool     `json:"backupEligible"`
	BackupState      bool     `json:"backupState"`
	CreatedAt        int64    `json:"createdAt"`
	LastUsedAt       int64    `json:"lastUsedAt"`
}

type selfWebAuthnStatus struct {
	Email                  string                 `json:"email"`
	CurrentRPID            string                 `json:"currentRpId"`
	TOTPEnabled            bool                   `json:"totpEnabled"`
	WebAuthnCount          int                    `json:"webauthnCount"`
	RecoveryRemaining      int                    `json:"recoveryRemaining"`
	PasswordStepUpRequired bool                   `json:"passwordStepUpRequired"`
	Credentials            []selfWebAuthnCredJSON `json:"credentials"`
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

func (s *Server) adminRP(r *http.Request) (webauthn.RPConfig, error) {
	return webauthn.ResolveRP(r, r.TLS != nil, "hermEX Admin")
}

func filterCredentialIDsForRP(creds []directory.WebAuthnCredential, rpID string) [][]byte {
	ids := make([][]byte, 0, len(creds))
	for _, c := range creds {
		if c.RPID == "" || strings.EqualFold(c.RPID, rpID) {
			ids = append(ids, c.CredentialID)
		}
	}
	return ids
}

func countCredentialsForRP(creds []directory.WebAuthnCredential, rpID string) (matching, other int) {
	for _, c := range creds {
		if c.RPID == "" || strings.EqualFold(c.RPID, rpID) {
			matching++
			continue
		}
		other++
	}
	return matching, other
}

func (s *Server) newAdminChallenge(ws directory.WebAuthnStore, r *http.Request, userID int64, purpose string) (directory.WebAuthnChallenge, error) {
	rp, err := s.adminRP(r)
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
	if caDec := directory.CheckConditionalAccess(s.dir, directory.ConditionalAccessInput{
		User: login, Protocol: "admin", AuthMethod: "passkey", ClientIP: addr,
	}); !caDec.Allowed {
		s.recordAdminLogin(r, login, "passkey", directory.LoginOutcomeFailure)
		http.Error(w, "access denied by conditional access policy", http.StatusForbidden)
		return
	}
	s.adoptSignInPrefs(r, login)
	session, csrf := s.issueSession(login, uid)
	setSessionCookies(w, session, csrf)
	s.recordAdminLogin(r, login, "passkey", directory.LoginOutcomeSuccess)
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
	rp, err := s.adminRP(r)
	if err != nil {
		http.Error(w, "invalid relying party host", http.StatusBadRequest)
		return
	}
	creds, err := ws.ListWebAuthnCredentials(cl.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	ids := filterCredentialIDsForRP(creds, rp.ID)
	if len(ids) == 0 {
		http.Error(w, "no security keys enrolled for this relying party", http.StatusConflict)
		return
	}
	ch, err := s.newAdminChallenge(ws, r, cl.UserID, "admin_2fa")
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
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
	if caDec := directory.CheckConditionalAccess(s.dir, directory.ConditionalAccessInput{
		User: cl.Login, Protocol: "admin", AuthMethod: "passkey", ClientIP: addr,
	}); !caDec.Allowed {
		s.recordAdminLogin(r, cl.Login, "passkey", directory.LoginOutcomeFailure)
		http.Error(w, "access denied by conditional access policy", http.StatusForbidden)
		return
	}
	session, csrf := s.issueSession(cl.Login, cl.UserID)
	setSessionCookies(w, session, csrf)
	s.recordAdminLogin(r, cl.Login, "passkey", directory.LoginOutcomeSuccess)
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
	if cred.RPID != "" && !strings.EqualFold(cred.RPID, ch.RPID) {
		return false
	}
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

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (s *Server) requiresPasswordStepUp(cl claims) bool {
	if cl.Jti == "" || s.dir == nil {
		return true
	}
	sess, found, err := s.dir.GetSSOSession(cl.Jti)
	if err != nil || !found || sess.Target != directory.SSOTargetAdmin {
		return true
	}
	if !strings.EqualFold(sess.UserEmail, cl.Login) || sess.ExpiresAt <= time.Now().Unix() {
		return true
	}
	disabled, err := s.dir.IsPasswordLoginDisabledForPortal(directory.SSOTargetAdmin, cl.Login)
	return err != nil || !disabled
}

func (s *Server) verifySelfStepUp(w http.ResponseWriter, r *http.Request, cl claims, password string) bool {
	if !s.requiresPasswordStepUp(cl) {
		return true
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, cl.Login) {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return false
	}
	if password == "" {
		s.limiter.Fail(addr, cl.Login)
		http.Error(w, "current password is required", http.StatusUnauthorized)
		return false
	}
	if _, ok := s.dir.Authenticate(cl.Login, password); !ok {
		s.limiter.Fail(addr, cl.Login)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return false
	}
	s.limiter.Succeed(addr, cl.Login)
	return true
}

func (s *Server) displayNameForAdmin(login string) string {
	props, err := s.dir.GetUserProperties(login)
	if err == nil {
		if dn := strings.TrimSpace(props[uint32(mapi.PrDisplayName)]); dn != "" {
			return dn
		}
	}
	return login
}

func toSelfCredJSON(c directory.WebAuthnCredential, currentRPID string) selfWebAuthnCredJSON {
	matches := currentRPID != "" && (c.RPID == "" || strings.EqualFold(c.RPID, currentRPID))
	return selfWebAuthnCredJSON{
		ID:               c.ID,
		Name:             c.Name,
		RPID:             c.RPID,
		MatchesCurrentRP: matches,
		Alg:              c.Alg,
		Transports:       c.Transports,
		BackupEligible:   c.BackupEligible,
		BackupState:      c.BackupState,
		CreatedAt:        c.CreatedAt,
		LastUsedAt:       c.LastUsedAt,
	}
}

func (s *Server) buildSelfWebAuthnStatus(r *http.Request, cl claims) (selfWebAuthnStatus, error) {
	currentRP := ""
	if rp, err := s.adminRP(r); err == nil {
		currentRP = rp.ID
	}
	base, err := s.buildUserSecondFactorStatus(cl.Login)
	if err != nil {
		return selfWebAuthnStatus{}, err
	}
	creds, err := s.dir.ListWebAuthnCredentials(cl.Login)
	if err != nil {
		return selfWebAuthnStatus{}, err
	}
	items := make([]selfWebAuthnCredJSON, 0, len(creds))
	for _, c := range creds {
		items = append(items, toSelfCredJSON(c, currentRP))
	}
	return selfWebAuthnStatus{
		Email:                  cl.Login,
		CurrentRPID:            currentRP,
		TOTPEnabled:            base.TOTPEnabled,
		WebAuthnCount:          len(items),
		RecoveryRemaining:      base.RecoveryRemaining,
		PasswordStepUpRequired: s.requiresPasswordStepUp(cl),
		Credentials:            items,
	}, nil
}

func (s *Server) handleSelfWebAuthnList(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	st, err := s.buildSelfWebAuthnStatus(r, cl)
	if err != nil {
		s.fail(w, "could not read passkeys", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if !s.verifySelfStepUp(w, r, cl, req.Password) {
		return
	}
	s.respondAdminRegistrationOptions(w, r, ws, cl)
}

func (s *Server) respondAdminRegistrationOptions(w http.ResponseWriter, r *http.Request, ws directory.WebAuthnStore, cl claims) {
	rp, err := s.adminRP(r)
	if err != nil {
		http.Error(w, "invalid relying party host", http.StatusBadRequest)
		return
	}
	handle, err := ws.GetOrCreateWebAuthnHandle(cl.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	existing, err := ws.ListWebAuthnCredentials(cl.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if len(existing) >= directory.MaxWebAuthnCredentials {
		http.Error(w, "maximum number of passkeys reached", http.StatusConflict)
		return
	}
	ch, err := s.newAdminChallenge(ws, r, cl.UserID, "admin_register")
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	excludes := filterCredentialIDsForRP(existing, ch.RPID)
	opts := webauthn.BuildCreationOptions(rp, handle, cl.Login, s.displayNameForAdmin(cl.Login), ch.Challenge, excludes)
	writeJSON(w, map[string]any{"challengeId": ch.ID, "publicKey": opts})
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		ChallengeID string                        `json:"challengeId"`
		Name        string                        `json:"name"`
		Credential  webauthn.RegistrationResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	ch, found, err := ws.ConsumeWebAuthnChallenge(req.ChallengeID, "admin_register", time.Now().Unix())
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found || ch.UserID != cl.UserID {
		http.Error(w, "invalid or expired challenge", http.StatusUnauthorized)
		return
	}
	s.storeAdminCredential(w, r, ws, cl, ch, req.Name, req.Credential)
}

func normalizeAdminPasskeyName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "Admin Passkey"
	}
	runes := []rune(trimmed)
	if len(runes) > 128 {
		return string(runes[:128])
	}
	return trimmed
}

func (s *Server) mintAdminRecoveryCodesIfNeeded(ws directory.WebAuthnStore, email string) []string {
	codes, hashes, err := totp.NewRecoveryCodes()
	if err != nil {
		return nil
	}
	created, err := ws.EnsureRecoveryCodes(email, hashes)
	if err != nil || !created {
		return nil
	}
	return codes
}

func (s *Server) storeAdminCredential(w http.ResponseWriter, r *http.Request, ws directory.WebAuthnStore, cl claims, ch directory.WebAuthnChallenge, name string, resp webauthn.RegistrationResponse) {
	vc, err := webauthn.VerifyRegistration(resp, ch.Challenge, ch.RPID, ch.Origin, false)
	if err != nil {
		http.Error(w, "passkey registration verification failed", http.StatusBadRequest)
		return
	}
	cred := directory.WebAuthnCredential{
		CredentialID:   vc.CredentialID,
		PublicKey:      vc.PublicKey,
		Alg:            vc.Alg,
		AAGUID:         vc.AAGUID[:],
		SignCount:      vc.SignCount,
		Name:           normalizeAdminPasskeyName(name),
		Transports:     vc.Transports,
		BackupEligible: vc.BackupEligible,
		BackupState:    vc.BackupState,
		RPID:           ch.RPID,
		CreatedAt:      time.Now().Unix(),
	}
	id, err := ws.CreateWebAuthnCredential(cl.Login, cred)
	if errors.Is(err, directory.ErrTooManyWebAuthnCredentials) || errors.Is(err, directory.ErrDuplicateWebAuthnCredential) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "could not store passkey", err, http.StatusInternalServerError)
		return
	}
	cred.ID = id
	s.auditSettingChangeReq(r, cl.Login, "auth.passkey_register", logging.Fields{
		"credential_id": id, "rp_id": ch.RPID, "name": cred.Name,
	})
	out := map[string]any{"credential": toSelfCredJSON(cred, ch.RPID)}
	if codes := s.mintAdminRecoveryCodesIfNeeded(ws, cl.Login); len(codes) > 0 {
		out["recoveryCodes"] = codes
	}
	writeJSON(w, out)
}

func (s *Server) handleSelfWebAuthnRename(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid credential id", http.StatusBadRequest)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > 128 {
		http.Error(w, "invalid passkey name", http.StatusBadRequest)
		return
	}
	updated, err := ws.RenameWebAuthnCredential(cl.Login, id, name)
	if err != nil {
		s.fail(w, "could not rename passkey", err, http.StatusInternalServerError)
		return
	}
	if !updated {
		http.Error(w, "passkey not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "auth.passkey_rename", logging.Fields{"credential_id": id, "name": name})
	writeJSON(w, map[string]bool{"renamed": true})
}

func (s *Server) handleSelfWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "webauthn unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid credential id", http.StatusBadRequest)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if !s.verifySelfStepUp(w, r, cl, req.Password) {
		return
	}
	deleted, err := ws.DeleteWebAuthnCredential(cl.Login, id)
	if err != nil {
		s.fail(w, "could not delete passkey", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "passkey not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "auth.passkey_delete", logging.Fields{"credential_id": id})
	writeJSON(w, map[string]bool{"deleted": true})
}

func (s *Server) handleSelfRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	ws, ok := s.webauthnStore()
	if !ok {
		http.Error(w, "recovery codes unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if !s.verifySelfStepUp(w, r, cl, req.Password) {
		return
	}
	hasTOTP, hasWebAuthn, err := directory.SecondFactorKinds(s.dir, cl.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !hasTOTP && !hasWebAuthn {
		http.Error(w, "two-factor authentication is not enabled", http.StatusConflict)
		return
	}
	codes, hashes, err := totp.NewRecoveryCodes()
	if err != nil || ws.ReplaceRecoveryCodes(cl.Login, hashes) != nil {
		s.fail(w, "could not replace recovery codes", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "auth.recovery_codes_regenerate", logging.Fields{"count": len(codes)})
	writeJSON(w, map[string]any{"recoveryCodes": codes})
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
