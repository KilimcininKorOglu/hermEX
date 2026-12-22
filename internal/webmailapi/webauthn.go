package webmailapi

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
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

const webauthnChallengeTTL = 5 * time.Minute

type webauthnCredJSON struct {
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

func toWebAuthnCredJSON(c directory.WebAuthnCredential) webauthnCredJSON {
	return webauthnCredJSON{
		ID:             c.ID,
		Name:           c.Name,
		RPID:           c.RPID,
		Alg:            c.Alg,
		Transports:     c.Transports,
		BackupEligible: c.BackupEligible,
		BackupState:    c.BackupState,
		CreatedAt:      c.CreatedAt,
		LastUsedAt:     c.LastUsedAt,
	}
}

func (s *Server) webauthnStore() (directory.WebAuthnStore, bool) {
	st, ok := s.auth.(directory.WebAuthnStore)
	return st, ok
}

func (s *Server) userIDForWebAuthn(email string) int64 {
	type idLookup interface {
		UserID(login string) (int64, bool, error)
	}
	if lu, ok := s.auth.(idLookup); ok {
		id, found, err := lu.UserID(email)
		if err == nil && found {
			return id
		}
	}
	return 0
}

func (s *Server) webauthnRP(r *http.Request) (webauthn.RPConfig, error) {
	rpName := "hermEX"
	if store, ok := s.auth.(brandingStore); ok {
		if b, has := resolveDomainBranding(store, strings.ToLower(strings.TrimSpace(r.Host))); has && b.AppName != "" {
			rpName = b.AppName
		}
	}
	return webauthn.ResolveRP(r, s.secure, rpName)
}

func (s *Server) displayNameFor(email string) string {
	type propReader interface {
		GetUserProperties(string) (map[uint32]string, error)
	}
	if pr, ok := s.auth.(propReader); ok {
		if props, err := pr.GetUserProperties(email); err == nil {
			if dn := strings.TrimSpace(props[uint32(mapi.PrDisplayName)]); dn != "" {
				return dn
			}
		}
	}
	return email
}

func (s *Server) verifyAccountPassword(w http.ResponseWriter, r *http.Request, email, password string) bool {
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, email) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return false
	}
	if _, ok := s.auth.Authenticate(email, password); !ok {
		s.limiter.Fail(addr, email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return false
	}
	s.limiter.Succeed(addr, email)
	return true
}

func (s *Server) newAndStoreChallenge(ws directory.WebAuthnStore, r *http.Request, userID int64, purpose string) (directory.WebAuthnChallenge, bool, error) {
	rp, err := s.webauthnRP(r)
	if err != nil {
		return directory.WebAuthnChallenge{}, false, err
	}
	chalStr, err := webauthn.NewChallenge()
	if err != nil {
		return directory.WebAuthnChallenge{}, false, err
	}
	id, err := newJTI()
	if err != nil {
		return directory.WebAuthnChallenge{}, false, err
	}
	ch := directory.WebAuthnChallenge{
		ID:        id,
		UserID:    userID,
		Purpose:   purpose,
		RPID:      rp.ID,
		Origin:    rp.Origin,
		Challenge: chalStr,
		ExpiresAt: time.Now().Add(webauthnChallengeTTL).Unix(),
	}
	if err := ws.CreateWebAuthnChallenge(ch); err != nil {
		return directory.WebAuthnChallenge{}, false, err
	}
	return ch, true, nil
}

func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, "") {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}
	ch, created, err := s.newAndStoreChallenge(ws, r, 0, "webmail_login")
	if err != nil || !created {
		if errors.Is(err, webauthn.ErrInvalidRP) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relying party host"})
			return
		}
		logError("webauthn-login-begin", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	opts := webauthn.BuildRequestOptions(ch.RPID, ch.Challenge, nil, true)
	writeJSON(w, http.StatusOK, map[string]any{"challengeId": ch.ID, "publicKey": opts})
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, "") {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}
	var req struct {
		ChallengeID string                     `json:"challengeId"`
		Credential  webauthn.AssertionResponse `json:"credential"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	owner, mbox, ok := s.verifyPasskeyLogin(w, r, ws, addr, req.ChallengeID, req.Credential)
	if !ok {
		return
	}
	if !s.webLoginAllowed(owner) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "webmail access is disabled for this account"})
		return
	}
	if caDec := directory.CheckConditionalAccess(s.auth, directory.ConditionalAccessInput{
		User: owner, Protocol: "webmail", AuthMethod: "passkey", ClientIP: addr,
	}); !caDec.Allowed {
		s.recordWebmailLogin(r, owner, "passkey", directory.LoginOutcomeFailure)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied by conditional access policy", "reason": caDec.Reason})
		return
	}
	s.limiter.Succeed(addr, owner)
	s.issueSessionMethod(w, r, owner, mbox, "passkey")
}

func (s *Server) lookupAssertionTarget(w http.ResponseWriter, ws directory.WebAuthnStore, addr, errTag, email, challengeID, purpose string, wantUID int64, rawIDB64 string) (directory.WebAuthnChallenge, directory.WebAuthnCredential, string, []byte, bool) {
	ch, found, err := ws.ConsumeWebAuthnChallenge(challengeID, purpose, time.Now().Unix())
	if err != nil {
		logError(errTag+"-consume", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	if !found || (wantUID > 0 && ch.UserID != wantUID) {
		s.limiter.Fail(addr, email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired challenge"})
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	rawID, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(rawIDB64, "="))
	if err != nil || len(rawID) == 0 {
		s.limiter.Fail(addr, email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credential"})
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	cred, owner, _, handle, credFound, err := ws.GetWebAuthnCredentialByID(rawID)
	if err != nil {
		logError(errTag+"-lookup", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	if !credFound {
		s.limiter.Fail(addr, email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credential"})
		return directory.WebAuthnChallenge{}, directory.WebAuthnCredential{}, "", nil, false
	}
	return ch, cred, owner, handle, true
}

func (s *Server) verifyPasskeyLogin(w http.ResponseWriter, r *http.Request, ws directory.WebAuthnStore, addr, challengeID string, resp webauthn.AssertionResponse) (string, string, bool) {
	ch, cred, owner, handle, ok := s.lookupAssertionTarget(w, ws, addr, "webauthn-login", "", challengeID, "webmail_login", 0, resp.RawID)
	if !ok {
		return "", "", false
	}
	if !matchesUserHandle(resp.Response.UserHandle, handle) {
		s.limiter.Fail(addr, owner)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credential"})
		return "", "", false
	}
	serve.SetUser(r, owner)
	if !s.verifyAndRecordUsage(ws, cred, resp, ch, true) {
		s.limiter.Fail(addr, owner)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey verification failed"})
		return "", "", false
	}
	mbox, _, active, err := ws.ResolveActiveUserForPasskey(owner)
	if err != nil || !active {
		s.limiter.Fail(addr, owner)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account unavailable"})
		return "", "", false
	}
	return owner, mbox, true
}

func matchesUserHandle(b64 string, want []byte) bool {
	if b64 == "" {
		return true
	}
	got, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(b64, "="))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func filterWebAuthnIDsForRP(creds []directory.WebAuthnCredential, rpID string) [][]byte {
	ids := make([][]byte, 0, len(creds))
	for _, cred := range creds {
		if cred.RPID == "" || strings.EqualFold(cred.RPID, rpID) {
			ids = append(ids, cred.CredentialID)
		}
	}
	return ids
}

func (s *Server) resolveWebAuthnFlags(r *http.Request, email string) (hasTOTP, hasWebAuthn, otherRP bool, err error) {
	tOn, wOn, err := directory.SecondFactorKinds(s.auth, email)
	if err != nil || !wOn {
		return tOn, false, false, err
	}
	ws, ok := s.webauthnStore()
	if !ok {
		return tOn, false, false, nil
	}
	rp, rpErr := s.webauthnRP(r)
	if rpErr != nil {
		return tOn, true, false, nil
	}
	creds, listErr := ws.ListWebAuthnCredentials(email)
	if listErr != nil {
		return tOn, true, false, nil
	}
	matching := len(filterWebAuthnIDsForRP(creds, rp.ID))
	return tOn, matching > 0, matching == 0 && len(creds) > 0, nil
}

func (s *Server) verifyAndRecordUsage(ws directory.WebAuthnStore, cred directory.WebAuthnCredential, resp webauthn.AssertionResponse, ch directory.WebAuthnChallenge, requireUV bool) bool {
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

func (s *Server) handleWebAuthn2FABegin(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok || !c.Pending {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	rp, err := s.webauthnRP(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relying party host"})
		return
	}
	creds, err := ws.ListWebAuthnCredentials(c.Email)
	if err != nil {
		logError("webauthn-2fa-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	ids := filterWebAuthnIDsForRP(creds, rp.ID)
	if len(ids) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no security keys enrolled for this relying party"})
		return
	}
	ch, created, err := s.newAndStoreChallenge(ws, r, s.userIDForWebAuthn(c.Email), "webmail_2fa")
	if err != nil || !created {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challengeId": ch.ID,
		"publicKey":   webauthn.BuildRequestOptions(ch.RPID, ch.Challenge, ids, false),
	})
}

func (s *Server) handleWebAuthn2FAFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok || !c.Pending {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	serve.SetUser(r, c.Email)
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, c.Email) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
		return
	}
	var req struct {
		ChallengeID string                     `json:"challengeId"`
		Credential  webauthn.AssertionResponse `json:"credential"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.verify2FAAssertion(w, ws, addr, c.Email, req.ChallengeID, req.Credential) {
		return
	}
	if caDec := directory.CheckConditionalAccess(s.auth, directory.ConditionalAccessInput{
		User: c.Email, Protocol: "webmail", AuthMethod: "passkey", ClientIP: addr,
	}); !caDec.Allowed {
		s.recordWebmailLogin(r, c.Email, "passkey", directory.LoginOutcomeFailure)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access denied by conditional access policy", "reason": caDec.Reason})
		return
	}
	s.limiter.Succeed(addr, c.Email)
	s.issueSessionMethod(w, r, c.Email, c.Mailbox, "passkey")
}

func (s *Server) verify2FAAssertion(w http.ResponseWriter, ws directory.WebAuthnStore, addr, email, challengeID string, resp webauthn.AssertionResponse) bool {
	ch, cred, owner, _, ok := s.lookupAssertionTarget(w, ws, addr, "webauthn-2fa", email, challengeID, "webmail_2fa", s.userIDForWebAuthn(email), resp.RawID)
	if !ok {
		return false
	}
	if !strings.EqualFold(owner, email) || !s.verifyAndRecordUsage(ws, cred, resp, ch, false) {
		s.limiter.Fail(addr, email)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "security key verification failed"})
		return false
	}
	return true
}

func (s *Server) webAuthnSecondFactorMeta(r *http.Request, email string) (hasTOTP bool, rem int, currentRP string) {
	hasTOTP, hasWebAuthn, sfErr := directory.SecondFactorKinds(s.auth, email)
	if sfErr != nil {
		hasTOTP = false
		hasWebAuthn = false
	}
	if hasTOTP || hasWebAuthn {
		if sf, okSF := s.secondFactor(); okSF {
			if n, rErr := sf.RecoveryCodesRemaining(email); rErr == nil {
				rem = n
			}
		}
	}
	if rp, rpErr := s.webauthnRP(r); rpErr == nil {
		currentRP = rp.ID
	}
	return hasTOTP, rem, currentRP
}

func (s *Server) handleWebAuthnList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"credentials": []webauthnCredJSON{}, "recoveryRemaining": 0})
		return
	}
	list, err := ws.ListWebAuthnCredentials(c.Email)
	if err != nil {
		logError("webauthn-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]webauthnCredJSON, 0, len(list))
	for _, cred := range list {
		out = append(out, toWebAuthnCredJSON(cred))
	}
	hasTOTP, rem, currentRP := s.webAuthnSecondFactorMeta(r, c.Email)
	outMap := map[string]any{
		"credentials":       out,
		"totpEnabled":       hasTOTP,
		"recoveryRemaining": rem,
	}
	if currentRP != "" {
		outMap["currentRpId"] = currentRP
	}
	writeJSON(w, http.StatusOK, outMap)
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.verifyAccountPassword(w, r, c.Email, req.Password) {
		return
	}
	s.respondRegistrationOptions(w, r, ws, c.Email)
}

func (s *Server) respondRegistrationOptions(w http.ResponseWriter, r *http.Request, ws directory.WebAuthnStore, email string) {
	rp, err := s.webauthnRP(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relying party host"})
		return
	}
	handle, err := ws.GetOrCreateWebAuthnHandle(email)
	if err != nil {
		logError("webauthn-reg-handle", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	existing, err := ws.ListWebAuthnCredentials(email)
	if err != nil {
		logError("webauthn-reg-list", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if len(existing) >= directory.MaxWebAuthnCredentials {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "maximum number of passkeys reached"})
		return
	}
	ch, created, err := s.newAndStoreChallenge(ws, r, s.userIDForWebAuthn(email), "webmail_register")
	if err != nil || !created {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	excludes := filterWebAuthnIDsForRP(existing, ch.RPID)
	opts := webauthn.BuildCreationOptions(rp, handle, email, s.displayNameFor(email), ch.Challenge, excludes)
	writeJSON(w, http.StatusOK, map[string]any{"challengeId": ch.ID, "publicKey": opts})
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	var req struct {
		ChallengeID string                        `json:"challengeId"`
		Name        string                        `json:"name"`
		Credential  webauthn.RegistrationResponse `json:"credential"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	ch, found, err := ws.ConsumeWebAuthnChallenge(req.ChallengeID, "webmail_register", time.Now().Unix())
	if err != nil {
		logError("webauthn-reg-consume", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	wantUID := s.userIDForWebAuthn(c.Email)
	if !found || (wantUID > 0 && ch.UserID != wantUID) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired challenge"})
		return
	}
	s.storeRegisteredCredential(w, ws, c.Email, ch, req.Name, req.Credential)
}

func (s *Server) storeRegisteredCredential(w http.ResponseWriter, ws directory.WebAuthnStore, email string, ch directory.WebAuthnChallenge, name string, resp webauthn.RegistrationResponse) {
	vc, err := webauthn.VerifyRegistration(resp, ch.Challenge, ch.RPID, ch.Origin, false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration verification failed"})
		return
	}
	now := time.Now().Unix()
	cred := directory.WebAuthnCredential{
		CredentialID:   vc.CredentialID,
		PublicKey:      vc.PublicKey,
		Alg:            vc.Alg,
		AAGUID:         vc.AAGUID[:],
		SignCount:      vc.SignCount,
		Name:           name,
		Transports:     vc.Transports,
		BackupEligible: vc.BackupEligible,
		BackupState:    vc.BackupState,
		RPID:           ch.RPID,
		CreatedAt:      now,
	}
	id, err := ws.CreateWebAuthnCredential(email, cred)
	if errors.Is(err, directory.ErrTooManyWebAuthnCredentials) || errors.Is(err, directory.ErrDuplicateWebAuthnCredential) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		logError("webauthn-reg-store", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	cred.ID = id
	out := map[string]any{"credential": toWebAuthnCredJSON(cred)}
	if codes := s.mintSharedRecoveryCodesIfNeeded(ws, email); len(codes) > 0 {
		out["recoveryCodes"] = codes
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mintSharedRecoveryCodesIfNeeded(ws directory.WebAuthnStore, email string) []string {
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

func (s *Server) handleWebAuthnRename(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	updated, err := ws.RenameWebAuthnCredential(c.Email, id, req.Name)
	if err != nil {
		logError("webauthn-rename", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !updated {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"renamed": true})
}

func (s *Server) handleWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "webauthn is unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.verifyAccountPassword(w, r, c.Email, req.Password) {
		return
	}
	deleted, err := ws.DeleteWebAuthnCredential(c.Email, id)
	if err != nil {
		logError("webauthn-delete", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	ws, ok := s.webauthnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "recovery codes are unavailable"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !s.verifyAccountPassword(w, r, c.Email, req.Password) {
		return
	}
	hasTOTP, hasWebAuthn, err := directory.SecondFactorKinds(s.auth, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !hasTOTP && !hasWebAuthn {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "two-factor authentication is not enabled"})
		return
	}
	codes, hashes, err := totp.NewRecoveryCodes()
	if err != nil || ws.ReplaceRecoveryCodes(c.Email, hashes) != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}
