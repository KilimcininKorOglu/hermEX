package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	hxpgp "hermex/internal/openpgp"
	"hermex/internal/smimelife"
)

// SetSMIMEWebmailSecret supplies the shared webmail secret so admin-triggered
// S/MIME enrollments wrap PKCS#12 identities compatibly with webmailapi.
func (s *Server) SetSMIMEWebmailSecret(secret []byte) {
	s.smimeWebmailSecret = secret
}

func (s *Server) registerSMIMEGatewayRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/smime/issuers", s.protect(http.HandlerFunc(s.handleListSMIMEIssuers)))
	mux.Handle("POST /admin/smime/issuers", s.protect(http.HandlerFunc(s.handleCreateSMIMEIssuer)))
	mux.Handle("PUT /admin/smime/issuers/{id}", s.protect(http.HandlerFunc(s.handleUpdateSMIMEIssuer)))
	mux.Handle("DELETE /admin/smime/issuers/{id}", s.protect(http.HandlerFunc(s.handleDeleteSMIMEIssuer)))
	mux.Handle("GET /admin/smime/certs", s.protect(http.HandlerFunc(s.handleListSMIMEUserCerts)))
	mux.Handle("POST /admin/smime/enroll", s.protect(http.HandlerFunc(s.handleEnrollSMIMEUser)))

	mux.Handle("GET /admin/gateway-encryption/rules", s.protect(http.HandlerFunc(s.handleListGatewayRules)))
	mux.Handle("POST /admin/gateway-encryption/rules", s.protect(http.HandlerFunc(s.handleCreateGatewayRule)))
	mux.Handle("PUT /admin/gateway-encryption/rules/{id}", s.protect(http.HandlerFunc(s.handleUpdateGatewayRule)))
	mux.Handle("DELETE /admin/gateway-encryption/rules/{id}", s.protect(http.HandlerFunc(s.handleDeleteGatewayRule)))

	mux.Handle("GET /admin/gateway-encryption/partner-keys", s.protect(http.HandlerFunc(s.handleListGatewayPartnerKeys)))
	mux.Handle("POST /admin/gateway-encryption/partner-keys", s.protect(http.HandlerFunc(s.handleUpsertGatewayPartnerKey)))
	mux.Handle("DELETE /admin/gateway-encryption/partner-keys/{id}", s.protect(http.HandlerFunc(s.handleDeleteGatewayPartnerKey)))
	mux.Handle("GET /admin/gateway-encryption/events", s.protect(http.HandlerFunc(s.handleListGatewayEvents)))

	mux.HandleFunc("GET /admin/ui/smime-gateway", s.handleUISMIMEGatewayPage)
	mux.HandleFunc("GET /admin/ui/smime-gateway/panel", s.handleUISMIMEGatewayPanel)
	mux.HandleFunc("POST /admin/ui/smime-gateway/issuers", s.handleUISaveSMIMEIssuer)
	mux.HandleFunc("POST /admin/ui/smime-gateway/issuers/{id}/delete", s.handleUIDeleteSMIMEIssuer)
	mux.HandleFunc("POST /admin/ui/smime-gateway/enroll", s.handleUIEnrollSMIMEUser)
	mux.HandleFunc("POST /admin/ui/smime-gateway/rules", s.handleUISaveGatewayRule)
	mux.HandleFunc("POST /admin/ui/smime-gateway/rules/{id}/delete", s.handleUIDeleteGatewayRule)
	mux.HandleFunc("POST /admin/ui/smime-gateway/partner-keys", s.handleUISaveGatewayPartnerKey)
	mux.HandleFunc("POST /admin/ui/smime-gateway/partner-keys/{id}/delete", s.handleUIDeleteGatewayPartnerKey)
}

func (s *Server) smimeDomainAllowed(cl claims, domID int64, write bool) bool {
	if s.isSystemAdmin(cl.UserID) {
		return true
	}
	if domID <= 0 {
		return !write
	}
	if write {
		return domainWriteAllowed(s.adminPerms(cl.UserID), domID)
	}
	return s.domainReadAllowed(cl.UserID, domID)
}

func parseQueryDomainID(r *http.Request) (int64, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("domain_id"))
	if raw == "" || raw == "0" {
		return 0, true
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func (s *Server) handleListSMIMEIssuers(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, ok := parseQueryDomainID(r)
	if !ok {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.smimeDomainAllowed(cl, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	list, err := s.dir.ListSMIMEIssuerProfiles(domID)
	if err != nil {
		s.fail(w, "could not list S/MIME issuers", err, http.StatusInternalServerError)
		return
	}
	red := make([]directory.SMIMEIssuerProfile, 0, len(list))
	for i := range list {
		red = append(red, list[i].Redacted())
	}
	writeJSON(w, map[string]any{"issuers": red})
}

func (s *Server) handleCreateSMIMEIssuer(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	var in directory.SMIMEIssuerProfile
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.smimeDomainAllowed(cl, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	saved, err := s.dir.CreateSMIMEIssuerProfile(in)
	if err != nil {
		s.fail(w, "could not create S/MIME issuer", err, http.StatusBadRequest)
		return
	}
	s.auditAction(r, "smime.issuer.create", logging.Fields{"id": saved.ID, "domain_id": saved.DomainID, "protocol": saved.Protocol})
	writeJSON(w, map[string]any{"issuer": saved.Redacted()})
}

func (s *Server) handleUpdateSMIMEIssuer(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, gerr := s.dir.GetSMIMEIssuerProfile(id)
	if gerr != nil {
		s.fail(w, "could not read S/MIME issuer", gerr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "issuer not found", http.StatusNotFound)
		return
	}
	var in directory.SMIMEIssuerProfile
	if derr := json.NewDecoder(r.Body).Decode(&in); derr != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	in.ID = id
	if !s.smimeDomainAllowed(cl, cur.DomainID, true) || !s.smimeDomainAllowed(cl, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	saved, ok, uerr := s.dir.UpdateSMIMEIssuerProfile(in)
	if uerr != nil {
		s.fail(w, "could not update S/MIME issuer", uerr, http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "issuer not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "smime.issuer.update", logging.Fields{"id": saved.ID, "domain_id": saved.DomainID})
	writeJSON(w, map[string]any{"issuer": saved.Redacted()})
}

func (s *Server) handleDeleteSMIMEIssuer(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, gerr := s.dir.GetSMIMEIssuerProfile(id)
	if gerr != nil {
		s.fail(w, "could not read S/MIME issuer", gerr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "issuer not found", http.StatusNotFound)
		return
	}
	if !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, derr := s.dir.DeleteSMIMEIssuerProfile(id)
	if derr != nil {
		s.fail(w, "could not delete S/MIME issuer", derr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "smime.issuer.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]any{"deleted": deleted})
}

func (s *Server) handleListSMIMEUserCerts(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, ok := parseQueryDomainID(r)
	if !ok {
		http.Error(w, "invalid domain_id", http.StatusBadRequest)
		return
	}
	if !s.smimeDomainAllowed(cl, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	limit := queryIntDefault(r, "limit", 100)
	list, err := s.dir.ListSMIMEUserCerts(domID, r.URL.Query().Get("status"), limit)
	if err != nil {
		s.fail(w, "could not list S/MIME user certs", err, http.StatusInternalServerError)
		return
	}
	red := make([]directory.SMIMEUserCert, 0, len(list))
	for i := range list {
		red = append(red, list[i].Redacted())
	}
	writeJSON(w, map[string]any{"certs": red})
}

func (s *Server) handleEnrollSMIMEUser(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	var in struct {
		Username  string `json:"username"`
		DomainID  int64  `json:"domain_id"`
		ProfileID int64  `json:"profile_id"`
		Force     bool   `json:"force"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Username) == "" {
		http.Error(w, "username is required", http.StatusBadRequest)
		return
	}
	domID := in.DomainID
	if domID <= 0 {
		domID = s.domainIDForEmail(in.Username)
	}
	if !s.smimeDomainAllowed(cl, domID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if len(s.smimeWebmailSecret) == 0 {
		http.Error(w, "webmail secret unavailable for enrollment", http.StatusServiceUnavailable)
		return
	}
	mgr := &smimelife.Manager{
		Dir:            s.dir,
		Accounts:       s.dir,
		WebmailSecret:  s.smimeWebmailSecret,
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	cert, err := mgr.EnrollUser(r.Context(), in.Username, domID, in.ProfileID, in.Force)
	if err != nil {
		s.fail(w, "could not enroll user certificate", err, http.StatusBadGateway)
		return
	}
	s.auditAction(r, "smime.user.enroll", logging.Fields{"username": in.Username, "status": cert.Status, "profile_id": cert.ProfileID})
	writeJSON(w, map[string]any{"cert": cert.Redacted()})
}

func (s *Server) domainIDForEmail(addr string) int64 {
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok {
		return 0
	}
	doms, err := s.dir.ListDomains()
	if err != nil {
		return 0
	}
	for _, d := range doms {
		if strings.EqualFold(d.Name, dom) {
			return d.ID
		}
	}
	return 0
}

func (s *Server) handleListGatewayRules(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, ok := parseQueryDomainID(r)
	if !ok || !s.smimeDomainAllowed(cl, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	list, err := s.dir.ListGatewayEncryptionRules(domID)
	if err != nil {
		s.fail(w, "could not list gateway rules", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"rules": list})
}

func (s *Server) handleCreateGatewayRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	var in directory.GatewayEncryptionRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.smimeDomainAllowed(cl, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	saved, err := s.dir.CreateGatewayEncryptionRule(in)
	if err != nil {
		s.fail(w, "could not create gateway rule", err, http.StatusBadRequest)
		return
	}
	s.auditAction(r, "gateway_enc.rule.create", logging.Fields{"id": saved.ID, "domain_id": saved.DomainID})
	writeJSON(w, map[string]any{"rule": saved})
}

func (s *Server) handleUpdateGatewayRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, gerr := s.dir.GetGatewayEncryptionRule(id)
	if gerr != nil || !found {
		http.Error(w, "rule not found", http.StatusNotFound)
		return
	}
	var in directory.GatewayEncryptionRule
	if derr := json.NewDecoder(r.Body).Decode(&in); derr != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	in.ID = id
	if !s.smimeDomainAllowed(cl, cur.DomainID, true) || !s.smimeDomainAllowed(cl, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	saved, ok, uerr := s.dir.UpdateGatewayEncryptionRule(in)
	if uerr != nil {
		s.fail(w, "could not update gateway rule", uerr, http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "rule not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "gateway_enc.rule.update", logging.Fields{"id": saved.ID})
	writeJSON(w, map[string]any{"rule": saved})
}

func (s *Server) handleDeleteGatewayRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, gerr := s.dir.GetGatewayEncryptionRule(id)
	if gerr != nil || !found {
		http.Error(w, "rule not found", http.StatusNotFound)
		return
	}
	if !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, derr := s.dir.DeleteGatewayEncryptionRule(id)
	if derr != nil {
		s.fail(w, "could not delete gateway rule", derr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "gateway_enc.rule.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]any{"deleted": deleted})
}

func (s *Server) handleListGatewayPartnerKeys(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, ok := parseQueryDomainID(r)
	if !ok || !s.smimeDomainAllowed(cl, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	list, err := s.dir.ListGatewayPartnerKeys(domID, r.URL.Query().Get("kind"))
	if err != nil {
		s.fail(w, "could not list partner keys", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"keys": list})
}

func (s *Server) handleUpsertGatewayPartnerKey(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	var in directory.GatewayPartnerKey
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.smimeDomainAllowed(cl, in.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	in = enrichPartnerKeyMetadata(in)
	saved, err := s.dir.UpsertGatewayPartnerKey(in)
	if err != nil {
		s.fail(w, "could not save partner key", err, http.StatusBadRequest)
		return
	}
	s.auditAction(r, "gateway_enc.partner_key.upsert", logging.Fields{"id": saved.ID, "kind": saved.Kind})
	writeJSON(w, map[string]any{"key": saved})
}

func enrichPartnerKeyMetadata(k directory.GatewayPartnerKey) directory.GatewayPartnerKey {
	if k.Kind == directory.GatewayKeyKindSMIMECert {
		if cert, err := smimelife.ParseLeafCert([]byte(k.KeyData)); err == nil {
			k.Fingerprint = smimelife.CertFingerprintSHA256(cert)
			k.Subject = cert.Subject.String()
			k.NotAfter = cert.NotAfter.Unix()
			return k
		}
	}
	if k.Kind == directory.GatewayKeyKindOpenPGPKey {
		if ent, info, err := hxpgp.ParsePublicKey(k.KeyData); err == nil && ent != nil {
			k.Fingerprint = info.Fingerprint
			if len(info.UserIDs) > 0 {
				k.Subject = info.UserIDs[0]
			}
			if info.ExpiresAt != nil {
				k.NotAfter = info.ExpiresAt.Unix()
			}
			return k
		}
	}
	if strings.TrimSpace(k.Fingerprint) == "" && strings.TrimSpace(k.KeyData) != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(k.KeyData)))
		k.Fingerprint = hex.EncodeToString(sum[:])
	}
	return k
}

func (s *Server) handleDeleteGatewayPartnerKey(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, gerr := s.dir.GetGatewayPartnerKey(id)
	if gerr != nil || !found {
		http.Error(w, "partner key not found", http.StatusNotFound)
		return
	}
	if !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, derr := s.dir.DeleteGatewayPartnerKey(id)
	if derr != nil {
		s.fail(w, "could not delete partner key", derr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "gateway_enc.partner_key.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]any{"deleted": deleted})
}

func (s *Server) handleListGatewayEvents(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	domID, ok := parseQueryDomainID(r)
	if !ok || !s.smimeDomainAllowed(cl, domID, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	limit := queryIntDefault(r, "limit", 100)
	list, err := s.dir.ListGatewayEncryptionEvents(domID, limit)
	if err != nil {
		s.fail(w, "could not list gateway events", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"events": list})
}

func queryIntDefault(r *http.Request, key string, def int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	return v
}
