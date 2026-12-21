package admin

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
)

func (s *Server) handleUIFederationPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.renderFederationUI(w, r, cl, "", "", "", nil)
}

func (s *Server) renderFederationUI(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey, newSecret string, testResult *federation.QueryResult) {
	all, domIDs, readable := s.fedDomainScope(cl.UserID)
	if !readable {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return
	}
	settings := directory.DefaultFederationSettings()
	if s.isSystemAdmin(cl.UserID) {
		st, err := fs.GetFederationSettings()
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		settings = st
	}
	rels, err := fs.ListFederationRelationships(all, domIDs)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	logs, err := fs.ListFederationLogs(0, 50)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !all {
		logs = s.filterFedLogsByScope(cl.UserID, logs)
	}
	domains := s.fedWritableDomains(cl.UserID)
	data := map[string]any{
		"Nav": "federation", "CSRF": csrfCookieValue(r),
		"IsSysAdmin": s.isSystemAdmin(cl.UserID),
		"CanWrite":   s.isSystemAdmin(cl.UserID) || len(domains) > 0,
		"Settings":   settings,
		"Rels":       rels,
		"Logs":       logs,
		"Domains":    domains,
		"Notice":     noticeKey,
		"Error":      errKey,
		"NewSecret":  newSecret,
		"TestResult": testResult,
	}
	s.render(w, r, "federation.html", data)
}

func (s *Server) fedWritableDomains(userID int64) []directory.DomainInfo {
	all, err := s.dir.ListDomains()
	if err != nil {
		return nil
	}
	perms := s.adminPerms(userID)
	out := make([]directory.DomainInfo, 0, len(all))
	for i := range all {
		if s.isSystemAdmin(userID) || domainWriteAllowed(perms, all[i].ID) {
			out = append(out, all[i])
		}
	}
	return out
}

func (s *Server) fedUIActionAuth(w http.ResponseWriter, r *http.Request) (claims, FederationStore, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, nil, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, nil, false
	}
	if !validFormOrHeaderCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, nil, false
	}
	fs, ok := s.federationStore()
	if !ok {
		http.Error(w, "federation unavailable", http.StatusNotImplemented)
		return claims{}, nil, false
	}
	return cl, fs, true
}

func (s *Server) handleUISaveFederationSettings(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st := directory.FederationSettings{
		Enabled:          r.FormValue("enabled") == "1",
		AllowInternal:    r.FormValue("allow_internal") == "1",
		TokenTTLSeconds:  parseFedInt(r.FormValue("token_ttl_seconds"), 120),
		ClockSkewSeconds: parseFedInt(r.FormValue("clock_skew_seconds"), 60),
		MaxWindowDays:    parseFedInt(r.FormValue("max_window_days"), 42),
	}
	if err := fs.SetFederationSettings(st); err != nil {
		s.renderFederationUI(w, r, cl, "", "fedUi.settingsFailed", "", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.settings.update", TargetType: "settings", Target: "global",
	})
	s.renderFederationUI(w, r, cl, "fedUi.settingsSaved", "", "", nil)
}

func (s *Server) handleUIRotateFederationKey(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	st, err := fs.RotateFederationSigningKey()
	if err != nil {
		s.renderFederationUI(w, r, cl, "", "fedUi.keyRotateFailed", "", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.key.rotate", TargetType: "key", Target: st.Ed25519KID,
	})
	s.renderFederationUI(w, r, cl, "fedUi.keyRotated", "", "", nil)
}

func (s *Server) handleUICreateFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	in := parseFedRelationshipForm(r)
	if !s.canManageFedDomain(cl.UserID, in.SourceDomain) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.populateFedSourceOrg(&in)
	if _, err := fs.CreateFederationRelationship(in); err != nil {
		s.renderFederationUI(w, r, cl, "", "fedUi.createFailed", "", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "federation", Action: "federation.relationship.create", TargetType: "federation_relationship", Target: in.SourceDomain + "->" + in.PartnerDomain,
	})
	s.renderFederationUI(w, r, cl, "fedUi.created", "", "", nil)
}

func (s *Server) handleUIToggleFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	cur, found, err := fs.GetFederationRelationship(id)
	if err != nil || !found || !s.canManageFedDomain(cl.UserID, cur.SourceDomain) {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	in := fedInputFromRelationship(cur)
	in.Enabled = !cur.Enabled
	if _, err := fs.UpdateFederationRelationship(id, in); err != nil {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	s.renderFederationUI(w, r, cl, "fedUi.updated", "", "", nil)
}

func (s *Server) handleUIRotateFederationSecret(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	cur, found, err := fs.GetFederationRelationship(id)
	if err != nil || !found || !s.canManageFedDomain(cl.UserID, cur.SourceDomain) {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	secret, okRot, err := fs.RotateFederationRelationshipSecret(id)
	if err != nil || !okRot {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	s.renderFederationUI(w, r, cl, "fedUi.secretRotated", "", secret, nil)
}

func (s *Server) handleUITestFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	cur, found, err := fs.GetFederationRelationship(id)
	if err != nil || !found || !s.canReadFedDomain(cl.UserID, cur.SourceDomain) {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	svc := federation.NewService(fs, s.dir, ews.FederationCalendarReader)
	svc.Bridge = s.bridge
	svc.Logger = s.logger
	res := svc.TestRelationship(r.Context(), id)
	s.renderFederationUI(w, r, cl, "fedUi.tested", "", "", &res)
}

func (s *Server) handleUIDeleteFederationRelationship(w http.ResponseWriter, r *http.Request) {
	cl, fs, ok := s.fedUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	cur, found, err := fs.GetFederationRelationship(id)
	if err != nil || !found || !s.canManageFedDomain(cl.UserID, cur.SourceDomain) {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	if _, err := fs.DeleteFederationRelationship(id); err != nil {
		s.renderFederationUI(w, r, cl, "", "fedUi.actionFailed", "", nil)
		return
	}
	s.renderFederationUI(w, r, cl, "fedUi.deleted", "", "", nil)
}

func parseFedRelationshipForm(r *http.Request) directory.FederationRelationshipInput {
	in := directory.FederationRelationshipInput{
		Name:                r.FormValue("name"),
		SourceDomain:        r.FormValue("source_domain"),
		PartnerDomain:       r.FormValue("partner_domain"),
		Enabled:             r.FormValue("enabled") == "1",
		TargetType:          r.FormValue("target_type"),
		TargetEndpoint:      r.FormValue("target_endpoint"),
		AuthMode:            r.FormValue("auth_mode"),
		OutboundDetail:      r.FormValue("outbound_detail"),
		InboundDetail:       r.FormValue("inbound_detail"),
		PartnerJWKSURL:      r.FormValue("partner_jwks_url"),
		PartnerPublicKeyPEM: r.FormValue("partner_public_key_pem"),
		EWSAuthUser:         r.FormValue("ews_auth_user"),
		Note:                r.FormValue("note"),
	}
	if secret := strings.TrimSpace(r.FormValue("shared_secret")); secret != "" {
		in.SharedSecret = &secret
	}
	if cred := strings.TrimSpace(r.FormValue("ews_credential")); cred != "" {
		in.EWSCredential = &cred
	}
	return in
}

func fedInputFromRelationship(r directory.FederationRelationship) directory.FederationRelationshipInput {
	return directory.FederationRelationshipInput{
		Name:                r.Name,
		SourceOrgID:         r.SourceOrgID,
		SourceDomain:        r.SourceDomain,
		PartnerDomain:       r.PartnerDomain,
		Enabled:             r.Enabled,
		TargetType:          r.TargetType,
		TargetEndpoint:      r.TargetEndpoint,
		AuthMode:            r.AuthMode,
		OutboundDetail:      r.OutboundDetail,
		InboundDetail:       r.InboundDetail,
		PartnerJWKSURL:      r.PartnerJWKSURL,
		PartnerPublicKeyPEM: r.PartnerPublicKeyPEM,
		EWSAuthUser:         r.EWSAuthUser,
		Note:                r.Note,
	}
}

func parseFedInt(raw string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	return v
}
