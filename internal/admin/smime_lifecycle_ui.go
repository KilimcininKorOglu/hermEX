package admin

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/observability"
	"hermex/internal/smimelife"
)

func (s *Server) handleUISMIMEGatewayPage(w http.ResponseWriter, r *http.Request) {
	s.renderSMIMEGatewayUI(w, r, "smime_gateway.html", panelNotice{})
}

func (s *Server) handleUISMIMEGatewayPanel(w http.ResponseWriter, r *http.Request) {
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{})
}

func (s *Server) renderSMIMEGatewayUI(w http.ResponseWriter, r *http.Request, tpl string, note panelNotice) {
	all, allowed, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	cl, hasClaims := s.uiClaims(r)
	if !hasClaims {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	domains, domErr := s.reportDomains(all, allowed)
	selDom := pickSelectedMobilePushDomain(r, all, domains)
	issuers, iErr := s.dir.ListSMIMEIssuerProfiles(selDom)
	certs, cErr := s.dir.ListSMIMEUserCerts(selDom, "", 100)
	rules, rErr := s.dir.ListGatewayEncryptionRules(selDom)
	keys, kErr := s.dir.ListGatewayPartnerKeys(selDom, "")
	events, eErr := s.dir.ListGatewayEncryptionEvents(selDom, 50)
	data := map[string]any{
		"Nav":              "smimeGateway",
		"CSRF":             csrfCookieValue(r),
		"Notice":           note,
		"IsSystemAdmin":    all,
		"CanWrite":         s.smimeDomainAllowed(cl, selDom, true),
		"SelectedDomainID": selDom,
		"Domains":          domains,
		"Issuers":          redactIssuers(issuers),
		"Certs":            redactCerts(certs),
		"Rules":            rules,
		"PartnerKeys":      keys,
		"Events":           events,
	}
	if domErr != nil || iErr != nil || cErr != nil || rErr != nil || kErr != nil || eErr != nil {
		data["LoadError"] = "smimeGateway.loadError"
	}
	s.render(w, r, tpl, data)
}

func redactIssuers(in []directory.SMIMEIssuerProfile) []directory.SMIMEIssuerProfile {
	out := make([]directory.SMIMEIssuerProfile, 0, len(in))
	for i := range in {
		out = append(out, in[i].Redacted())
	}
	return out
}

func redactCerts(in []directory.SMIMEUserCert) []directory.SMIMEUserCert {
	out := make([]directory.SMIMEUserCert, 0, len(in))
	for i := range in {
		out = append(out, in[i].Redacted())
	}
	return out
}

func (s *Server) handleUISaveSMIMEIssuer(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	domID, derr := parseOptionalID(r.FormValue("domain_id"))
	if derr != nil || !s.smimeDomainAllowed(cl, domID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	p := issuerFromForm(r, domID)
	if _, err := s.dir.CreateSMIMEIssuerProfile(p); err != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.saved"})
}

func issuerFromForm(r *http.Request, domID int64) directory.SMIMEIssuerProfile {
	return directory.SMIMEIssuerProfile{
		DomainID:              domID,
		Name:                  r.FormValue("name"),
		Protocol:              r.FormValue("protocol"),
		Enabled:               formBool(r, "enabled"),
		AutoEnroll:            formBool(r, "auto_enroll"),
		AutoRenew:             formBool(r, "auto_renew"),
		RenewBeforeDays:       formIntDefault(r, "renew_before_days", 30),
		KeyAlgorithm:          r.FormValue("key_algorithm"),
		KeyUsageMode:          r.FormValue("key_usage_mode"),
		EndpointURL:           r.FormValue("endpoint_url"),
		ACMEAccountEmail:      r.FormValue("acme_account_email"),
		ACMEEABKID:            r.FormValue("acme_eab_kid"),
		ACMEEABHMACKey:        r.FormValue("acme_eab_hmac_key"),
		ESTAuthMode:           r.FormValue("est_auth_mode"),
		ESTUsername:           r.FormValue("est_username"),
		ESTPassword:           r.FormValue("est_password"),
		SCEPChallengePassword: r.FormValue("scep_challenge_password"),
		CARootPEM:             r.FormValue("ca_root_pem"),
		AllowInternal:         formBool(r, "allow_internal"),
	}
}

func (s *Server) handleUIDeleteSMIMEIssuer(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	cur, found, gerr := s.dir.GetSMIMEIssuerProfile(id)
	if err != nil || gerr != nil || !found || !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	if _, derr := s.dir.DeleteSMIMEIssuerProfile(id); derr != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.deleted"})
}

func (s *Server) handleUIEnrollSMIMEUser(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	user := strings.TrimSpace(r.FormValue("username"))
	domID := s.domainIDForEmail(user)
	if !s.smimeDomainAllowed(cl, domID, true) || len(s.smimeWebmailSecret) == 0 {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	profID, perr := parseOptionalID(r.FormValue("profile_id"))
	if perr != nil {
		profID = 0
	}
	mgr := &smimelife.Manager{
		Dir:            s.dir,
		Accounts:       s.dir,
		WebmailSecret:  s.smimeWebmailSecret,
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	if _, err := mgr.EnrollUser(r.Context(), user, domID, profID, formBool(r, "force")); err != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.enrollError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.enrolled"})
}

func (s *Server) handleUISaveGatewayRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	domID, derr := parseOptionalID(r.FormValue("domain_id"))
	if derr != nil || !s.smimeDomainAllowed(cl, domID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	rule := directory.GatewayEncryptionRule{
		DomainID:            domID,
		Name:                r.FormValue("name"),
		PartnerDomain:       r.FormValue("partner_domain"),
		PartnerEmail:        r.FormValue("partner_email"),
		Enabled:             formBool(r, "enabled"),
		Priority:            formIntDefault(r, "priority", 100),
		Mode:                r.FormValue("mode"),
		Policy:              r.FormValue("policy"),
		AutoSign:            formBool(r, "auto_sign"),
		EncryptSentCopy:     formBool(r, "encrypt_sent_copy"),
		LookupDNSSMIMEA:     formBool(r, "lookup_dns_smimea"),
		LookupDNSOpenPGPKey: formBool(r, "lookup_dns_openpgpkey"),
		LookupWKD:           formBool(r, "lookup_wkd"),
		SMIMECipher:         r.FormValue("smime_cipher"),
	}
	if _, err := s.dir.CreateGatewayEncryptionRule(rule); err != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.saved"})
}

func (s *Server) handleUIDeleteGatewayRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	cur, found, gerr := s.dir.GetGatewayEncryptionRule(id)
	if err != nil || gerr != nil || !found || !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	if _, derr := s.dir.DeleteGatewayEncryptionRule(id); derr != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.deleted"})
}

func (s *Server) handleUISaveGatewayPartnerKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	domID, derr := parseOptionalID(r.FormValue("domain_id"))
	if derr != nil || !s.smimeDomainAllowed(cl, domID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	key := enrichPartnerKeyMetadata(directory.GatewayPartnerKey{
		DomainID:      domID,
		PartnerDomain: r.FormValue("partner_domain"),
		PartnerEmail:  r.FormValue("partner_email"),
		Kind:          r.FormValue("kind"),
		Label:         r.FormValue("label"),
		KeyData:       r.FormValue("key_data"),
		Enabled:       formBool(r, "enabled"),
	})
	if _, err := s.dir.UpsertGatewayPartnerKey(key); err != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.saved"})
}

func (s *Server) handleUIDeleteGatewayPartnerKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiProtectedForm(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	cur, found, gerr := s.dir.GetGatewayPartnerKey(id)
	if err != nil || gerr != nil || !found || !s.smimeDomainAllowed(cl, cur.DomainID, true) {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.forbidden"})
		return
	}
	if _, derr := s.dir.DeleteGatewayPartnerKey(id); derr != nil {
		s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "error", Text: "smimeGateway.saveError"})
		return
	}
	s.renderSMIMEGatewayUI(w, r, "smime-gateway-panel", panelNotice{Kind: "ok", Text: "smimeGateway.deleted"})
}
