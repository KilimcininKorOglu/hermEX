package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sso"
)

type ssoProviderView struct {
	ID                       int64  `json:"id"`
	Slug                     string `json:"slug"`
	Name                     string `json:"name"`
	ProviderType             string `json:"provider_type"`
	Enabled                  bool   `json:"enabled"`
	WebmailEnabled           bool   `json:"webmail_enabled"`
	AdminEnabled             bool   `json:"admin_enabled"`
	EnforceLocal2FA          bool   `json:"enforce_local_2fa"`
	DisablePasswordLogin     bool   `json:"disable_password_login"`
	Issuer                   string `json:"issuer"`
	AuthorizationEndpoint    string `json:"authorization_endpoint"`
	TokenEndpoint            string `json:"token_endpoint"`
	UserinfoEndpoint         string `json:"userinfo_endpoint"`
	JWKSURI                  string `json:"jwks_uri"`
	EndSessionEndpoint       string `json:"end_session_endpoint"`
	ClientID                 string `json:"client_id"`
	ClientSecretSet          bool   `json:"client_secret_set"`
	Scopes                   string `json:"scopes"`
	EmailClaim               string `json:"email_claim"`
	SAMLIdPEntityID          string `json:"saml_idp_entity_id"`
	SAMLSSOURL               string `json:"saml_sso_url"`
	SAMLSLOURL               string `json:"saml_slo_url"`
	SAMLIdPCertsPEM          string `json:"saml_idp_certs_pem"`
	SAMLSPCertPEM            string `json:"saml_sp_cert_pem"`
	SAMLSPKeySet             bool   `json:"saml_sp_key_set"`
	SAMLNameIDFormat         string `json:"saml_name_id_format"`
	SAMLEmailAttribute       string `json:"saml_email_attribute"`
	SAMLSignRequests         bool   `json:"saml_sign_requests"`
	SAMLWantAssertionsSigned bool   `json:"saml_want_assertions_signed"`
	SAMLMetadataURL          string `json:"saml_metadata_url"`
	CreatedAt                int64  `json:"created_at"`
	UpdatedAt                int64  `json:"updated_at"`
}

func viewOfSSOProvider(p directory.SSOProvider) ssoProviderView {
	return ssoProviderView{
		ID:                       p.ID,
		Slug:                     p.Slug,
		Name:                     p.Name,
		ProviderType:             p.ProviderType,
		Enabled:                  p.Enabled,
		WebmailEnabled:           p.WebmailEnabled,
		AdminEnabled:             p.AdminEnabled,
		EnforceLocal2FA:          p.EnforceLocal2FA,
		DisablePasswordLogin:     p.DisablePasswordLogin,
		Issuer:                   p.Issuer,
		AuthorizationEndpoint:    p.AuthorizationEndpoint,
		TokenEndpoint:            p.TokenEndpoint,
		UserinfoEndpoint:         p.UserinfoEndpoint,
		JWKSURI:                  p.JWKSURI,
		EndSessionEndpoint:       p.EndSessionEndpoint,
		ClientID:                 p.ClientID,
		ClientSecretSet:          p.ClientSecret != "",
		Scopes:                   p.Scopes,
		EmailClaim:               p.EmailClaim,
		SAMLIdPEntityID:          p.SAMLIdPEntityID,
		SAMLSSOURL:               p.SAMLSSOURL,
		SAMLSLOURL:               p.SAMLSLOURL,
		SAMLIdPCertsPEM:          p.SAMLIdPCertsPEM,
		SAMLSPCertPEM:            p.SAMLSPCertPEM,
		SAMLSPKeySet:             p.SAMLSPKeyPEM != "",
		SAMLNameIDFormat:         p.SAMLNameIDFormat,
		SAMLEmailAttribute:       p.SAMLEmailAttribute,
		SAMLSignRequests:         p.SAMLSignRequests,
		SAMLWantAssertionsSigned: p.SAMLWantAssertionsSigned,
		SAMLMetadataURL:          p.SAMLMetadataURL,
		CreatedAt:                p.CreatedAt,
		UpdatedAt:                p.UpdatedAt,
	}
}

type ssoProviderInput struct {
	Slug                     string `json:"slug"`
	Name                     string `json:"name"`
	ProviderType             string `json:"provider_type"`
	Enabled                  *bool  `json:"enabled"`
	WebmailEnabled           *bool  `json:"webmail_enabled"`
	AdminEnabled             *bool  `json:"admin_enabled"`
	EnforceLocal2FA          *bool  `json:"enforce_local_2fa"`
	DisablePasswordLogin     *bool  `json:"disable_password_login"`
	Issuer                   string `json:"issuer"`
	AuthorizationEndpoint    string `json:"authorization_endpoint"`
	TokenEndpoint            string `json:"token_endpoint"`
	UserinfoEndpoint         string `json:"userinfo_endpoint"`
	JWKSURI                  string `json:"jwks_uri"`
	EndSessionEndpoint       string `json:"end_session_endpoint"`
	ClientID                 string `json:"client_id"`
	ClientSecret             string `json:"client_secret"`
	Scopes                   string `json:"scopes"`
	EmailClaim               string `json:"email_claim"`
	SAMLIdPEntityID          string `json:"saml_idp_entity_id"`
	SAMLSSOURL               string `json:"saml_sso_url"`
	SAMLSLOURL               string `json:"saml_slo_url"`
	SAMLIdPCertsPEM          string `json:"saml_idp_certs_pem"`
	SAMLSPCertPEM            string `json:"saml_sp_cert_pem"`
	SAMLSPKeyPEM             string `json:"saml_sp_key_pem"`
	SAMLNameIDFormat         string `json:"saml_name_id_format"`
	SAMLEmailAttribute       string `json:"saml_email_attribute"`
	SAMLSignRequests         *bool  `json:"saml_sign_requests"`
	SAMLWantAssertionsSigned *bool  `json:"saml_want_assertions_signed"`
	SAMLMetadataURL          string `json:"saml_metadata_url"`
}

func pickBool(ptr *bool, fallback bool) bool {
	if ptr != nil {
		return *ptr
	}
	return fallback
}

func pickStr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return fallback
}

func (in ssoProviderInput) toModel() directory.SSOProvider {
	return directory.SSOProvider{
		Slug:                     in.Slug,
		Name:                     in.Name,
		ProviderType:             in.ProviderType,
		Enabled:                  pickBool(in.Enabled, true),
		WebmailEnabled:           pickBool(in.WebmailEnabled, true),
		AdminEnabled:             pickBool(in.AdminEnabled, false),
		EnforceLocal2FA:          pickBool(in.EnforceLocal2FA, false),
		DisablePasswordLogin:     pickBool(in.DisablePasswordLogin, false),
		Issuer:                   in.Issuer,
		AuthorizationEndpoint:    in.AuthorizationEndpoint,
		TokenEndpoint:            in.TokenEndpoint,
		UserinfoEndpoint:         in.UserinfoEndpoint,
		JWKSURI:                  in.JWKSURI,
		EndSessionEndpoint:       in.EndSessionEndpoint,
		ClientID:                 in.ClientID,
		ClientSecret:             in.ClientSecret,
		Scopes:                   in.Scopes,
		EmailClaim:               in.EmailClaim,
		SAMLIdPEntityID:          in.SAMLIdPEntityID,
		SAMLSSOURL:               in.SAMLSSOURL,
		SAMLSLOURL:               in.SAMLSLOURL,
		SAMLIdPCertsPEM:          in.SAMLIdPCertsPEM,
		SAMLSPCertPEM:            in.SAMLSPCertPEM,
		SAMLSPKeyPEM:             in.SAMLSPKeyPEM,
		SAMLNameIDFormat:         in.SAMLNameIDFormat,
		SAMLEmailAttribute:       in.SAMLEmailAttribute,
		SAMLSignRequests:         pickBool(in.SAMLSignRequests, true),
		SAMLWantAssertionsSigned: pickBool(in.SAMLWantAssertionsSigned, true),
		SAMLMetadataURL:          in.SAMLMetadataURL,
	}
}

func mergeSSOProviderUpdate(stored directory.SSOProvider, in ssoProviderInput) directory.SSOProvider {
	return directory.SSOProvider{
		ID:                       stored.ID,
		Slug:                     pickStr(in.Slug, stored.Slug),
		Name:                     pickStr(in.Name, stored.Name),
		ProviderType:             pickStr(in.ProviderType, stored.ProviderType),
		Enabled:                  pickBool(in.Enabled, stored.Enabled),
		WebmailEnabled:           pickBool(in.WebmailEnabled, stored.WebmailEnabled),
		AdminEnabled:             pickBool(in.AdminEnabled, stored.AdminEnabled),
		EnforceLocal2FA:          pickBool(in.EnforceLocal2FA, stored.EnforceLocal2FA),
		DisablePasswordLogin:     pickBool(in.DisablePasswordLogin, stored.DisablePasswordLogin),
		Issuer:                   pickStr(in.Issuer, stored.Issuer),
		AuthorizationEndpoint:    pickStr(in.AuthorizationEndpoint, stored.AuthorizationEndpoint),
		TokenEndpoint:            pickStr(in.TokenEndpoint, stored.TokenEndpoint),
		UserinfoEndpoint:         pickStr(in.UserinfoEndpoint, stored.UserinfoEndpoint),
		JWKSURI:                  pickStr(in.JWKSURI, stored.JWKSURI),
		EndSessionEndpoint:       pickStr(in.EndSessionEndpoint, stored.EndSessionEndpoint),
		ClientID:                 pickStr(in.ClientID, stored.ClientID),
		ClientSecret:             pickStr(in.ClientSecret, stored.ClientSecret),
		Scopes:                   pickStr(in.Scopes, stored.Scopes),
		EmailClaim:               pickStr(in.EmailClaim, stored.EmailClaim),
		SAMLIdPEntityID:          pickStr(in.SAMLIdPEntityID, stored.SAMLIdPEntityID),
		SAMLSSOURL:               pickStr(in.SAMLSSOURL, stored.SAMLSSOURL),
		SAMLSLOURL:               pickStr(in.SAMLSLOURL, stored.SAMLSLOURL),
		SAMLIdPCertsPEM:          pickStr(in.SAMLIdPCertsPEM, stored.SAMLIdPCertsPEM),
		SAMLSPCertPEM:            pickStr(in.SAMLSPCertPEM, stored.SAMLSPCertPEM),
		SAMLSPKeyPEM:             pickStr(in.SAMLSPKeyPEM, stored.SAMLSPKeyPEM),
		SAMLNameIDFormat:         pickStr(in.SAMLNameIDFormat, stored.SAMLNameIDFormat),
		SAMLEmailAttribute:       pickStr(in.SAMLEmailAttribute, stored.SAMLEmailAttribute),
		SAMLSignRequests:         pickBool(in.SAMLSignRequests, stored.SAMLSignRequests),
		SAMLWantAssertionsSigned: pickBool(in.SAMLWantAssertionsSigned, stored.SAMLWantAssertionsSigned),
		SAMLMetadataURL:          pickStr(in.SAMLMetadataURL, stored.SAMLMetadataURL),
	}
}

type ssoBindingView struct {
	ID           int64  `json:"id"`
	DomainID     int64  `json:"domain_id"`
	Domain       string `json:"domain"`
	ProviderID   int64  `json:"provider_id"`
	ProviderSlug string `json:"provider_slug"`
	ProviderName string `json:"provider_name"`
	ProviderType string `json:"provider_type"`
	EnforceSSO   bool   `json:"enforce_sso"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

func viewOfSSOBinding(b directory.SSODomainBinding) ssoBindingView {
	return ssoBindingView{
		ID:           b.ID,
		DomainID:     b.DomainID,
		Domain:       b.Domain,
		ProviderID:   b.ProviderID,
		ProviderSlug: b.ProviderSlug,
		ProviderName: b.ProviderName,
		ProviderType: b.ProviderType,
		EnforceSSO:   b.EnforceSSO,
		Enabled:      b.Enabled,
		CreatedAt:    b.CreatedAt,
		UpdatedAt:    b.UpdatedAt,
	}
}

type ssoBindingInput struct {
	DomainID   int64  `json:"domain_id"`
	Domain     string `json:"domain"`
	ProviderID int64  `json:"provider_id"`
	EnforceSSO *bool  `json:"enforce_sso"`
	Enabled    *bool  `json:"enabled"`
}

func (s *Server) ensureSAMLSPKeyPair(p *directory.SSOProvider) error {
	if !strings.EqualFold(p.ProviderType, "saml2") {
		return nil
	}
	if strings.TrimSpace(p.SAMLSPCertPEM) != "" && strings.TrimSpace(p.SAMLSPKeyPEM) != "" {
		return nil
	}
	cert, key, err := sso.GenerateSAMLSPKeyPair("urn:hermex:sso:" + strings.TrimSpace(p.Slug))
	if err != nil {
		return err
	}
	p.SAMLSPCertPEM = cert
	p.SAMLSPKeyPEM = key
	return nil
}

func (s *Server) failSSOProviderWrite(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, directory.ErrSSOProviderSlug):
		s.fail(w, "SSO provider slug must contain [a-z0-9-] and be unique", err, http.StatusConflict)
	case errors.Is(err, directory.ErrSSOProviderConfig):
		s.fail(w, "invalid SSO provider configuration or URL", err, http.StatusBadRequest)
	default:
		s.fail(w, "could not save the SSO provider", err, http.StatusBadRequest)
	}
}

func (s *Server) loadSSOProvider(w http.ResponseWriter, r *http.Request) (directory.SSOProvider, bool) {
	id, ok := pathID(w, r, "provider")
	if !ok {
		return directory.SSOProvider{}, false
	}
	p, found, err := s.dir.GetSSOProvider(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return p, false
	}
	if !found {
		http.Error(w, "no such SSO provider", http.StatusNotFound)
		return p, false
	}
	return p, true
}

func (s *Server) handleListSSOProviders(w http.ResponseWriter, req *http.Request) {
	if req == nil {
		return
	}
	list, err := s.dir.ListSSOProviders()
	if err != nil {
		s.fail(w, "could not list SSO providers", err, http.StatusInternalServerError)
		return
	}
	out := make([]ssoProviderView, len(list))
	for i := range list {
		out[i] = viewOfSSOProvider(list[i])
	}
	writeJSON(w, out)
}

func (s *Server) handleGetSSOProvider(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadSSOProvider(w, r)
	if !ok {
		return
	}
	writeJSON(w, viewOfSSOProvider(p))
}

func (s *Server) handleCreateSSOProvider(w http.ResponseWriter, r *http.Request) {
	var in ssoProviderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	p := in.toModel()
	if err := s.ensureSAMLSPKeyPair(&p); err != nil {
		s.fail(w, "failed to generate SAML SP keypair", err, http.StatusInternalServerError)
		return
	}
	id, err := s.dir.CreateSSOProvider(p)
	if err != nil {
		s.failSSOProviderWrite(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateSSOProvider(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.loadSSOProvider(w, r)
	if !ok {
		return
	}
	var in ssoProviderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	p := mergeSSOProviderUpdate(stored, in)
	if err := s.ensureSAMLSPKeyPair(&p); err != nil {
		s.fail(w, "failed to generate SAML SP keypair", err, http.StatusInternalServerError)
		return
	}
	if _, err := s.dir.UpdateSSOProvider(p); err != nil {
		s.failSSOProviderWrite(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteSSOProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "provider")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteSSOProvider(id)
	if err != nil {
		s.fail(w, "could not delete SSO provider", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such SSO provider", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) importSAMLMetadataIntoProvider(r *http.Request, p *directory.SSOProvider, xmlStr, metaURL string) error {
	if s.ssoMgr == nil {
		return errors.New("SSO manager unavailable")
	}
	var meta sso.SAMLIdPMetadata
	var err error
	if strings.TrimSpace(xmlStr) != "" {
		meta, err = sso.ParseSAMLIdPMetadata([]byte(xmlStr))
	} else if strings.TrimSpace(metaURL) != "" {
		meta, err = s.ssoMgr.FetchSAMLIdPMetadata(r.Context(), metaURL)
		if err == nil {
			p.SAMLMetadataURL = strings.TrimSpace(metaURL)
		}
	} else {
		return errors.New("metadata_xml or metadata_url is required")
	}
	if err != nil {
		return err
	}
	p.SAMLIdPEntityID = meta.EntityID
	p.SAMLSSOURL = meta.SSOURL
	p.SAMLSLOURL = meta.SLOURL
	p.SAMLIdPCertsPEM = meta.CertsPEM
	if _, uErr := s.dir.UpdateSSOProvider(*p); uErr != nil {
		return uErr
	}
	return nil
}

func (s *Server) handleImportSSOMetadata(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadSSOProvider(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(p.ProviderType, "saml2") {
		http.Error(w, "metadata import is only valid for saml2 providers", http.StatusBadRequest)
		return
	}
	var in struct {
		MetadataXML string `json:"metadata_xml"`
		MetadataURL string `json:"metadata_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if err := s.importSAMLMetadataIntoProvider(r, &p, in.MetadataXML, in.MetadataURL); err != nil {
		s.fail(w, "could not import SAML IdP metadata", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, viewOfSSOProvider(p))
}

func (s *Server) handleRotateSSOSPKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadSSOProvider(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(p.ProviderType, "saml2") {
		http.Error(w, "SP key rotation is only valid for saml2 providers", http.StatusBadRequest)
		return
	}
	cert, key, err := sso.GenerateSAMLSPKeyPair(s.webmailSPURLs(r, p.Slug).EntityID)
	if err != nil {
		s.fail(w, "could not generate SAML SP keypair", err, http.StatusInternalServerError)
		return
	}
	p.SAMLSPCertPEM = cert
	p.SAMLSPKeyPEM = key
	if _, err := s.dir.UpdateSSOProvider(p); err != nil {
		s.failSSOProviderWrite(w, err)
		return
	}
	writeJSON(w, viewOfSSOProvider(p))
}

func (s *Server) resolveSSOBindingDomainID(domainID int64, domainName string) (int64, error) {
	if domainID > 0 {
		return domainID, nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return 0, err
	}
	target := strings.ToLower(strings.TrimSpace(domainName))
	for i := range domains {
		if strings.EqualFold(domains[i].Name, target) {
			return domains[i].ID, nil
		}
	}
	return 0, nil
}

func (s *Server) handleListSSOBindings(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	all, err := s.dir.ListSSODomainBindings(0)
	if err != nil {
		s.fail(w, "could not list SSO domain bindings", err, http.StatusInternalServerError)
		return
	}
	out := make([]ssoBindingView, 0, len(all))
	for i := range all {
		allowed, aErr := s.oauthBindingAllowed(cl.UserID, all[i].DomainID, false)
		if aErr != nil {
			s.fail(w, "server error", aErr, http.StatusInternalServerError)
			return
		}
		if allowed {
			out = append(out, viewOfSSOBinding(all[i]))
		}
	}
	writeJSON(w, out)
}

func (s *Server) loadAuthorizedSSOBinding(w http.ResponseWriter, r *http.Request, write bool) (directory.SSODomainBinding, bool) {
	id, ok := pathID(w, r, "binding")
	if !ok {
		return directory.SSODomainBinding{}, false
	}
	b, found, err := s.dir.GetSSODomainBinding(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return b, false
	}
	if !found {
		http.Error(w, "no such SSO domain binding", http.StatusNotFound)
		return b, false
	}
	cl := claimsOf(r)
	allowed, aErr := s.oauthBindingAllowed(cl.UserID, b.DomainID, write)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return b, false
	}
	if !allowed {
		http.Error(w, "forbidden: binding belongs to another administrative domain", http.StatusForbidden)
		return b, false
	}
	return b, true
}

func (s *Server) handleGetSSOBinding(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadAuthorizedSSOBinding(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, viewOfSSOBinding(b))
}

func (s *Server) handleCreateSSOBinding(w http.ResponseWriter, r *http.Request) {
	var in ssoBindingInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	domID, err := s.resolveSSOBindingDomainID(in.DomainID, in.Domain)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if domID <= 0 || in.ProviderID <= 0 {
		http.Error(w, "domain_id (or domain) and provider_id are required", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	allowed, aErr := s.oauthBindingAllowed(cl.UserID, domID, true)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: domain belongs to another administrative domain", http.StatusForbidden)
		return
	}
	id, err := s.dir.BindSSODomain(directory.SSODomainBinding{
		DomainID:   domID,
		ProviderID: in.ProviderID,
		EnforceSSO: pickBool(in.EnforceSSO, false),
		Enabled:    pickBool(in.Enabled, true),
	})
	if err != nil {
		s.failSSOBindingWrite(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateSSOBinding(w http.ResponseWriter, r *http.Request) {
	stored, ok := s.loadAuthorizedSSOBinding(w, r, true)
	if !ok {
		return
	}
	var in ssoBindingInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if in.ProviderID > 0 {
		stored.ProviderID = in.ProviderID
	}
	stored.EnforceSSO = pickBool(in.EnforceSSO, stored.EnforceSSO)
	stored.Enabled = pickBool(in.Enabled, stored.Enabled)
	if _, err := s.dir.UpdateSSODomainBinding(stored); err != nil {
		s.failSSOBindingWrite(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteSSOBinding(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadAuthorizedSSOBinding(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteSSODomainBinding(b.ID)
	if err != nil {
		s.fail(w, "could not delete SSO domain binding", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such SSO domain binding", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) failSSOBindingWrite(w http.ResponseWriter, err error) {
	if errors.Is(err, directory.ErrSSODomainBound) {
		s.fail(w, "this domain already has an SSO binding", err, http.StatusConflict)
		return
	}
	s.fail(w, "could not save the SSO domain binding", err, http.StatusBadRequest)
}
