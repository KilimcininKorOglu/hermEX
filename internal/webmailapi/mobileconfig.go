package webmailapi

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mobileconfig"
)

// SetMobileConfigTLSFiles sets optional PEM fallback paths for .mobileconfig signing
// when the directory's tls_certs table has no matching certificate.
func (s *Server) SetMobileConfigTLSFiles(certFile, keyFile string) {
	s.mobileConfigTLSCert = strings.TrimSpace(certFile)
	s.mobileConfigTLSKey = strings.TrimSpace(keyFile)
}

type deviceSetupProtocol struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"`
	Username string `json:"username"`
	Path     string `json:"path,omitempty"`
}

type deviceSetupResponse struct {
	Email               string                `json:"email"`
	DisplayName         string                `json:"display_name,omitempty"`
	Domain              string                `json:"domain"`
	Hostname            string                `json:"hostname"`
	MobileConfigEnabled bool                  `json:"mobileconfig_enabled"`
	AllowUnsigned       bool                  `json:"allow_unsigned"`
	SigningReady        bool                  `json:"signing_ready"`
	TwoFactorEnabled    bool                  `json:"two_factor_enabled"`
	AppPasswordCount    int                   `json:"app_password_count"`
	OAuthAvailable      bool                  `json:"oauth_available"`
	OAuthRequired       bool                  `json:"oauth_required"`
	Protocols           []deviceSetupProtocol `json:"protocols"`
	URLs                map[string]string     `json:"urls"`
}

func (s *Server) handleGetDeviceSetup(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	domain, targetDom, mcEnabled := s.lookupUserMobileConfigDomain(c.Email)
	allowUnsigned := s.lookupAllowUnsigned()
	signingReady := s.hasMobileConfigSigningCert()
	avail, reqOAuth := s.lookupUserOAuthStatus(targetDom)
	twoFA := s.userHasSecondFactor(c.Email)
	appPwdCount := s.userAppPasswordCount(c.Email)
	displayName := s.lookupUserDisplayName(c.Email)
	escEmail := url.QueryEscape(c.Email)
	host := s.hostname
	resp := deviceSetupResponse{
		Email:               c.Email,
		DisplayName:         displayName,
		Domain:              domain,
		Hostname:            host,
		MobileConfigEnabled: mcEnabled,
		AllowUnsigned:       allowUnsigned,
		SigningReady:        signingReady,
		TwoFactorEnabled:    twoFA,
		AppPasswordCount:    appPwdCount,
		OAuthAvailable:      avail,
		OAuthRequired:       reqOAuth,
		Protocols:           buildDeviceSetupProtocols(host, c.Email),
		URLs: map[string]string{
			"autoconfig":        "https://" + host + "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=" + escEmail,
			"autodiscover":      "https://" + host + "/autodiscover/autodiscover.xml",
			"mobileconfigSuite": "/api/v1/device-setup/mobileconfig?mode=suite",
			"mobileconfigEAS":   "/api/v1/device-setup/mobileconfig?mode=eas",
		},
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDownloadMobileConfig(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	domain, targetDom, mcEnabled := s.lookupUserMobileConfigDomain(c.Email)
	if !mcEnabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "mobileconfig profiles are disabled for this domain"})
		return
	}
	certPEM, keyPEM, err := s.resolveMobileConfigCert()
	if err != nil {
		logError("mobileconfig-cert", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load signing certificate"})
		return
	}
	res, err := s.buildUserMobileConfig(r, c.Email, domain, targetDom, certPEM, keyPEM)
	if err != nil {
		s.writeMobileConfigErr(w, c.Email, err)
		return
	}
	mobileconfig.WriteHTTPResponse(w, res)
}

func (s *Server) buildUserMobileConfig(r *http.Request, email, domain, targetDom, certPEM, keyPEM string) (mobileconfig.BuildResult, error) {
	q := r.URL.Query()
	var comps []string
	if raw := strings.TrimSpace(q.Get("components")); raw != "" {
		comps = []string{raw}
	}
	avail, reqOAuth := s.lookupUserOAuthStatus(targetDom)
	allowUnsigned := s.lookupAllowUnsigned()
	in := mobileconfig.ProfileInput{
		Email:             email,
		DisplayName:       s.lookupUserDisplayName(email),
		Domain:            domain,
		Hostname:          s.hostname,
		Organization:      domain,
		Mode:              q.Get("mode"),
		Components:        comps,
		AuthMode:          q.Get("auth"),
		Platform:          q.Get("platform"),
		OAuthAvailable:    avail,
		OAuthRequired:     reqOAuth,
		OAuthAuthorizeURL: "https://" + s.hostname + "/oauth2/authorize",
		OAuthTokenURL:     "https://" + s.hostname + "/oauth2/token",
	}
	return mobileconfig.BuildProfile(in, certPEM, keyPEM, allowUnsigned)
}

func (s *Server) writeMobileConfigErr(w http.ResponseWriter, email string, err error) {
	if errors.Is(err, mobileconfig.ErrInvalidInput) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid profile request"})
		return
	}
	if errors.Is(err, mobileconfig.ErrNoSigningCert) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signing certificate unavailable"})
		return
	}
	logError("mobileconfig-build", err, logging.Fields{"user": email})
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not build mobileconfig profile"})
}

func buildDeviceSetupProtocols(host, email string) []deviceSetupProtocol {
	principal := "/dav/principals/" + email + "/"
	return []deviceSetupProtocol{
		{ID: "imap", Host: host, Port: 993, Security: "SSL/TLS", Username: email},
		{ID: "smtp", Host: host, Port: 465, Security: "SSL/TLS", Username: email},
		{ID: "smtp_starttls", Host: host, Port: 587, Security: "STARTTLS", Username: email},
		{ID: "pop3", Host: host, Port: 995, Security: "SSL/TLS", Username: email},
		{ID: "caldav", Host: host, Port: 443, Security: "HTTPS", Username: email, Path: principal},
		{ID: "carddav", Host: host, Port: 443, Security: "HTTPS", Username: email, Path: principal},
		{ID: "eas", Host: host, Port: 443, Security: "HTTPS", Username: email, Path: "/Microsoft-Server-ActiveSync"},
		{ID: "jmap", Host: host, Port: 443, Security: "HTTPS", Username: email, Path: "/.well-known/jmap"},
		{ID: "sieve", Host: host, Port: 4190, Security: "STARTTLS", Username: email},
	}
}

func (s *Server) lookupUserMobileConfigDomain(email string) (reqDomain, targetDomain string, enabled bool) {
	idx := strings.LastIndexByte(email, '@')
	if idx <= 0 || idx >= len(email)-1 {
		return "", "", false
	}
	reqDomain = strings.ToLower(email[idx+1:])
	targetDomain = reqDomain
	lister, ok := s.auth.(interface {
		ListDomains() ([]directory.DomainInfo, error)
	})
	if !ok {
		return reqDomain, targetDomain, true
	}
	domains, err := lister.ListDomains()
	if err != nil {
		logError("mobileconfig-domains", err, logging.Fields{"user": email})
		return reqDomain, targetDomain, false
	}
	for _, d := range domains {
		if d.Status == 0 && strings.EqualFold(d.Name, reqDomain) {
			return reqDomain, d.Name, d.MobileConfigEnabled
		}
	}
	return reqDomain, targetDomain, false
}

func (s *Server) lookupAllowUnsigned() bool {
	sr, ok := s.auth.(interface {
		GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error)
	})
	if !ok {
		return false
	}
	st, _, err := sr.GetMobileConfigSettings()
	if err != nil {
		logError("mobileconfig-settings", err, logging.Fields{})
		return false
	}
	return st.AllowUnsigned
}

func (s *Server) resolveMobileConfigCert() (string, string, error) {
	var loader mobileconfig.CertLoader
	if cl, ok := s.auth.(mobileconfig.CertLoader); ok {
		loader = cl
	}
	certPEM, keyPEM, found, err := mobileconfig.ResolveSigningCert(loader, s.hostname, s.mobileConfigTLSCert, s.mobileConfigTLSKey)
	if err != nil || !found {
		return "", "", err
	}
	return certPEM, keyPEM, nil
}

func (s *Server) hasMobileConfigSigningCert() bool {
	certPEM, keyPEM, err := s.resolveMobileConfigCert()
	return err == nil && certPEM != "" && keyPEM != ""
}

func (s *Server) lookupUserOAuthStatus(domain string) (available, required bool) {
	oa, ok := s.auth.(interface {
		OAuthDomainStatus(string) (bool, bool)
	})
	if !ok {
		return false, false
	}
	return oa.OAuthDomainStatus(domain)
}

func (s *Server) lookupUserDisplayName(email string) string {
	pr, ok := s.auth.(interface {
		GetUserProperties(string) (map[uint32]string, error)
	})
	if !ok {
		return ""
	}
	props, err := pr.GetUserProperties(email)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(props[uint32(mapi.PrDisplayName)])
}

func (s *Server) userHasSecondFactor(email string) bool {
	on, err := s.secondFactorEnabled(email)
	if err != nil {
		return false
	}
	if on {
		return true
	}
	ws, ok := s.webauthnStore()
	if !ok {
		return false
	}
	creds, err := ws.ListWebAuthnCredentials(email)
	return err == nil && len(creds) > 0
}

func (s *Server) userAppPasswordCount(email string) int {
	st, ok := s.appPasswords()
	if !ok {
		return 0
	}
	list, err := st.ListAppPasswords(email)
	if err != nil {
		return 0
	}
	return len(list)
}
