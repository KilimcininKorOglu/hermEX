package main

import (
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mobileconfig"
	"hermex/internal/serve"
)

const (
	mobileConfigPath          = "/mail/mobileconfig"
	mobileConfigWellKnownPath = "/.well-known/apple/mobileconfig"
)

type mobileConfigSettingsReader interface {
	GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error)
}

// withMobileConfig serves signed Apple .mobileconfig provisioning profiles for
// active hosted domains (and their aliases) with mobileconfig_enabled=true.
// It never embeds credentials and fails closed with 503 if no signing cert is
// available unless allow_unsigned is enabled.
func withMobileConfig(hostname, tlsCertFile, tlsKeyFile string, dir domainLister, logger *logging.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != mobileConfigPath && r.URL.Path != mobileConfigWellKnownPath {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		servePublicMobileConfig(w, r, hostname, tlsCertFile, tlsKeyFile, dir, logger)
	})
}

func servePublicMobileConfig(w http.ResponseWriter, r *http.Request, hostname, tlsCertFile, tlsKeyFile string, dir domainLister, logger *logging.Logger) {
	email := strings.TrimSpace(r.URL.Query().Get("emailaddress"))
	if email == "" {
		email = strings.TrimSpace(r.URL.Query().Get("email"))
	}
	domain, targetDom, ok, err := resolveMobileConfigDomain(dir, email)
	if err != nil {
		emitMobileConfigLog(logger, logging.LevelError, "mobileconfig.failed", r, err)
		http.Error(w, "mobileconfig unavailable", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no configuration", http.StatusNotFound)
		return
	}
	res, err := buildPublicMobileConfig(r, hostname, tlsCertFile, tlsKeyFile, dir, email, domain, targetDom)
	if err != nil {
		handleMobileConfigBuildErr(w, r, logger, err)
		return
	}
	mobileconfig.WriteHTTPResponse(w, res)
}

func resolveMobileConfigDomain(dir domainLister, email string) (reqDomain, targetDomain string, enabled bool, err error) {
	idx := strings.LastIndexByte(email, '@')
	if idx <= 0 || idx >= len(email)-1 {
		return "", "", false, nil
	}
	reqDomain = strings.ToLower(email[idx+1:])
	hosted, targetDom, err := resolveActiveAutoconfigDomain(dir, reqDomain)
	if err != nil || !hosted {
		return "", "", false, err
	}
	domains, err := dir.ListDomains()
	if err != nil {
		return "", "", false, err
	}
	for _, d := range domains {
		if d.Status == 0 && strings.EqualFold(d.Name, targetDom) {
			return reqDomain, targetDom, d.MobileConfigEnabled, nil
		}
	}
	return "", "", false, nil
}

func buildPublicMobileConfig(r *http.Request, hostname, tlsCertFile, tlsKeyFile string, dir domainLister, email, reqDomain, targetDom string) (mobileconfig.BuildResult, error) {
	q := r.URL.Query()
	var comps []string
	if raw := strings.TrimSpace(q.Get("components")); raw != "" {
		comps = []string{raw}
	}
	avail, reqOAuth := lookupMobileConfigOAuth(dir, targetDom)
	allowUnsigned, err := lookupMobileConfigAllowUnsigned(dir)
	if err != nil {
		return mobileconfig.BuildResult{}, err
	}
	var loader mobileconfig.CertLoader
	if cl, ok := dir.(mobileconfig.CertLoader); ok {
		loader = cl
	}
	certPEM, keyPEM, found, err := mobileconfig.ResolveSigningCert(loader, hostname, tlsCertFile, tlsKeyFile)
	if err != nil {
		return mobileconfig.BuildResult{}, err
	}
	if !found {
		certPEM, keyPEM = "", ""
	}
	in := mobileconfig.ProfileInput{
		Email:             email,
		Domain:            reqDomain,
		Hostname:          hostname,
		Organization:      reqDomain,
		Mode:              q.Get("mode"),
		Components:        comps,
		AuthMode:          q.Get("auth"),
		Platform:          q.Get("platform"),
		OAuthAvailable:    avail,
		OAuthRequired:     reqOAuth,
		OAuthAuthorizeURL: "https://" + hostname + "/oauth2/authorize",
		OAuthTokenURL:     "https://" + hostname + "/oauth2/token",
	}
	return mobileconfig.BuildProfile(in, certPEM, keyPEM, allowUnsigned)
}

func lookupMobileConfigOAuth(dir domainLister, domain string) (available, required bool) {
	oa, ok := dir.(oauthStatusLookup)
	if !ok {
		return false, false
	}
	return oa.OAuthDomainStatus(domain)
}

func lookupMobileConfigAllowUnsigned(dir domainLister) (bool, error) {
	sr, ok := dir.(mobileConfigSettingsReader)
	if !ok {
		return false, nil
	}
	st, _, err := sr.GetMobileConfigSettings()
	if err != nil {
		return false, err
	}
	return st.AllowUnsigned, nil
}

func handleMobileConfigBuildErr(w http.ResponseWriter, r *http.Request, logger *logging.Logger, err error) {
	if errors.Is(err, mobileconfig.ErrInvalidInput) {
		http.Error(w, "invalid profile request", http.StatusBadRequest)
		return
	}
	if errors.Is(err, mobileconfig.ErrNoSigningCert) {
		emitMobileConfigLog(logger, logging.LevelWarn, "mobileconfig.no_cert", r, err)
		http.Error(w, "signing certificate unavailable", http.StatusServiceUnavailable)
		return
	}
	emitMobileConfigLog(logger, logging.LevelError, "mobileconfig.sign_failed", r, err)
	http.Error(w, "mobileconfig unavailable", http.StatusInternalServerError)
}

func emitMobileConfigLog(logger *logging.Logger, level logging.Level, name string, r *http.Request, err error) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level:      level,
		Subsystem:  logging.Gateway,
		Name:       name,
		RemoteAddr: serve.ClientAddr(r),
		Err:        err.Error(),
	})
}
