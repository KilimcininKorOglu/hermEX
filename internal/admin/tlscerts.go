package admin

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// validateTLSCert checks an uploaded certificate/key pair before it is stored: the
// key must match the certificate, the leaf must parse, and it must not already be
// expired. It returns the leaf's expiry (unix ms) and DNS names for display, so a
// bad upload is rejected at the panel rather than failing later on the listener.
func validateTLSCert(certPEM, keyPEM string) (notAfter int64, dnsNames []string, err error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return 0, nil, fmt.Errorf("the certificate and key are not a valid pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return 0, nil, fmt.Errorf("the leaf certificate could not be parsed: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return 0, nil, fmt.Errorf("the certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	return leaf.NotAfter.UnixMilli(), leaf.DNSNames, nil
}

// certCoversName reports whether a certificate's DNS names cover the SNI name it
// is to be stored under, which is the name every client asking for it will check.
// A wildcard name must appear as itself; a plain name matches itself or a wildcard
// one label above it (RFC 6125 6.4.3).
func certCoversName(dnsNames []string, name string) bool {
	_, parent, hasParent := strings.Cut(name, ".")
	for _, dn := range dnsNames {
		dn = strings.ToLower(dn)
		if dn == name || (hasParent && !strings.HasPrefix(name, "*.") && dn == "*."+parent) {
			return true
		}
	}
	return false
}

// tlsCertView is a stored certificate's row for the panel: its SNI name (blank is
// the default) and a human expiry date.
type tlsCertView struct {
	Name    string
	Expires stamp
	// Left is how long the certificate stays valid: "tls.daysLeft" with the
	// count, or "tls.expired".
	Left string
	// Soon marks a certificate that expires within certWarnDays or has expired.
	Soon bool
}

// certWarnDays is how close to its expiry a certificate is flagged. An ACME
// certificate renews 30 days ahead, so one inside this window has missed a
// renewal.
const certWarnDays = 21

// certView renders one stored certificate's expiry.
func certView(c clock, name string, notAfterMs int64) tlsCertView {
	exp := time.UnixMilli(notAfterMs)
	days := int64(exp.Sub(c.now) / (24 * time.Hour))
	left := msg("tls.daysLeft", itoa(days))
	if !exp.After(c.now) {
		left = "tls.expired"
	}
	return tlsCertView{Name: name, Expires: c.at(exp), Left: left, Soon: days < certWarnDays}
}

// tlsCertsPageData builds the TLS-certificates page model: the certificate mode and
// ACME account settings, the stored certificates, and a notice line.
func (s *Server) tlsCertsPageData(r *http.Request, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{"Nav": "tls", "CSRF": csrfCookieValue(r), "Notice": notice, "ReadFailed": failed}
	s.addTLSCertViews(data, requestClock(r))
	settings, _, err := s.dir.GetTLSSettings()
	if s.noteRead(failed, "mode", "what.certMode", err) {
		data["Mode"], data["ACMEEmail"] = settings.Mode, settings.ACMEEmail
		data["ACMECAURL"], data["ACMEAgreed"] = settings.ACMECAURL, settings.ACMEAgreed
	}
	sts, _, err := s.dir.GetMTASTSSettings()
	if s.noteRead(failed, "mtasts", "what.mtasts", err) {
		data["MTASTSEnabled"], data["MTASTSMode"], data["MTASTSMaxAge"] = sts.Enabled, sts.Mode, sts.MaxAge
	}
	return data
}

// addTLSCertViews lists the stored certificates on a page-data map, or reports
// that they could not be read, which the table must not show as none stored.
func (s *Server) addTLSCertViews(data map[string]any, c clock) {
	infos, err := s.dir.ListTLSCerts()
	if err != nil {
		data["CertsError"] = s.notice("tls.certsUnread", err)
		return
	}
	views := make([]tlsCertView, len(infos))
	for i, info := range infos {
		views[i] = certView(c, info.Name, info.NotAfter)
	}
	data["Certs"] = views
}

// handleUITLSSettings saves the certificate mode and ACME account settings. In acme
// mode the gateway obtains and renews Let's Encrypt certificates automatically; in
// manual mode it serves operator-uploaded certificates. Switching mode is structural,
// so it applies when the gateway next starts (the certificate contents still
// hot-reload without a restart).
func (s *Server) handleUITLSSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	oldSettings, _, oldErr := s.dir.GetTLSSettings()
	mode := strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
	if mode != "acme" {
		mode = "manual"
	}
	settings := directory.TLSSettings{
		Mode:       mode,
		ACMEEmail:  strings.TrimSpace(r.FormValue("acme_email")),
		ACMECAURL:  strings.TrimSpace(r.FormValue("acme_ca_url")),
		ACMEAgreed: r.FormValue("acme_agreed") == "on",
	}
	if mode == "acme" {
		if settings.ACMEEmail == "" {
			s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.acmeNoEmail")))
			return
		}
		if !settings.ACMEAgreed {
			s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.acmeNoAgree")))
			return
		}
		// A blank CA URL silently defaults to Let's Encrypt production, so a
		// misconfigured switch would burn the real rate limit across every tenant
		// name. Require an explicit directory URL so the choice of production vs.
		// staging is deliberate.
		if settings.ACMECAURL == "" {
			s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.acmeNoURL")))
			return
		}
	}
	if err := s.dir.SetTLSSettings(settings); err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.modeFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "tls_mode", logging.Fields{"old_mode": auditOld(oldSettings.Mode, oldErr), "new_mode": settings.Mode})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.modeSaved")))
}

// handleUIMTASTSSettings saves the MTA-STS publishing settings. When enabled, the
// gateway serves this server's policy at mta-sts.<domain> and the domain-detail page
// prescribes the records a domain owner publishes. Enforce mode is gated behind an
// explicit confirmation: a sender refuses delivery to a non-validated MX, so a
// certificate problem under enforce loses inbound mail, testing mode reports failures
// but still delivers, the safe default.
func (s *Server) handleUIMTASTSSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	oldSTS, _, oldErr := s.dir.GetMTASTSSettings()
	st, refusal := mtastsFromForm(r)
	if refusal != "" {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(refusal)))
		return
	}
	enabled, mode := st.Enabled, st.Mode
	if err := s.dir.SetMTASTSSettings(st); err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.mtastsFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "mtasts", logging.Fields{
		"old_enabled": auditOld(oldSTS.Enabled, oldErr), "new_enabled": enabled,
		"old_mode": auditOld(oldSTS.Mode, oldErr), "new_mode": mode,
	})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.mtastsSaved")))
}

// mtastsFromForm reads the MTA-STS form, returning the message key of the refusal
// when the form cannot be saved. A blank max age takes the default; anything else
// must be a whole number of seconds within RFC 8461's range, never silently swapped
// for the default. Enforce needs its explicit confirmation.
func mtastsFromForm(r *http.Request) (directory.MTASTSSettings, string) {
	st := directory.MTASTSSettings{
		Enabled: r.FormValue("mtasts_enabled") == "on",
		Mode:    strings.ToLower(strings.TrimSpace(r.FormValue("mtasts_mode"))),
		MaxAge:  formInt(r, "mtasts_max_age"),
	}
	if st.Mode != "enforce" && st.Mode != "none" {
		st.Mode = "testing"
	}
	if st.MaxAge == 0 {
		st.MaxAge = directory.MTASTSDefaultMaxAge
	}
	if st.MaxAge < 1 || st.MaxAge > directory.MTASTSMaxMaxAge {
		return st, "tls.maxAgeInvalid"
	}
	if st.Enabled && st.Mode == "enforce" && r.FormValue("mtasts_enforce_confirm") != "on" {
		return st, "tls.enforceNeedsConfirm"
	}
	return st, ""
}

// handleUITLSCerts renders the TLS-certificates page (system administrators only).
func (s *Server) handleUITLSCerts(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	s.render(w, r, "tls_certs.html", s.tlsCertsPageData(r, panelNotice{}))
}

// handleUITLSCertUpload validates an uploaded certificate/key pair and stores it,
// keyed by an optional SNI name ("" is the default). The listeners pick it up on
// their next poll, so an operator's upload, or a renewal, applies without a
// restart.
func (s *Server) handleUITLSCertUpload(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	certPEM := strings.TrimSpace(r.FormValue("cert")) + "\n"
	keyPEM := strings.TrimSpace(r.FormValue("key")) + "\n"
	notAfter, dnsNames, err := validateTLSCert(certPEM, keyPEM)
	if err == nil && name != "" && !certCoversName(dnsNames, name) {
		err = fmt.Errorf("the certificate does not cover %q; it names %s", name, strings.Join(dnsNames, ", "))
	}
	if err != nil {
		// validateTLSCert describes the file the operator just pasted (not a pair,
		// unparseable leaf, already expired), not a server internal, and it is the
		// only thing telling them what to fix. It is shown rather than sanitized.
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(msg("tls.uploadRejected", err.Error()))))
		return
	}
	if err := s.dir.SetTLSCert(name, certPEM, keyPEM, notAfter); err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.storeFailed", err)))
		return
	}
	label := name
	if label == "" {
		label = "tls.default"
	}
	stored := msg("tls.storedNoNames", label)
	if len(dnsNames) > 0 {
		stored = msg("tls.storedNames", label, strings.Join(dnsNames, ", "))
	}
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice(stored)))
}

// handleUITLSCertDelete removes a stored certificate, after which the listeners
// fall back to the config-file certificate within a minute.
func (s *Server) handleUITLSCertDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	if err := s.dir.DeleteTLSCert(name); err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.deleteFailed", err)))
		return
	}
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.deleted")))
}
