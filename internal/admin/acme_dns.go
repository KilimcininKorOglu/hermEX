package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/tlscert/dns01"
)

func (s *Server) registerACMEDNSRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/tls/settings", s.protect(s.requireSystem(s.handleGetTLSSettingsAPI)))
	mux.Handle("PUT /admin/tls/settings", s.protect(s.requireSystem(s.handleSetTLSSettingsAPI)))
	mux.Handle("POST /admin/tls/acme/reconcile", s.protect(s.requireSystem(s.handleTriggerACMEReconcileAPI)))
	mux.Handle("GET /admin/tls/dns-providers", s.protect(s.requireSystem(s.handleListACMEDNSProviders)))
	mux.Handle("POST /admin/tls/dns-providers", s.protect(s.requireSystem(s.handleCreateACMEDNSProvider)))
	mux.Handle("GET /admin/tls/dns-providers/{id}", s.protect(s.requireSystem(s.handleGetACMEDNSProvider)))
	mux.Handle("PUT /admin/tls/dns-providers/{id}", s.protect(s.requireSystem(s.handleUpdateACMEDNSProvider)))
	mux.Handle("DELETE /admin/tls/dns-providers/{id}", s.protect(s.requireSystem(s.handleDeleteACMEDNSProvider)))
	mux.Handle("POST /admin/tls/dns-providers/{id}/test", s.protect(s.requireSystem(s.handleTestACMEDNSProvider)))
	mux.Handle("PUT /admin/domains/{domainID}/acme-dns", s.protect(s.requireSystem(s.handleSetDomainACMEDNS)))

	mux.HandleFunc("POST /admin/ui/tls/acme/reconcile", s.handleUITriggerACMEReconcile)
	mux.HandleFunc("POST /admin/ui/tls/dns-providers", s.handleUICreateACMEDNSProvider)
	mux.HandleFunc("POST /admin/ui/tls/dns-providers/{id}/test", s.handleUITestACMEDNSProvider)
	mux.HandleFunc("POST /admin/ui/tls/dns-providers/{id}/delete", s.handleUIDeleteACMEDNSProvider)
}

func redactACMEDNSProvider(p directory.ACMEDNSProvider) directory.ACMEDNSProvider {
	p.Credentials = nil
	return p
}

func redactACMEDNSProviders(in []directory.ACMEDNSProvider) []directory.ACMEDNSProvider {
	out := make([]directory.ACMEDNSProvider, len(in))
	for i := range in {
		out[i] = redactACMEDNSProvider(in[i])
	}
	return out
}

type tlsSettingsInput struct {
	Mode          string `json:"mode"`
	ACMEEmail     string `json:"acme_email,omitempty"`
	ACMECAURL     string `json:"acme_ca_url,omitempty"`
	ACMEAgreed    *bool  `json:"acme_agreed,omitempty"`
	ACMEChallenge string `json:"acme_challenge,omitempty"`
	ACMEWildcard  *bool  `json:"acme_wildcard,omitempty"`
	SMIMECipher   string `json:"smime_cipher,omitempty"`
	PQCEnabled    *bool  `json:"pqc_enabled,omitempty"`
}

type acmeDNSProviderInput struct {
	Name                      string            `json:"name"`
	Provider                  string            `json:"provider"`
	IsDefault                 bool              `json:"is_default"`
	Enabled                   *bool             `json:"enabled,omitempty"`
	DomainPatterns            []string          `json:"domain_patterns,omitempty"`
	Config                    map[string]string `json:"config,omitempty"`
	Credentials               map[string]string `json:"credentials,omitempty"`
	ClearCredentials          bool              `json:"clear_credentials,omitempty"`
	OverrideDomain            *string           `json:"override_domain,omitempty"`
	Resolvers                 []string          `json:"resolvers,omitempty"`
	TTLSeconds                int               `json:"ttl_seconds,omitempty"`
	PropagationDelaySeconds   int               `json:"propagation_delay_seconds,omitempty"`
	PropagationTimeoutSeconds int               `json:"propagation_timeout_seconds,omitempty"`
}

type domainACMEDNSInput struct {
	ProviderID *int64 `json:"acme_dns_provider_id"`
	Wildcard   *bool  `json:"acme_wildcard"`
}

func (s *Server) handleGetTLSSettingsAPI(w http.ResponseWriter, _ *http.Request) {
	st, _, err := s.dir.GetTLSSettings()
	if err != nil {
		s.fail(w, "could not load TLS settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetTLSSettingsAPI(w http.ResponseWriter, r *http.Request) {
	var in tlsSettingsInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, _, err := s.dir.GetTLSSettings()
	if err != nil {
		s.fail(w, "could not read TLS settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeTLSSettingsInput(cur, in)
	if err := s.dir.SetTLSSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetTLSSettings()
	if err != nil {
		s.fail(w, "could not re-read TLS settings", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "tls_settings.update", logging.Fields{
		"mode":           updated.Mode,
		"acme_challenge": updated.ACMEChallenge,
		"acme_wildcard":  updated.ACMEWildcard,
	})
	writeJSON(w, updated)
}

func mergeTLSSettingsInput(cur directory.TLSSettings, in tlsSettingsInput) directory.TLSSettings {
	if strings.TrimSpace(in.Mode) != "" {
		cur.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	}
	if strings.TrimSpace(in.ACMEEmail) != "" {
		cur.ACMEEmail = strings.TrimSpace(in.ACMEEmail)
	}
	if strings.TrimSpace(in.ACMECAURL) != "" {
		cur.ACMECAURL = strings.TrimSpace(in.ACMECAURL)
	}
	if in.ACMEAgreed != nil {
		cur.ACMEAgreed = *in.ACMEAgreed
	}
	if strings.TrimSpace(in.ACMEChallenge) != "" {
		cur.ACMEChallenge = strings.ToLower(strings.TrimSpace(in.ACMEChallenge))
	}
	if in.ACMEWildcard != nil {
		cur.ACMEWildcard = *in.ACMEWildcard
	}
	if strings.TrimSpace(in.SMIMECipher) != "" {
		cur.SMIMECipher = strings.ToLower(strings.TrimSpace(in.SMIMECipher))
	}
	if in.PQCEnabled != nil {
		cur.PQCEnabled = *in.PQCEnabled
	}
	return cur
}

func (s *Server) handleTriggerACMEReconcileAPI(w http.ResponseWriter, r *http.Request) {
	ts, err := s.dir.TriggerACMEReconcile()
	if err != nil {
		s.fail(w, "could not trigger ACME reconcile", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "tls_acme.reconcile", logging.Fields{"requested_at": ts})
	writeJSON(w, map[string]any{"requested_at": ts})
}

func (s *Server) handleListACMEDNSProviders(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.dir.ListACMEDNSProviders()
	if err != nil {
		s.fail(w, "could not list ACME DNS providers", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, redactACMEDNSProviders(rows))
}

func (s *Server) handleGetACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	p, found, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		s.fail(w, "could not read ACME DNS provider", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "provider not found", http.StatusNotFound)
		return
	}
	writeJSON(w, redactACMEDNSProvider(p))
}

func (s *Server) handleCreateACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	var in acmeDNSProviderInput
	if !readJSON(w, r, &in) {
		return
	}
	id, err := s.dir.CreateACMEDNSProvider(providerFromInput(0, in))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, _, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		s.fail(w, "could not read created ACME DNS provider", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "acme_dns_provider.create", logging.Fields{"id": id, "name": created.Name, "provider": created.Provider})
	writeJSONStatus(w, http.StatusCreated, redactACMEDNSProvider(created))
}

func (s *Server) handleUpdateACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	var in acmeDNSProviderInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, found, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		s.fail(w, "could not read ACME DNS provider", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "provider not found", http.StatusNotFound)
		return
	}
	next := mergeProviderInput(cur, in)
	okUpd, err := s.dir.UpdateACMEDNSProvider(next, in.ClearCredentials)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !okUpd {
		http.Error(w, "provider not found", http.StatusNotFound)
		return
	}
	updated, _, gErr := s.dir.GetACMEDNSProvider(id)
	if gErr != nil {
		s.fail(w, "could not read updated ACME DNS provider", gErr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "acme_dns_provider.update", logging.Fields{"id": id, "name": updated.Name, "provider": updated.Provider})
	writeJSON(w, redactACMEDNSProvider(updated))
}

func (s *Server) handleDeleteACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteACMEDNSProvider(id)
	if err != nil {
		s.fail(w, "could not delete ACME DNS provider", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "provider not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "acme_dns_provider.delete", logging.Fields{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	res, status, err := s.runACMEDNSProviderTest(r, id)
	if err != nil {
		if status == http.StatusNotFound {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		s.fail(w, "could not test ACME DNS provider", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func (s *Server) runACMEDNSProviderTest(r *http.Request, id int64) (map[string]any, int, error) {
	cfg, found, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if !found {
		return nil, http.StatusNotFound, errProviderNotFound
	}
	prov, bErr := dns01.Build(cfg)
	var testErr string
	ok := false
	if bErr != nil {
		testErr = bErr.Error()
	} else if vErr := prov.Verify(r.Context()); vErr != nil {
		testErr = vErr.Error()
	} else {
		ok = true
	}
	if recErr := s.dir.RecordACMEDNSProviderTest(id, ok, testErr); recErr != nil {
		return nil, http.StatusInternalServerError, recErr
	}
	s.auditAction(r, "acme_dns_provider.test", logging.Fields{"id": id, "ok": ok})
	return map[string]any{"id": id, "ok": ok, "error": testErr}, http.StatusOK, nil
}

var errProviderNotFound = http.ErrBodyNotAllowed

func init() {
	errProviderNotFound = &staticMsgError{"provider not found"}
}

type staticMsgError struct{ msg string }

func (e *staticMsgError) Error() string { return e.msg }

func (s *Server) handleSetDomainACMEDNS(w http.ResponseWriter, r *http.Request) {
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	var in domainACMEDNSInput
	if !readJSON(w, r, &in) {
		return
	}
	ok, err := s.dir.SetDomainACMEDNS(domID, in.ProviderID, in.Wildcard)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	dd, _, gErr := s.dir.GetDomain(domID)
	if gErr != nil {
		s.fail(w, "could not read updated domain", gErr, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_acme_dns.update", logging.Fields{"domain_id": domID, "provider_id": in.ProviderID})
	writeJSON(w, dd)
}

func (s *Server) handleUITriggerACMEReconcile(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ts, err := s.dir.TriggerACMEReconcile()
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.reconcileFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "tls_acme.reconcile", logging.Fields{"requested_at": ts})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.reconcileRequested")))
}

func (s *Server) handleUICreateACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	in, parseErr := acmeDNSInputFromForm(r)
	if parseErr != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(msg("tls.dnsProviderInvalid", parseErr.Error()))))
		return
	}
	id, err := s.dir.CreateACMEDNSProvider(providerFromInput(0, in))
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(msg("tls.dnsProviderInvalid", err.Error()))))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "acme_dns_provider.create", logging.Fields{"id": id, "name": in.Name, "provider": in.Provider})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.dnsProviderCreated")))
}

func (s *Server) handleUITestACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.dnsProviderNotFound")))
		return
	}
	res, status, tErr := s.runACMEDNSProviderTest(r, id)
	if tErr != nil {
		notice := s.failNotice("tls.dnsProviderTestFailed", tErr)
		if status == http.StatusNotFound {
			notice = errorNotice("tls.dnsProviderNotFound")
		}
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, notice))
		return
	}
	okVal, okIsBool := res["ok"].(bool)
	if okIsBool && okVal {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.dnsProviderTestOK")))
		return
	}
	errStr, errIsStr := res["error"].(string)
	if !errIsStr {
		errStr = "unknown verification error"
	}
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice(msg("tls.dnsProviderTestError", errStr))))
}

func (s *Server) handleUIDeleteACMEDNSProvider(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.dnsProviderNotFound")))
		return
	}
	deleted, err := s.dir.DeleteACMEDNSProvider(id)
	if err != nil {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, s.failNotice("tls.dnsProviderDeleteFailed", err)))
		return
	}
	if !deleted {
		s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, errorNotice("tls.dnsProviderNotFound")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "acme_dns_provider.delete", logging.Fields{"id": id})
	s.render(w, r, "tls-certs-panel", s.tlsCertsPageData(r, okNotice("tls.dnsProviderDeleted")))
}

func acmeDNSInputFromForm(r *http.Request) (acmeDNSProviderInput, error) {
	enabled := r.FormValue("enabled") != "off"
	cfg := map[string]string{}
	if err := decodeOptionalStringMap(r.FormValue("config_json"), cfg); err != nil {
		return acmeDNSProviderInput{}, err
	}
	creds := map[string]string{}
	if err := decodeOptionalStringMap(r.FormValue("credentials_json"), creds); err != nil {
		return acmeDNSProviderInput{}, err
	}
	overrideDomain := strings.TrimSpace(r.FormValue("override_domain"))
	return acmeDNSProviderInput{
		Name:                      strings.TrimSpace(r.FormValue("name")),
		Provider:                  strings.TrimSpace(r.FormValue("provider")),
		IsDefault:                 r.FormValue("is_default") == "on",
		Enabled:                   &enabled,
		DomainPatterns:            splitCSVOrLines(r.FormValue("domain_patterns")),
		Config:                    cfg,
		Credentials:               creds,
		OverrideDomain:            &overrideDomain,
		Resolvers:                 splitCSVOrLines(r.FormValue("resolvers")),
		TTLSeconds:                formInt(r, "ttl_seconds"),
		PropagationDelaySeconds:   formInt(r, "propagation_delay_seconds"),
		PropagationTimeoutSeconds: formInt(r, "propagation_timeout_seconds"),
	}, nil
}

func decodeOptionalStringMap(raw string, dst map[string]string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	return json.Unmarshal([]byte(trimmed), &dst)
}

func splitCSVOrLines(raw string) []string {
	var out []string
	repl := strings.NewReplacer(",", "\n", ";", "\n")
	for part := range strings.SplitSeq(repl.Replace(raw), "\n") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func providerFromInput(id int64, in acmeDNSProviderInput) directory.ACMEDNSProvider {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	overrideDomain := ""
	if in.OverrideDomain != nil {
		overrideDomain = *in.OverrideDomain
	}
	return directory.ACMEDNSProvider{
		ID:                        id,
		Name:                      in.Name,
		Provider:                  in.Provider,
		IsDefault:                 in.IsDefault,
		Enabled:                   enabled,
		DomainPatterns:            in.DomainPatterns,
		Config:                    in.Config,
		Credentials:               in.Credentials,
		OverrideDomain:            overrideDomain,
		Resolvers:                 in.Resolvers,
		TTLSeconds:                in.TTLSeconds,
		PropagationDelaySeconds:   in.PropagationDelaySeconds,
		PropagationTimeoutSeconds: in.PropagationTimeoutSeconds,
	}
}

func mergeProviderInput(cur directory.ACMEDNSProvider, in acmeDNSProviderInput) directory.ACMEDNSProvider {
	next := cur
	if strings.TrimSpace(in.Name) != "" {
		next.Name = in.Name
	}
	if strings.TrimSpace(in.Provider) != "" {
		next.Provider = in.Provider
	}
	next.IsDefault = in.IsDefault
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	mergeProviderInputDetails(&next, in)
	return next
}

func mergeProviderInputDetails(next *directory.ACMEDNSProvider, in acmeDNSProviderInput) {
	if in.DomainPatterns != nil {
		next.DomainPatterns = in.DomainPatterns
	}
	if in.Config != nil {
		next.Config = in.Config
	}
	next.Credentials = in.Credentials
	if in.OverrideDomain != nil {
		next.OverrideDomain = *in.OverrideDomain
	}
	if in.Resolvers != nil {
		next.Resolvers = in.Resolvers
	}
	if in.TTLSeconds != 0 {
		next.TTLSeconds = in.TTLSeconds
	}
	if in.PropagationDelaySeconds != 0 {
		next.PropagationDelaySeconds = in.PropagationDelaySeconds
	}
	if in.PropagationTimeoutSeconds != 0 {
		next.PropagationTimeoutSeconds = in.PropagationTimeoutSeconds
	}
}

func (s *Server) auditAction(r *http.Request, action string, details logging.Fields) {
	s.auditSettingChangeReq(r, claimsOf(r).Login, action, details)
}
