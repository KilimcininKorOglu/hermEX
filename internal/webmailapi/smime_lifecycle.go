package webmailapi

import (
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/observability"
	"hermex/internal/smimelife"
)

// SMIMELifecycleDirectory supplies profile resolution and certificate lifecycle records to webmailapi.
type SMIMELifecycleDirectory interface {
	smimelife.ManagerDirectory
	ListDomains() ([]directory.DomainInfo, error)
}

// SetSMIMELifecycle enables user-facing S/MIME certificate lifecycle status and renewal endpoints.
func (s *Server) SetSMIMELifecycle(dir SMIMELifecycleDirectory) {
	s.smimeLife = dir
}

func (s *Server) userDomainIDForEmail(email string) int64 {
	if s.smimeLife == nil {
		return 0
	}
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok || dom == "" {
		return 0
	}
	doms, err := s.smimeLife.ListDomains()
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

func (s *Server) handleGetSMIMELifecycle(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.smimeLife == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "hasProfile": false})
		return
	}
	domID := s.userDomainIDForEmail(c.Email)
	prof, hasProf, perr := s.smimeLife.ResolveEffectiveSMIMEIssuer(domID)
	cert, hasCert, cerr := s.smimeLife.GetSMIMEUserCertByUsername(c.Email)
	if perr != nil || cerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lifecycle status unavailable"})
		return
	}
	resp := map[string]any{
		"enabled":    hasProf,
		"hasProfile": hasProf,
		"hasCert":    hasCert,
	}
	if hasProf {
		resp["profile"] = map[string]any{
			"id":              prof.ID,
			"name":            prof.Name,
			"protocol":        prof.Protocol,
			"autoEnroll":      prof.AutoEnroll,
			"autoRenew":       prof.AutoRenew,
			"renewBeforeDays": prof.RenewBeforeDays,
			"keyAlgorithm":    prof.KeyAlgorithm,
			"keyUsageMode":    prof.KeyUsageMode,
		}
	}
	if hasCert {
		resp["cert"] = cert.Redacted()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRenewSMIMELifecycle(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.smimeLife == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "S/MIME lifecycle is not configured"})
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
	}
	domID := s.userDomainIDForEmail(c.Email)
	mgr := &smimelife.Manager{
		Dir:            s.smimeLife,
		Accounts:       s.accounts,
		WebmailSecret:  s.secret,
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	cert, err := mgr.EnrollUser(r.Context(), c.Email, domID, 0, req.Force)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "S/MIME enrollment failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert": cert.Redacted()})
}
