package admin

import (
	"net/http"
	"strconv"
)

// handleUISaveDomainBranding stores a domain's login-page branding from the
// domain-detail form. All-blank fields clear the branding so the domain falls back
// to the global default. It returns the shared save-status partial for htmx.
func (s *Server) handleUISaveDomainBranding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	data := map[string]any{}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		data["Error"] = "domains.invalidID"
		s.render(w, r, "user-status", data)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	switch {
	case err != nil:
		data["Error"] = s.notice(domainUnread, err)
	case !found:
		data["Error"] = "domains.noSuchDomain"
	default:
		b, _, gErr := s.dir.GetDomainBranding(dd.Name)
		if gErr != nil {
			data["Error"] = s.notice(domainUnread, gErr)
			break
		}
		if fErr := applyBrandingFormValues(r, &b); fErr != nil {
			data["Error"] = "domainDetail.brandingInvalid"
		} else if b.Validate() != nil {
			data["Error"] = "domainDetail.brandingInvalid"
		} else if err := s.dir.SetDomainBranding(dd.Name, b); err != nil {
			data["Error"] = s.notice("domainDetail.brandingFailed", err)
		} else {
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}
