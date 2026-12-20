package admin

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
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
		b := directory.DomainBranding{
			AppName:             strings.TrimSpace(r.PostFormValue("app_name")),
			LogoURL:             strings.TrimSpace(r.PostFormValue("logo_url")),
			FaviconURL:          strings.TrimSpace(r.PostFormValue("favicon_url")),
			LoginBgURL:          strings.TrimSpace(r.PostFormValue("login_bg_url")),
			LoginBgColor:        strings.TrimSpace(r.PostFormValue("login_bg_color")),
			PrimaryColor:        strings.TrimSpace(r.PostFormValue("primary_color")),
			AccentColor:         strings.TrimSpace(r.PostFormValue("accent_color")),
			BackgroundColor:     strings.TrimSpace(r.PostFormValue("background_color")),
			SurfaceColor:        strings.TrimSpace(r.PostFormValue("surface_color")),
			TextColor:           strings.TrimSpace(r.PostFormValue("text_color")),
			SidebarColor:        strings.TrimSpace(r.PostFormValue("sidebar_color")),
			DarkPrimaryColor:    strings.TrimSpace(r.PostFormValue("dark_primary_color")),
			DarkBackgroundColor: strings.TrimSpace(r.PostFormValue("dark_background_color")),
			DarkSurfaceColor:    strings.TrimSpace(r.PostFormValue("dark_surface_color")),
			DarkTextColor:       strings.TrimSpace(r.PostFormValue("dark_text_color")),
			FooterText:          strings.TrimSpace(r.PostFormValue("footer_text")),
			PrivacyURL:          strings.TrimSpace(r.PostFormValue("privacy_url")),
			TermsURL:            strings.TrimSpace(r.PostFormValue("terms_url")),
			SupportURL:          strings.TrimSpace(r.PostFormValue("support_url")),
			LegalNotice:         strings.TrimSpace(r.PostFormValue("legal_notice")),
		}
		if b.Validate() != nil {
			data["Error"] = "domainDetail.brandingInvalid"
		} else if err := s.dir.SetDomainBranding(dd.Name, b); err != nil {
			data["Error"] = s.notice("domainDetail.brandingFailed", err)
		} else {
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}
