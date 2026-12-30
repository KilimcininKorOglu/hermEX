package webmailapi

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/buildinfo"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

// brandingStore is the optional directory capability for per-domain login branding.
// SQLDirectory implements it; absent (static accounts) serves only the global
// default.
type brandingStore interface {
	GetDomainBranding(domain string) (directory.DomainBranding, bool, error)
}

type effectiveBrandingStore interface {
	GetEffectiveDomainBranding(domain string) (directory.DomainBranding, bool, error)
}

type brandingAssetStore interface {
	GetBrandingAsset(scopeType string, scopeID int64, kind string) (directory.BrandingAsset, bool, error)
}

// handleBranding serves the login-page and webmail white-label branding.
// Unauthenticated: the SPA calls it before sign-in with the accessed domain.
func (s *Server) handleBranding(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"app_name":      "hermEX",
		"primary_color": "#4f46e5",
		"footer_text":   "hermEX",
		"version":       buildinfo.Display(),
	}
	host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if b, ok := lookupBrandingForHost(s.auth, host); ok {
		copyBrandingFields(out, b)
	}
	writeJSON(w, http.StatusOK, out)
}

func copyBrandingFields(out map[string]any, b directory.DomainBranding) {
	fields := [][2]string{
		{"app_name", b.AppName},
		{"logo_url", b.LogoURL},
		{"favicon_url", b.FaviconURL},
		{"login_bg_url", b.LoginBgURL},
		{"login_bg_color", b.LoginBgColor},
		{"primary_color", b.PrimaryColor},
		{"accent_color", b.AccentColor},
		{"background_color", b.BackgroundColor},
		{"surface_color", b.SurfaceColor},
		{"text_color", b.TextColor},
		{"sidebar_color", b.SidebarColor},
		{"border_color", b.BorderColor},
		{"muted_color", b.MutedColor},
		{"sidebar_text_color", b.SidebarTextColor},
		{"input_color", b.InputColor},
		{"button_text_color", b.ButtonTextColor},
		{"ring_color", b.RingColor},
		{"login_card_color", b.LoginCardColor},
		{"dark_primary_color", b.DarkPrimaryColor},
		{"dark_background_color", b.DarkBackgroundColor},
		{"dark_surface_color", b.DarkSurfaceColor},
		{"dark_text_color", b.DarkTextColor},
		{"dark_border_color", b.DarkBorderColor},
		{"dark_muted_color", b.DarkMutedColor},
		{"dark_sidebar_color", b.DarkSidebarColor},
		{"dark_sidebar_text_color", b.DarkSidebarTextColor},
		{"dark_input_color", b.DarkInputColor},
		{"dark_button_text_color", b.DarkButtonTextColor},
		{"dark_ring_color", b.DarkRingColor},
		{"dark_login_card_color", b.DarkLoginCardColor},
		{"border_radius", b.BorderRadius},
		{"font_family", b.FontFamily},
		{"login_card_radius", b.LoginCardRadius},
		{"login_card_shadow", b.LoginCardShadow},
		{"button_style", b.ButtonStyle},
		{"logo_align", b.LogoAlign},
		{"login_layout", b.LoginLayout},
		{"logo_size", b.LogoSize},
		{"sidebar_logo_mode", b.SidebarLogoMode},
		{"footer_text", b.FooterText},
		{"privacy_url", b.PrivacyURL},
		{"terms_url", b.TermsURL},
		{"support_url", b.SupportURL},
		{"legal_notice", b.LegalNotice},
	}
	for i := range fields {
		if fields[i][1] != "" {
			out[fields[i][0]] = fields[i][1]
		}
	}
}

func lookupBrandingForHost(auth any, host string) (directory.DomainBranding, bool) {
	if host == "" {
		return directory.DomainBranding{}, false
	}
	if eff, ok := auth.(effectiveBrandingStore); ok {
		return resolveWithLookup(host, eff.GetEffectiveDomainBranding)
	}
	if store, ok := auth.(brandingStore); ok {
		return resolveWithLookup(host, store.GetDomainBranding)
	}
	return directory.DomainBranding{}, false
}

// resolveDomainBranding maps an accessed hostname to a registered domain's branding.
func resolveDomainBranding(store brandingStore, host string) (directory.DomainBranding, bool) {
	return resolveWithLookup(host, store.GetDomainBranding)
}

func resolveWithLookup(host string, fn func(string) (directory.DomainBranding, bool, error)) (directory.DomainBranding, bool) {
	for h := host; h != ""; {
		b, has, err := fn(h)
		if err != nil {
			logError("branding-lookup", err, logging.Fields{"domain": h})
		} else if has {
			return b, true
		}
		i := strings.Index(h, ".")
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return directory.DomainBranding{}, false
}

// handleBrandingAsset serves uploaded white-label images with ETag/304 caching
// and strict sandbox headers for SVGs.
func (s *Server) handleBrandingAsset(w http.ResponseWriter, r *http.Request) {
	store, ok := s.auth.(brandingAssetStore)
	if !ok {
		http.NotFound(w, r)
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidBrandingAssetScope(scope, id) || !directory.IsValidBrandingAssetKind(kind) {
		http.NotFound(w, r)
		return
	}
	asset, found, err := store.GetBrandingAsset(scope, id, kind)
	if err != nil {
		logError("branding-asset", err, logging.Fields{"scope": scope, "kind": kind})
		http.Error(w, "asset lookup failed", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	etag := `"` + asset.SHA256[:16] + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if asset.ContentType == "image/svg+xml" {
		w.Header().Set("Reporting-Endpoints", `hermex-csp="/_reports/csp"`)
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; report-to hermex-csp")
	}
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", asset.ContentType)
	writeRawBytes(w, http.StatusOK, asset.Data)
}
