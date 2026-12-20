package webmailapi

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

const (
	defaultManifestAppName = "hermEX Webmail"
	defaultManifestShort   = "hermEX"
	defaultThemeColor      = "#4f46e5"
	defaultBackgroundColor = "#ffffff"
	manifestContentType    = "application/manifest+json; charset=utf-8"
	maxShortNameRuneLength = 18
)

type manifestIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

type webAppManifest struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	ShortName       string         `json:"short_name"`
	Description     string         `json:"description"`
	StartURL        string         `json:"start_url"`
	Scope           string         `json:"scope"`
	Display         string         `json:"display"`
	Orientation     string         `json:"orientation"`
	ThemeColor      string         `json:"theme_color"`
	BackgroundColor string         `json:"background_color"`
	Icons           []manifestIcon `json:"icons"`
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	name := defaultManifestAppName
	short := defaultManifestShort
	theme := defaultThemeColor
	icons := []manifestIcon{
		{Src: "/favicon.svg", Sizes: "any", Type: "image/svg+xml", Purpose: "any"},
		{Src: "/pwa-192.png", Sizes: "192x192", Type: "image/png", Purpose: "any"},
		{Src: "/pwa-512.png", Sizes: "512x512", Type: "image/png", Purpose: "any"},
		{Src: "/pwa-maskable-512.png", Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
	}

	if host := normalizeRequestHost(r.Host); host != "" {
		if b, found := lookupBrandingForHost(s.auth, host); found {
			name, short = resolveManifestNames(b.AppName)
			theme = sanitizeHexColor(b.PrimaryColor)
			if b.FaviconURL != "" {
				icons = append([]manifestIcon{{Src: b.FaviconURL, Sizes: "any", Type: manifestIconType(b.FaviconURL), Purpose: "any"}}, icons...)
			}
		}
	}

	payload := webAppManifest{
		ID:              "/",
		Name:            name,
		ShortName:       short,
		Description:     name,
		StartURL:        "/",
		Scope:           "/",
		Display:         "standalone",
		Orientation:     "any",
		ThemeColor:      theme,
		BackgroundColor: defaultBackgroundColor,
		Icons:           icons,
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "manifest encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", manifestContentType)
	w.Header().Set("Cache-Control", revalidateCache)
	w.Header().Add("Vary", "Host")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeRawBytes(w, http.StatusOK, raw)
}

func resolveManifestNames(appName string) (string, string) {
	trimmed := strings.TrimSpace(appName)
	if trimmed == "" {
		return defaultManifestAppName, defaultManifestShort
	}
	runes := []rune(trimmed)
	if len(runes) > maxShortNameRuneLength {
		return trimmed, string(runes[:maxShortNameRuneLength])
	}
	return trimmed, trimmed
}

func normalizeRequestHost(rawHost string) string {
	trimmed := strings.ToLower(strings.TrimSpace(rawHost))
	if trimmed == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil && port != "" {
		trimmed = host
	}
	return strings.Trim(strings.TrimSuffix(trimmed, "."), "[]")
}

func sanitizeHexColor(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 4 && len(trimmed) != 7 {
		return defaultThemeColor
	}
	if trimmed[0] != '#' {
		return defaultThemeColor
	}
	for i := 1; i < len(trimmed); i++ {
		if !isASCIIHexDigit(trimmed[i]) {
			return defaultThemeColor
		}
	}
	return strings.ToLower(trimmed)
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func manifestIconType(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, ".png"):
		return "image/png"
	case strings.Contains(lower, ".ico"):
		return "image/x-icon"
	case strings.Contains(lower, ".webp"):
		return "image/webp"
	default:
		return "image/svg+xml"
	}
}

func writeRawBytes(w http.ResponseWriter, status int, data []byte) {
	w.WriteHeader(status)
	if _, err := w.Write(data); err != nil {
		logError("manifest-write", err, nil)
	}
}
