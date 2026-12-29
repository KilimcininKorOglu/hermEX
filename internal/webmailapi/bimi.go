package webmailapi

import (
	"bytes"
	"net/http"
	"net/mail"
	"net/url"
	"strings"

	"hermex/internal/bimi"
)

type bimiJSON struct {
	LogoURL  string `json:"logoUrl"`
	Verified bool   `json:"verified"`
}

// extractBIMI reads BIMI-Location and BIMI-Verified headers from a raw message
// and returns the proxied logo URL and verification state.
func extractBIMI(raw []byte) *bimiJSON {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	loc := strings.TrimSpace(msg.Header.Get("BIMI-Location"))
	if loc == "" {
		return nil
	}
	u, err := url.Parse(loc)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil
	}
	verified := strings.EqualFold(strings.TrimSpace(msg.Header.Get("BIMI-Verified")), "true")
	return &bimiJSON{
		LogoURL:  "/api/v1/bimi/logo?url=" + url.QueryEscape(loc),
		Verified: verified,
	}
}

// handleBIMILogo proxies an external BIMI SVG Tiny PS logo with strict CSP
// sandboxing so SVG scripts cannot execute.
func (s *Server) handleBIMILogo(w http.ResponseWriter, r *http.Request) {
	rawURL := r.URL.Query().Get("url")
	if rawURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing url"})
		return
	}
	data, err := bimi.FetchSVG(r.Context(), nil, rawURL)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "bimi fetch failed"})
		return
	}
	if err := bimi.ValidateSVGTinyPS(data); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid bimi svg"})
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- validated SVG Tiny PS served under CSP sandbox and nosniff
	if _, err := w.Write(data); err != nil {
		return
	}
}
