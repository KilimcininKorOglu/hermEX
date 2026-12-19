package webmailapi

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mailprivacy"
	"hermex/internal/objectstore"
)

type privacyProxySettingsProvider interface {
	GetPrivacyProxySettings() (directory.PrivacyProxySettings, bool, error)
}

type mailPrivacyJSON struct {
	Enabled         bool                         `json:"enabled"`
	ProxyActive     bool                         `json:"proxyActive"`
	AutoLoadProxied bool                         `json:"autoLoadProxied"`
	ProxiedImages   int                          `json:"proxiedImages"`
	BlockedTrackers int                          `json:"blockedTrackers"`
	BlockedDomains  []string                     `json:"blockedDomains,omitempty"`
	Trackers        []mailprivacy.BlockedTracker `json:"trackers,omitempty"`
	StrippedParams  int                          `json:"strippedParams"`
	CleanedLinks    int                          `json:"cleanedLinks"`
}

func (s *Server) effectivePrivacyProxySettings() directory.PrivacyProxySettings {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		p, ok := providers[i].(privacyProxySettingsProvider)
		if !ok || p == nil {
			continue
		}
		cfg, found, err := p.GetPrivacyProxySettings()
		if err != nil {
			logError("privacy-proxy-settings-read", err, logging.Fields{})
			return directory.DefaultPrivacyProxySettings()
		}
		if found {
			return cfg
		}
		return directory.DefaultPrivacyProxySettings()
	}
	return directory.DefaultPrivacyProxySettings()
}

func readUserPrivacyPrefs(st *objectstore.Store) (blockTrackers, blockRemote bool) {
	blockTrackers = true
	blockRemote = false
	m, ok := sharedSettings(st)
	if !ok {
		return blockTrackers, blockRemote
	}
	prefs := map[string]bool{}
	readSetting(m, "webmailPreferences", &prefs)
	if v, exists := prefs["blockTrackers"]; exists {
		blockTrackers = v
	}
	if v, exists := prefs["blockRemoteImages"]; exists {
		blockRemote = v
	}
	return blockTrackers, blockRemote
}

func (s *Server) applyPrivacyProtection(d *mailDetailJSON, mb *mailboxCtx, callerEmail string) {
	policy := s.effectivePrivacyProxySettings()
	if !policy.Enabled || d.BodyType != "html" || d.Body == "" {
		return
	}
	userBlockTrackers, userBlockRemote := readUserPrivacyPrefs(mb.st)
	proxyActive := policy.ProxyRemoteImages && len(s.secret) > 0
	opts := mailprivacy.Options{
		ProxyEnabled:        proxyActive,
		BlockTrackers:       policy.BlockTrackers && userBlockTrackers,
		StripTrackingParams: policy.StripTrackingParams,
		Matcher:             mailprivacy.NewDomainMatcher(policy.CustomAllowDomains, policy.CustomBlockDomains),
		ProxyURL: func(targetURL string) string {
			tok, err := mailprivacy.SignProxyToken(s.secret, callerEmail, targetURL, mailprivacy.DefaultProxyTokenTTL, time.Now())
			if err != nil {
				return ""
			}
			return "/api/v1/privacy/image-proxy?t=" + url.QueryEscape(tok)
		},
	}
	rewritten, rep := mailprivacy.RewriteHTML(d.Body, opts)
	d.Body = rewritten
	d.Privacy = &mailPrivacyJSON{
		Enabled:         true,
		ProxyActive:     proxyActive,
		AutoLoadProxied: proxyActive && !userBlockRemote,
		ProxiedImages:   rep.ProxiedImages,
		BlockedTrackers: rep.BlockedTrackers,
		BlockedDomains:  rep.BlockedDomains,
		Trackers:        rep.Trackers,
		StrippedParams:  rep.StrippedParams,
		CleanedLinks:    rep.CleanedLinks,
	}
}

func (s *Server) handlePrivacyImageProxy(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	policy := s.effectivePrivacyProxySettings()
	if !policy.Enabled || !policy.ProxyRemoteImages {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "image proxy disabled by policy"})
		return
	}
	tok := r.URL.Query().Get("t")
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing token"})
		return
	}
	targetURL, err := mailprivacy.VerifyProxyToken(s.secret, tok, c.Email, time.Now())
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid or expired token"})
		return
	}
	cfg := mailprivacy.ProxyConfig{
		MaxImageBytes: policy.MaxImageBytes,
		TimeoutSec:    policy.HTTPTimeoutSec,
		CacheTTLSec:   policy.CacheTTLSec,
		AllowInternal: s.privacyAllowInternal || policy.AllowInternalHTTP,
		Block1x1Pixel: policy.Block1x1AtFetch,
		BlockTrackers: policy.BlockTrackers,
		Matcher:       mailprivacy.NewDomainMatcher(policy.CustomAllowDomains, policy.CustomBlockDomains),
	}
	res, fetchErr := mailprivacy.FetchImage(r.Context(), s.privacyHTTP, s.privacyCache, targetURL, cfg)
	if fetchErr != nil {
		writePrivacyProxyError(w, c.Email, fetchErr)
		return
	}
	writePrivacyImageResponse(w, res)
}

func writePrivacyProxyError(w http.ResponseWriter, user string, err error) {
	if errors.Is(err, mailprivacy.ErrTrackingPixel) {
		w.Header().Set("X-Hermex-Tracker-Blocked", "1")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if errors.Is(err, mailprivacy.ErrTooLarge) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "image exceeds size limit"})
		return
	}
	if errors.Is(err, mailprivacy.ErrUnsupportedMediaType) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "unsupported image format"})
		return
	}
	logError("privacy-image-proxy", err, logging.Fields{"user": user})
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not fetch image"})
}

func writePrivacyImageResponse(w http.ResponseWriter, res mailprivacy.ProxyResult) {
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(res.Data); err != nil {
		logError("privacy-image-proxy-write", err, logging.Fields{})
	}
}
