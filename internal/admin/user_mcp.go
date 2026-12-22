package admin

import (
	"encoding/json"
	"net/http"
	"strconv"

	"hermex/internal/directory"
)

type userMCPSettingsPatch struct {
	Enabled            *bool `json:"enabled"`
	AllowSend          *bool `json:"allow_send"`
	AllowShared        *bool `json:"allow_shared"`
	AllowPublicFolders *bool `json:"allow_public_folders"`
	RateLimitPerMin    *int  `json:"rate_limit_per_min"`
	MaxTokenTTLDays    *int  `json:"max_token_ttl_days"`
	MaxBodyBytes       *int  `json:"max_body_bytes"`
}

func mergeUserMCPSettingsPatch(base directory.UserMCPSettings, req userMCPSettingsPatch) directory.UserMCPSettings {
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.AllowSend != nil {
		base.AllowSend = *req.AllowSend
	}
	if req.AllowShared != nil {
		base.AllowShared = *req.AllowShared
	}
	if req.AllowPublicFolders != nil {
		base.AllowPublicFolders = *req.AllowPublicFolders
	}
	return mergeUserMCPNumericPatch(base, req)
}

func mergeUserMCPNumericPatch(base directory.UserMCPSettings, req userMCPSettingsPatch) directory.UserMCPSettings {
	if req.RateLimitPerMin != nil {
		base.RateLimitPerMin = *req.RateLimitPerMin
	}
	if req.MaxTokenTTLDays != nil {
		base.MaxTokenTTLDays = *req.MaxTokenTTLDays
	}
	if req.MaxBodyBytes != nil {
		base.MaxBodyBytes = *req.MaxBodyBytes
	}
	return base
}

func (s *Server) handleGetUserMCPSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetUserMCPSettings()
	if err != nil {
		s.fail(w, "could not read user mcp settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultUserMCPSettings()
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetUserMCPSettings(w http.ResponseWriter, r *http.Request) {
	var req userMCPSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetUserMCPSettings()
	if err != nil {
		s.fail(w, "could not read user mcp settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultUserMCPSettings()
	}
	cfg := mergeUserMCPSettingsPatch(cur, req)
	if err := s.dir.SetUserMCPSettings(cfg); err != nil {
		http.Error(w, "invalid user mcp settings", http.StatusBadRequest)
		return
	}
	if saved, ok, gErr := s.dir.GetUserMCPSettings(); gErr == nil && ok {
		cfg = saved
	}
	s.auditUserMCPAdminAction(r, "user_mcp_settings.update", "user_mcp", "global", map[string]any{
		"enabled":              cfg.Enabled,
		"allow_send":           cfg.AllowSend,
		"allow_shared":         cfg.AllowShared,
		"allow_public_folders": cfg.AllowPublicFolders,
		"rate_limit_per_min":   cfg.RateLimitPerMin,
		"max_token_ttl_days":   cfg.MaxTokenTTLDays,
		"max_body_bytes":       cfg.MaxBodyBytes,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleAdminListUserMCPTokens(w http.ResponseWriter, r *http.Request) {
	items, err := s.dir.ListUserMCPTokens(0, true)
	if err != nil {
		s.fail(w, "could not list user mcp tokens", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.UserMCPTokenInfo{}
	}
	writeJSON(w, map[string]any{"tokens": items})
}

func (s *Server) handleAdminRevokeUserMCPToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteUserMCPToken(id, 0, true)
	if err != nil {
		s.fail(w, "could not revoke user mcp token", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "token not found", http.StatusNotFound)
		return
	}
	s.auditUserMCPAdminAction(r, "user_mcp_token.revoke", "user_mcp_token", strconv.FormatInt(id, 10), nil)
	writeJSON(w, map[string]bool{"revoked": true})
}

func (s *Server) fillUserMCPSettings(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetUserMCPSettings()
	if !s.noteRead(failed, "userMcp", "what.userMcpSettings", err) {
		return
	}
	if !found {
		cfg = directory.DefaultUserMCPSettings()
	}
	data["UserMCPEnabled"] = cfg.Enabled
	data["UserMCPAllowSend"] = cfg.AllowSend
	data["UserMCPAllowShared"] = cfg.AllowShared
	data["UserMCPAllowPublicFolders"] = cfg.AllowPublicFolders
	data["UserMCPRateLimitPerMin"] = cfg.RateLimitPerMin
	data["UserMCPMaxTokenTTLDays"] = cfg.MaxTokenTTLDays
	data["UserMCPMaxBodyBytes"] = cfg.MaxBodyBytes
	tokens, tErr := s.dir.ListUserMCPTokens(0, true)
	if tErr != nil {
		s.noteRead(failed, "userMcpTokens", "what.userMcpTokens", tErr)
		return
	}
	data["UserMCPTokens"] = tokens
}

func (s *Server) handleUISaveUserMCPSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg := directory.UserMCPSettings{
		Enabled:            formCheck(r, "user_mcp_enabled"),
		AllowSend:          formCheck(r, "user_mcp_allow_send"),
		AllowShared:        formCheck(r, "user_mcp_allow_shared"),
		AllowPublicFolders: formCheck(r, "user_mcp_allow_public_folders"),
		RateLimitPerMin:    formInt(r, "user_mcp_rate_limit_per_min"),
		MaxTokenTTLDays:    formInt(r, "user_mcp_max_token_ttl_days"),
		MaxBodyBytes:       formInt(r, "user_mcp_max_body_bytes"),
	}
	if err := s.dir.SetUserMCPSettings(cfg); err != nil {
		s.render(w, r, "user-mcp-panel", s.settingsPageData(r, s.failNotice("userMcp.saveFailed", err)))
		return
	}
	s.auditUserMCPAdminAction(r, "user_mcp_settings.update", "user_mcp", "global", map[string]any{
		"enabled":              cfg.Enabled,
		"allow_send":           cfg.AllowSend,
		"allow_shared":         cfg.AllowShared,
		"allow_public_folders": cfg.AllowPublicFolders,
		"rate_limit_per_min":   cfg.RateLimitPerMin,
		"max_token_ttl_days":   cfg.MaxTokenTTLDays,
		"max_body_bytes":       cfg.MaxBodyBytes,
	})
	s.render(w, r, "user-mcp-panel", s.settingsPageData(r, okNotice("userMcp.saved")))
}

func (s *Server) handleUIRevokeUserMCPToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "user-mcp-panel", s.settingsPageData(r, errorNotice("userMcp.revokeFailed")))
		return
	}
	ok, err := s.dir.DeleteUserMCPToken(id, 0, true)
	if err != nil || !ok {
		s.render(w, r, "user-mcp-panel", s.settingsPageData(r, errorNotice("userMcp.revokeFailed")))
		return
	}
	s.auditUserMCPAdminAction(r, "user_mcp_token.revoke", "user_mcp_token", strconv.FormatInt(id, 10), nil)
	s.render(w, r, "user-mcp-panel", s.settingsPageData(r, okNotice("userMcp.revoked")))
}

func (s *Server) auditUserMCPAdminAction(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}
