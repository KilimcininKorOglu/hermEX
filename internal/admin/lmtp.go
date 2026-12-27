package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func (s *Server) fillLMTPSettings(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetLMTPSettings()
	if !s.noteRead(failed, "lmtp", "what.lmtpSettings", err) {
		return
	}
	if !found {
		cfg = directory.DefaultLMTPSettings()
	}
	data["LMTPEnabled"] = cfg.Enabled
	data["LMTPAuthRequired"] = cfg.AuthRequired
	data["LMTPRequireTLS"] = cfg.RequireTLS
	data["LMTPAllowedCIDRs"] = strings.Join(cfg.AllowedCIDRs, ", ")
}

func (s *Server) handleGetLMTPSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetLMTPSettings()
	if err != nil {
		s.fail(w, "could not read LMTP settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultLMTPSettings()
	}
	writeJSON(w, directory.NormalizeLMTPSettings(cfg))
}

func (s *Server) handlePutLMTPSettings(w http.ResponseWriter, r *http.Request) {
	var cfg directory.LMTPSettings
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cfg = directory.NormalizeLMTPSettings(cfg)
	if err := s.dir.SetLMTPSettings(cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "lmtp",
		Action:     "lmtp_server.settings.update",
		TargetType: "settings",
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"enabled":       cfg.Enabled,
			"auth_required": cfg.AuthRequired,
			"require_tls":   cfg.RequireTLS,
			"allowed_cidrs": cfg.AllowedCIDRs,
		}),
	})
	writeJSON(w, cfg)
}

func parseLMTPCIDRList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) handleUISaveLMTPSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cfg := directory.NormalizeLMTPSettings(directory.LMTPSettings{
		Enabled:      formChecked(r, "lmtp_enabled"),
		AuthRequired: formChecked(r, "lmtp_auth_required"),
		RequireTLS:   formChecked(r, "lmtp_require_tls"),
		AllowedCIDRs: parseLMTPCIDRList(r.PostFormValue("lmtp_allowed_cidrs")),
	})
	if err := s.dir.SetLMTPSettings(cfg); err != nil {
		s.render(w, r, "lmtp-panel", s.settingsPageData(r, s.failNotice("lmtp.saveFailed", err)))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "lmtp",
		Action:     "lmtp_server.settings.update",
		TargetType: "settings",
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"enabled":       cfg.Enabled,
			"auth_required": cfg.AuthRequired,
			"require_tls":   cfg.RequireTLS,
			"allowed_cidrs": cfg.AllowedCIDRs,
		}),
	})
	s.render(w, r, "lmtp-panel", s.settingsPageData(r, okNotice("lmtp.saved")))
}

func (s *Server) registerLMTPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_lmtp_settings",
		"Show RFC 2033 LMTP server policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/lmtp/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_lmtp_settings",
		"Update RFC 2033 LMTP server policy settings",
		func(in directory.LMTPSettings) (string, string, any, error) {
			return http.MethodPut, "/admin/lmtp/settings", directory.NormalizeLMTPSettings(in), nil
		})
}
