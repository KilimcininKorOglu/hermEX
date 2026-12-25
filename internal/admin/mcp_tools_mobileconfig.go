package admin

import (
	"context"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/mobileconfig"
)

type mcpMobileConfigSettingsIn struct {
	AllowUnsigned bool `json:"allow_unsigned" jsonschema:"allow unsigned XML profiles when no TLS certificate is available"`
}

type mcpPreviewMobileConfigIn struct {
	Email      string `json:"email" jsonschema:"target user email address"`
	Mode       string `json:"mode,omitempty" jsonschema:"suite (IMAP/SMTP+CalDAV+CardDAV) or eas (ActiveSync)"`
	Components string `json:"components,omitempty" jsonschema:"comma-separated components: imap,caldav,carddav or eas"`
	AuthMode   string `json:"auth_mode,omitempty" jsonschema:"auto, password, or oauth2"`
	Platform   string `json:"platform,omitempty" jsonschema:"ios or macos"`
}

func (s *Server) registerMobileConfigMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false,
		"show_mobileconfig_settings",
		"Show global Apple .mobileconfig signing policy",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			cfg, found, err := s.dir.GetMobileConfigSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !found {
				cfg = directory.MobileConfigSettings{AllowUnsigned: false}
			}
			return jsonResult(cfg)
		})
	addMCPTool(srv, sess, tierSystemWrite, true,
		"set_mobileconfig_settings",
		"Update global Apple .mobileconfig signing policy",
		func(_ context.Context, in mcpMobileConfigSettingsIn) (*mcp.CallToolResult, error) {
			cfg := directory.MobileConfigSettings{AllowUnsigned: in.AllowUnsigned}
			if err := s.dir.SetMobileConfigSettings(cfg); err != nil {
				return errResult(err.Error()), nil
			}
			if saved, ok, err := s.dir.GetMobileConfigSettings(); err == nil && ok {
				cfg = saved
			}
			return jsonResult(cfg)
		})
	addMCPTool(srv, sess, tierDomainRead, false,
		"preview_mobileconfig",
		"Build and inspect metadata for an Apple .mobileconfig profile without exposing private keys",
		func(_ context.Context, in mcpPreviewMobileConfigIn) (*mcp.CallToolResult, error) {
			return s.mcpPreviewMobileConfig(sess, in)
		})
}

func (s *Server) mcpPreviewMobileConfig(sess mcpSession, in mcpPreviewMobileConfigIn) (*mcp.CallToolResult, error) {
	email := strings.TrimSpace(in.Email)
	idx := strings.LastIndexByte(email, '@')
	if idx <= 0 || idx >= len(email)-1 {
		return errResult("invalid email address"), nil
	}
	domain := strings.ToLower(email[idx+1:])
	dd, err := s.requireDomainAccess(sess, domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !dd.MobileConfigEnabled {
		return errResult("mobileconfig is disabled for this domain"), nil
	}
	var comps []string
	if strings.TrimSpace(in.Components) != "" {
		comps = []string{in.Components}
	}
	prof := mobileconfig.ProfileInput{
		Email:        email,
		Domain:       domain,
		Hostname:     s.paths.ServerHostname(),
		Organization: domain,
		Mode:         in.Mode,
		Components:   comps,
		AuthMode:     in.AuthMode,
		Platform:     in.Platform,
	}
	res, err := mobileconfig.BuildProfile(prof, "", "", true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{
		"filename":      res.Filename,
		"mode":          res.Mode,
		"components":    res.Components,
		"payload_types": res.PayloadTypes,
		"size_bytes":    len(res.Bytes),
		"sha256":        res.SHA256,
		"use_oauth":     res.UseOAuth,
		"content_type":  mobileconfig.MIMETypeSigned,
	})
}
