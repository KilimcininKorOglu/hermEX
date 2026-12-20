package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mpDomainInput struct {
	DomainID int64 `json:"domain_id,omitempty"`
}

type mpConfigWriteInput struct {
	ScopeType                    string `json:"scope_type"`
	DomainID                     int64  `json:"domain_id,omitempty"`
	Enabled                      bool   `json:"enabled"`
	PayloadMode                  string `json:"payload_mode,omitempty"`
	CoalesceSeconds              int    `json:"coalesce_seconds,omitempty"`
	MaxDevicesPerUser            int    `json:"max_devices_per_user,omitempty"`
	MaxAttempts                  int    `json:"max_attempts,omitempty"`
	DeliveryRetentionDays        int    `json:"delivery_retention_days,omitempty"`
	APNSEnabled                  bool   `json:"apns_enabled,omitempty"`
	APNSAuthMode                 string `json:"apns_auth_mode,omitempty"`
	APNSEnvironment              string `json:"apns_environment,omitempty"`
	APNSTeamID                   string `json:"apns_team_id,omitempty"`
	APNSKeyID                    string `json:"apns_key_id,omitempty"`
	APNSTopic                    string `json:"apns_topic,omitempty"`
	APNSPrivateKeyPEM            string `json:"apns_private_key_pem,omitempty"`
	APNSCertPEM                  string `json:"apns_cert_pem,omitempty"`
	APNSCertKeyPEM               string `json:"apns_cert_key_pem,omitempty"`
	FCMEnabled                   bool   `json:"fcm_enabled,omitempty"`
	FCMProjectID                 string `json:"fcm_project_id,omitempty"`
	FCMServiceAccount            string `json:"fcm_service_account_json,omitempty"`
	UnifiedPushEnabled           bool   `json:"unifiedpush_enabled,omitempty"`
	UnifiedPushAllowedHosts      string `json:"unifiedpush_allowed_hosts,omitempty"`
	UnifiedPushBlockedHosts      string `json:"unifiedpush_blocked_hosts,omitempty"`
	UnifiedPushRequireEncryption bool   `json:"unifiedpush_require_encryption,omitempty"`
	UnifiedPushVAPIDEnabled      bool   `json:"unifiedpush_vapid_enabled,omitempty"`
}

type mpDeviceIDInput struct {
	ID int64 `json:"id"`
}

type mpListInput struct {
	DomainID int64  `json:"domain_id,omitempty"`
	Username string `json:"username,omitempty"`
	Provider string `json:"provider,omitempty"`
	Status   string `json:"status,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type mpDispatchInput struct {
	Limit int `json:"limit,omitempty"`
}

func (s *Server) registerMobilePushMCPTools(srv *mcp.Server, sess mcpSession) {
	registerMobilePushConfigMCP(s, srv, sess)
	registerMobilePushDeviceMCP(s, srv, sess)
	registerMobilePushOpsMCP(s, srv, sess)
}

func registerMobilePushConfigMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_mobile_push_config", "Show global or domain mobile push bridge configuration (secrets redacted).",
		func(in mpDomainInput) (string, string, any, error) {
			path := "/admin/mobile-push/config"
			if in.DomainID > 0 {
				path += "?domain_id=" + strconv.FormatInt(in.DomainID, 10)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_mobile_push_config", "Create or update global or domain mobile push bridge configuration.",
		func(in mpConfigWriteInput) (string, string, any, error) {
			cfg := directory.MobilePushConfig{
				ScopeType:                    in.ScopeType,
				DomainID:                     in.DomainID,
				Enabled:                      in.Enabled,
				PayloadMode:                  in.PayloadMode,
				CoalesceSeconds:              in.CoalesceSeconds,
				MaxDevicesPerUser:            in.MaxDevicesPerUser,
				MaxAttempts:                  in.MaxAttempts,
				DeliveryRetentionDays:        in.DeliveryRetentionDays,
				APNSEnabled:                  in.APNSEnabled,
				APNSAuthMode:                 in.APNSAuthMode,
				APNSEnvironment:              in.APNSEnvironment,
				APNSTeamID:                   in.APNSTeamID,
				APNSKeyID:                    in.APNSKeyID,
				APNSTopic:                    in.APNSTopic,
				APNSPrivateKeyPEM:            in.APNSPrivateKeyPEM,
				APNSCertPEM:                  in.APNSCertPEM,
				APNSCertKeyPEM:               in.APNSCertKeyPEM,
				FCMEnabled:                   in.FCMEnabled,
				FCMProjectID:                 in.FCMProjectID,
				FCMServiceAccount:            in.FCMServiceAccount,
				UnifiedPushEnabled:           in.UnifiedPushEnabled,
				UnifiedPushAllowedHosts:      in.UnifiedPushAllowedHosts,
				UnifiedPushBlockedHosts:      in.UnifiedPushBlockedHosts,
				UnifiedPushRequireEncryption: in.UnifiedPushRequireEncryption,
				UnifiedPushVAPIDEnabled:      in.UnifiedPushVAPIDEnabled,
			}
			return http.MethodPut, "/admin/mobile-push/config", cfg, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_mobile_push_config", "Delete a domain mobile push override so global defaults apply.",
		func(in mpDomainInput) (string, string, any, error) {
			if in.DomainID <= 0 {
				return "", "", nil, fmt.Errorf("domain_id must be > 0")
			}
			return http.MethodDelete, "/admin/mobile-push/config?domain_id=" + strconv.FormatInt(in.DomainID, 10), nil, nil
		})
}

func registerMobilePushDeviceMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_mobile_push_devices", "List registered mobile push devices (tokens redacted).",
		func(in mpListInput) (string, string, any, error) {
			return http.MethodGet, "/admin/mobile-push/devices" + encodeMPFilter(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_mobile_push_device", "Delete one registered mobile push device.",
		func(in mpDeviceIDInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodDelete, "/admin/mobile-push/devices/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "test_mobile_push_device", "Send a synthetic wakeup push test to one registered device.",
		func(in mpDeviceIDInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodPost, "/admin/mobile-push/devices/" + strconv.FormatInt(in.ID, 10) + "/test", map[string]any{}, nil
		})
}

func registerMobilePushOpsMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_mobile_push_deliveries", "List queued and historical mobile push deliveries.",
		func(in mpListInput) (string, string, any, error) {
			return http.MethodGet, "/admin/mobile-push/deliveries" + encodeMPFilter(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "dispatch_mobile_push", "Trigger an immediate sweep of due mobile push deliveries.",
		func(in mpDispatchInput) (string, string, any, error) {
			return http.MethodPost, "/admin/mobile-push/dispatch", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "prune_dead_mobile_push_devices", "Remove invalidated mobile push devices.",
		func(in mpDomainInput) (string, string, any, error) {
			path := "/admin/mobile-push/prune-dead"
			if in.DomainID > 0 {
				path += "?domain_id=" + strconv.FormatInt(in.DomainID, 10)
			}
			return http.MethodPost, path, map[string]any{}, nil
		})
	addMCPTool(srv, sess, tierDomainRead, false, "mobile_push_summary", "Show active mobile push device counts and 24-hour delivery stats.",
		func(ctx context.Context, in mpDomainInput) (*mcp.CallToolResult, error) {
			path := "/admin/mobile-push/summary"
			if in.DomainID > 0 {
				path += "?domain_id=" + strconv.FormatInt(in.DomainID, 10)
			}
			status, resp, err := s.callAPI(ctx, sess, http.MethodGet, path, nil)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if status >= 400 {
				return errResult(fmt.Sprintf("HTTP %d: %s", status, string(resp))), nil
			}
			return textResult(string(resp)), nil
		})
}

func encodeMPFilter(in mpListInput) string {
	q := url.Values{}
	if in.DomainID > 0 {
		q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
	}
	if in.Username != "" {
		q.Set("username", in.Username)
	}
	if in.Provider != "" {
		q.Set("provider", in.Provider)
	}
	if in.Status != "" {
		q.Set("status", in.Status)
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	enc := q.Encode()
	if enc == "" {
		return ""
	}
	return "?" + enc
}
