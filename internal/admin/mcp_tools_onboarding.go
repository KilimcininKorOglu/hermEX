package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpOnboardingSettingsIn struct {
	Enabled              *bool   `json:"enabled,omitempty"`
	PublicSignupEnabled  *bool   `json:"public_signup_enabled,omitempty"`
	CheckIntervalMinutes *int    `json:"check_interval_minutes,omitempty"`
	TokenTTLHours        *int    `json:"token_ttl_hours,omitempty"`
	AutoDKIM             *bool   `json:"auto_dkim,omitempty"`
	AutoDNSSync          *bool   `json:"auto_dns_sync,omitempty"`
	AutoACME             *bool   `json:"auto_acme,omitempty"`
	DefaultDNSSyncMode   *string `json:"default_dns_sync_mode,omitempty"`
}

type mcpListOnboardingIn struct {
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type mcpOnboardingIDIn struct {
	ID int64 `json:"id"`
}

type mcpCreateOnboardingIn struct {
	DomainName     string `json:"domain_name"`
	OrgID          int64  `json:"org_id,omitempty"`
	CreateOrg      bool   `json:"create_org,omitempty"`
	OrgName        string `json:"org_name,omitempty"`
	OrgDescription string `json:"org_description,omitempty"`
	AdminLocalPart string `json:"admin_local_part,omitempty"`
	AdminPassword  string `json:"admin_password,omitempty"`
	DNSProviderID  *int64 `json:"dns_provider_id,omitempty"`
}

func (s *Server) registerDomainOnboardingMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerOnboardingSettingsMCPTools(srv, sess)
	s.registerOnboardingRequestMCPTools(srv, sess)
}

func (s *Server) registerOnboardingSettingsMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_domain_onboarding_settings",
		"Show global self-service domain onboarding and DNS TXT verification settings.",
		func(struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/onboarding/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_onboarding_settings",
		"Update global self-service domain onboarding settings (public signup, intervals, auto DKIM/DNS/ACME).",
		func(in mcpOnboardingSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/onboarding/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_domain_onboarding_sweep",
		"Expire stale verification claims and poll pending domain onboarding DNS TXT records immediately.",
		func(struct{}) (string, string, any, error) {
			return http.MethodPost, "/admin/onboarding/sweep", nil, nil
		})
}

func (s *Server) registerOnboardingRequestMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_domain_onboarding",
		"List domain onboarding DNS TXT verification requests within caller scope.",
		func(in mcpListOnboardingIn) (string, string, any, error) {
			q := url.Values{}
			if st := strings.TrimSpace(in.Status); st != "" {
				q.Set("status", st)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/onboarding/requests"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_domain_onboarding",
		"Show one domain onboarding request including TXT challenge details and provisioning step statuses.",
		func(in mcpOnboardingIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/onboarding/requests/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_domain_onboarding",
		"Create a pending domain onboarding request and generate a _hermex-verify DNS TXT ownership token.",
		func(in mcpCreateOnboardingIn) (string, string, any, error) {
			return http.MethodPost, "/admin/onboarding/requests", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "verify_domain_onboarding",
		"Check DNS TXT ownership for a pending onboarding request and activate/provision the domain on match.",
		func(in mcpOnboardingIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/onboarding/requests/%d/verify", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "retry_domain_onboarding",
		"Retry failed activation or incomplete DKIM, Managed DNS Sync, and ACME provisioning steps.",
		func(in mcpOnboardingIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/onboarding/requests/%d/retry", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "cancel_domain_onboarding",
		"Cancel a pending domain onboarding request.",
		func(in mcpOnboardingIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/onboarding/requests/%d/cancel", in.ID), nil, nil
		})
}
