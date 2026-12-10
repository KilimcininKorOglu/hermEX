package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpEgressPoolIDIn struct {
	ID int64 `json:"id" jsonschema:"egress IP pool ID"`
}

type mcpEgressIPIDIn struct {
	ID int64 `json:"id" jsonschema:"egress IP ID"`
}

type mcpCreateEgressPoolIn struct {
	Name           string `json:"name" jsonschema:"unique pool name"`
	Description    string `json:"description,omitempty"`
	IsDefault      bool   `json:"is_default,omitempty"`
	OverflowPoolID *int64 `json:"overflow_pool_id,omitempty"`
	StrictLocal    bool   `json:"strict_local,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
}

type mcpUpdateEgressPoolIn struct {
	ID             int64   `json:"id" jsonschema:"egress IP pool ID"`
	Name           *string `json:"name,omitempty"`
	Description    *string `json:"description,omitempty"`
	IsDefault      *bool   `json:"is_default,omitempty"`
	OverflowPoolID *int64  `json:"overflow_pool_id,omitempty" jsonschema:"overflow pool ID (0 clears)"`
	StrictLocal    *bool   `json:"strict_local,omitempty"`
	Enabled        *bool   `json:"enabled,omitempty"`
}

type mcpAddEgressIPIn struct {
	PoolID                  int64  `json:"pool_id" jsonschema:"target egress pool ID"`
	IP                      string `json:"ip" jsonschema:"IPv4 or IPv6 source address"`
	HeloName                string `json:"helo_name" jsonschema:"HELO/EHLO FQDN matching FCrDNS"`
	PTRHost                 string `json:"ptr_host,omitempty" jsonschema:"optional expected PTR FQDN"`
	ServerID                *int   `json:"server_id,omitempty" jsonschema:"optional pod/server node ID"`
	Weight                  *int   `json:"weight,omitempty" jsonschema:"WRR selection weight (1-1000)"`
	Enabled                 *bool  `json:"enabled,omitempty"`
	Paused                  bool   `json:"paused,omitempty"`
	PauseReason             string `json:"pause_reason,omitempty"`
	WarmupEnabled           bool   `json:"warmup_enabled,omitempty"`
	WarmupProfile           string `json:"warmup_profile,omitempty" jsonschema:"conservative, standard, aggressive, or custom"`
	WarmupScheduleJSON      string `json:"warmup_schedule_json,omitempty" jsonschema:"JSON array of daily caps for custom warmup"`
	WarmupStartedAt         int64  `json:"warmup_started_at,omitempty"`
	WarmupHourlyPacing      *bool  `json:"warmup_hourly_pacing,omitempty"`
	WarmupAutoPause         bool   `json:"warmup_auto_pause,omitempty"`
	WarmupErrorThresholdPct *int   `json:"warmup_error_threshold_pct,omitempty"`
}

type mcpUpdateEgressIPIn struct {
	ID                      int64   `json:"id" jsonschema:"egress IP ID"`
	PoolID                  *int64  `json:"pool_id,omitempty"`
	IP                      *string `json:"ip,omitempty"`
	HeloName                *string `json:"helo_name,omitempty"`
	PTRHost                 *string `json:"ptr_host,omitempty"`
	ServerID                *int    `json:"server_id,omitempty" jsonschema:"pod/server node ID (-1 clears)"`
	Weight                  *int    `json:"weight,omitempty"`
	Enabled                 *bool   `json:"enabled,omitempty"`
	Paused                  *bool   `json:"paused,omitempty"`
	PauseReason             *string `json:"pause_reason,omitempty"`
	WarmupEnabled           *bool   `json:"warmup_enabled,omitempty"`
	WarmupProfile           *string `json:"warmup_profile,omitempty"`
	WarmupScheduleJSON      *string `json:"warmup_schedule_json,omitempty"`
	WarmupStartedAt         *int64  `json:"warmup_started_at,omitempty"`
	WarmupHourlyPacing      *bool   `json:"warmup_hourly_pacing,omitempty"`
	WarmupAutoPause         *bool   `json:"warmup_auto_pause,omitempty"`
	WarmupErrorThresholdPct *int    `json:"warmup_error_threshold_pct,omitempty"`
}

type mcpPauseEgressIPIn struct {
	ID     int64  `json:"id" jsonschema:"egress IP ID"`
	Reason string `json:"reason,omitempty" jsonschema:"optional pause reason"`
}

type mcpSetDomainEgressPoolIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	PoolID int64  `json:"pool_id" jsonschema:"egress pool ID (0 clears assignment)"`
}

type mcpSetOrgEgressPoolIn struct {
	OrgID  int64 `json:"org_id" jsonschema:"organization ID"`
	PoolID int64 `json:"pool_id" jsonschema:"egress pool ID (0 clears assignment)"`
}

func requirePositiveID(kind string, id int64) error {
	if id <= 0 {
		return fmt.Errorf("%s id must be positive", kind)
	}
	return nil
}

func (s *Server) registerEgressTools(srv *mcp.Server, sess mcpSession) {
	s.registerEgressPoolCRUDTools(srv, sess)
	s.registerEgressIPAndAssignTools(srv, sess)
}

func (s *Server) registerEgressPoolCRUDTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"list_egress_pools", "List outbound IP pools, member IPs, warmup state, and scope assignments.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/egress-pools", nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"show_egress_pool", "Show full details for one outbound IP pool.",
		func(in mcpEgressPoolIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress pool", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, fmt.Sprintf("/admin/egress-pools/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"create_egress_pool", "Create an outbound IP pool.",
		func(in mcpCreateEgressPoolIn) (string, string, any, error) {
			return http.MethodPost, "/admin/egress-pools", egressPoolInput(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"update_egress_pool", "Update an outbound IP pool.",
		func(in mcpUpdateEgressPoolIn) (string, string, any, error) {
			if err := requirePositiveID("egress pool", in.ID); err != nil {
				return "", "", nil, err
			}
			body := egressPoolUpdateInput{
				Name:           in.Name,
				Description:    in.Description,
				IsDefault:      in.IsDefault,
				OverflowPoolID: in.OverflowPoolID,
				StrictLocal:    in.StrictLocal,
				Enabled:        in.Enabled,
			}
			return http.MethodPut, fmt.Sprintf("/admin/egress-pools/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"delete_egress_pool", "Delete an outbound IP pool.",
		func(in mcpEgressPoolIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress pool", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, fmt.Sprintf("/admin/egress-pools/%d", in.ID), nil, nil
		})
}

func (s *Server) registerEgressIPAndAssignTools(srv *mcp.Server, sess mcpSession) {
	s.registerEgressIPManagementTools(srv, sess)
	s.registerEgressOpsAndAssignTools(srv, sess)
}

func (s *Server) registerEgressIPManagementTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"add_egress_ip", "Add an outbound IP to an egress pool.",
		func(in mcpAddEgressIPIn) (string, string, any, error) {
			if err := requirePositiveID("egress pool", in.PoolID); err != nil {
				return "", "", nil, err
			}
			body := egressIPCreateInput{
				IP:                      in.IP,
				HeloName:                in.HeloName,
				PTRHost:                 in.PTRHost,
				ServerID:                in.ServerID,
				Weight:                  in.Weight,
				Enabled:                 in.Enabled,
				Paused:                  in.Paused,
				PauseReason:             in.PauseReason,
				WarmupEnabled:           in.WarmupEnabled,
				WarmupProfile:           in.WarmupProfile,
				WarmupScheduleJSON:      in.WarmupScheduleJSON,
				WarmupStartedAt:         in.WarmupStartedAt,
				WarmupHourlyPacing:      in.WarmupHourlyPacing,
				WarmupAutoPause:         in.WarmupAutoPause,
				WarmupErrorThresholdPct: in.WarmupErrorThresholdPct,
			}
			return http.MethodPost, fmt.Sprintf("/admin/egress-pools/%d/ips", in.PoolID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"update_egress_ip", "Update an outbound egress IP configuration or warmup schedule.",
		func(in mcpUpdateEgressIPIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			body := egressIPUpdateInput{
				PoolID:                  in.PoolID,
				IP:                      in.IP,
				HeloName:                in.HeloName,
				PTRHost:                 in.PTRHost,
				ServerID:                in.ServerID,
				Weight:                  in.Weight,
				Enabled:                 in.Enabled,
				Paused:                  in.Paused,
				PauseReason:             in.PauseReason,
				WarmupEnabled:           in.WarmupEnabled,
				WarmupProfile:           in.WarmupProfile,
				WarmupScheduleJSON:      in.WarmupScheduleJSON,
				WarmupStartedAt:         in.WarmupStartedAt,
				WarmupHourlyPacing:      in.WarmupHourlyPacing,
				WarmupAutoPause:         in.WarmupAutoPause,
				WarmupErrorThresholdPct: in.WarmupErrorThresholdPct,
			}
			return http.MethodPut, fmt.Sprintf("/admin/egress-ips/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"delete_egress_ip", "Delete an outbound egress IP from its pool.",
		func(in mcpEgressIPIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, fmt.Sprintf("/admin/egress-ips/%d", in.ID), nil, nil
		})
}

func (s *Server) registerEgressOpsAndAssignTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueWrite, true,
		"pause_egress_ip", "Pause an outbound egress IP.",
		func(in mcpPauseEgressIPIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, fmt.Sprintf("/admin/egress-ips/%d/pause", in.ID), egressPauseInput{Reason: in.Reason}, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true,
		"resume_egress_ip", "Resume a paused outbound egress IP.",
		func(in mcpEgressIPIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, fmt.Sprintf("/admin/egress-ips/%d/resume", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"reset_egress_warmup", "Reset warmup start timestamp to now for an egress IP.",
		func(in mcpEgressIPIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPost, fmt.Sprintf("/admin/egress-ips/%d/warmup/reset", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false,
		"check_egress_fcrdns", "Verify PTR and forward A/AAAA FCrDNS consistency for an egress IP.",
		func(in mcpEgressIPIDIn) (string, string, any, error) {
			if err := requirePositiveID("egress ip", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, fmt.Sprintf("/admin/egress-ips/%d/check-fcrdns", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"set_domain_egress_pool", "Assign or clear an outbound IP pool for a domain.",
		func(in mcpSetDomainEgressPoolIn) (string, string, any, error) {
			domID, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodPut, "/admin/domains/" + domID + "/egress-pool", egressAssignInput{PoolID: in.PoolID}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"set_org_egress_pool", "Assign or clear an outbound IP pool for an organization.",
		func(in mcpSetOrgEgressPoolIn) (string, string, any, error) {
			if err := requirePositiveID("organization", in.OrgID); err != nil {
				return "", "", nil, err
			}
			return http.MethodPut, fmt.Sprintf("/admin/orgs/%d/egress-pool", in.OrgID), egressAssignInput{PoolID: in.PoolID}, nil
		})
}
