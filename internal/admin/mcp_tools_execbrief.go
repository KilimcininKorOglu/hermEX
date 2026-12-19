package admin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/execbrief"
)

type mcpExecBriefIDIn struct {
	ID int64 `json:"id"`
}

type mcpExecBriefRunsIn struct {
	PolicyID int64 `json:"policy_id,omitempty"`
	Limit    int   `json:"limit,omitempty"`
}

func (s *Server) registerExecutiveBriefMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerExecBriefReadMCPTools(srv, sess)
	s.registerExecBriefWriteMCPTools(srv, sess)
}

func (s *Server) registerExecBriefReadMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierComplianceRead, false, "list_executive_briefs",
		"List scheduled executive security brief policies inside caller scope",
		func(_ context.Context, _ struct{}) (*mcp.CallToolResult, error) {
			return s.mcpListExecBriefPolicies(sess)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_executive_brief",
		"Show one executive security brief policy by ID",
		func(_ context.Context, in mcpExecBriefIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowExecBriefPolicy(sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "preview_executive_brief",
		"Generate a read-only preview of an executive security and delivery brief without sending email",
		func(ctx context.Context, in ExecBriefPreviewRequest) (*mcp.CallToolResult, error) {
			return s.mcpPreviewExecBrief(ctx, sess, in)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "list_executive_brief_runs",
		"List recent executive security brief runs inside caller scope",
		func(_ context.Context, in mcpExecBriefRunsIn) (*mcp.CallToolResult, error) {
			return s.mcpListExecBriefRuns(sess, in)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_executive_brief_run",
		"Show metadata and report JSON for one executive security brief run",
		func(_ context.Context, in mcpExecBriefIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowExecBriefRun(sess, in.ID)
		})
}

type mcpExecBriefPolicyIn struct {
	ID                int64    `json:"id,omitempty"`
	Name              string   `json:"name"`
	ScopeType         string   `json:"scope_type"`
	ScopeID           int64    `json:"scope_id,omitempty"`
	Enabled           bool     `json:"enabled,omitempty"`
	DayOfWeek         int      `json:"day_of_week,omitempty"`
	HourUTC           int      `json:"hour_utc,omitempty"`
	MinuteUTC         int      `json:"minute_utc,omitempty"`
	Lang              string   `json:"lang,omitempty"`
	AutoIncludeAdmins bool     `json:"auto_include_admins,omitempty"`
	ExtraRecipients   []string `json:"extra_recipients,omitempty"`
	IncludePDF        bool     `json:"include_pdf,omitempty"`
	LiveDNSChecks     bool     `json:"live_dns_checks,omitempty"`
	LookbackDays      int      `json:"lookback_days,omitempty"`
}

func (in mcpExecBriefPolicyIn) toPolicy() directory.ExecutiveBriefPolicy {
	return directory.ExecutiveBriefPolicy{
		ID: in.ID, Name: in.Name, ScopeType: in.ScopeType, ScopeID: in.ScopeID,
		Enabled: in.Enabled, DayOfWeek: in.DayOfWeek, HourUTC: in.HourUTC, MinuteUTC: in.MinuteUTC,
		Lang: in.Lang, AutoIncludeAdmins: in.AutoIncludeAdmins, ExtraRecipients: in.ExtraRecipients,
		IncludePDF: in.IncludePDF, LiveDNSChecks: in.LiveDNSChecks, LookbackDays: in.LookbackDays,
	}
}

func (s *Server) registerExecBriefWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "create_executive_brief",
		"Create a scheduled global, org, or domain executive security brief policy",
		func(in mcpExecBriefPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/executive-brief/policies", in.toPolicy(), nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "update_executive_brief",
		"Update an existing executive security brief policy",
		func(in mcpExecBriefPolicyIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/executive-brief/policies/%d", in.ID), in.toPolicy(), nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_executive_brief",
		"Delete an executive security brief policy by ID",
		func(in mcpExecBriefIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/executive-brief/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "send_executive_brief",
		"Generate, store, and email an executive security brief immediately for an existing policy ID",
		func(in mcpExecBriefIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/executive-brief/policies/%d/send", in.ID), map[string]any{}, nil
		})
}

func (s *Server) mcpListExecBriefPolicies(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.executiveBriefStore()
	if !ok {
		return errResult("executive brief unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil {
		return errResult("server error"), nil
	}
	all, err := st.ListExecutiveBriefPolicies()
	if err != nil {
		return errResult("server error"), nil
	}
	out := make([]directory.ExecutiveBriefPolicy, 0, len(all))
	for i := range all {
		if execBriefScopeAllowed(sc, all[i].ScopeType, all[i].ScopeID, false) {
			out = append(out, all[i])
		}
	}
	return jsonResult(out)
}

func (s *Server) mcpShowExecBriefPolicy(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	if id <= 0 {
		return errResult("invalid id"), nil
	}
	st, ok := s.executiveBriefStore()
	if !ok {
		return errResult("executive brief unavailable"), nil
	}
	pol, found, err := st.GetExecutiveBriefPolicy(id)
	if err != nil {
		return errResult("server error"), nil
	}
	if !found {
		return errResult("policy not found"), nil
	}
	allowed, aErr := s.authorizeExecBrief(sess.auth.UserID, pol.ScopeType, pol.ScopeID, false)
	if aErr != nil {
		return errResult("server error"), nil
	}
	if !allowed {
		return errResult("forbidden: scope outside caller permissions"), nil
	}
	return jsonResult(pol)
}

func (s *Server) mcpPreviewExecBrief(ctx context.Context, sess mcpSession, in ExecBriefPreviewRequest) (*mcp.CallToolResult, error) {
	st, ok := s.executiveBriefStore()
	if !ok {
		return errResult("executive brief unavailable"), nil
	}
	pol, vErr := policyFromPreviewReq(in)
	if vErr != nil {
		return errResult(vErr.Error()), nil
	}
	allowed, aErr := s.authorizeExecBrief(sess.auth.UserID, pol.ScopeType, pol.ScopeID, false)
	if aErr != nil {
		return errResult("server error"), nil
	}
	if !allowed {
		return errResult("forbidden: scope outside caller permissions"), nil
	}
	rep, err := execbrief.Build(ctx, s.execBriefDeps(st), execbrief.BuildOptions{
		ScopeType: pol.ScopeType, ScopeID: pol.ScopeID, LookbackDays: pol.LookbackDays,
		LiveDNSChecks: pol.LiveDNSChecks, SaveSnapshot: false, PolicyName: pol.Name,
	})
	if err != nil {
		return errResult("preview failed"), nil
	}
	return jsonResult(rep)
}

func (s *Server) mcpListExecBriefRuns(sess mcpSession, in mcpExecBriefRunsIn) (*mcp.CallToolResult, error) {
	st, ok := s.executiveBriefStore()
	if !ok {
		return errResult("executive brief unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil {
		return errResult("server error"), nil
	}
	runs, err := st.ListExecutiveBriefRuns(in.PolicyID, in.Limit)
	if err != nil {
		return errResult("server error"), nil
	}
	out := make([]directory.ExecutiveBriefRun, 0, len(runs))
	for i := range runs {
		if execBriefScopeAllowed(sc, runs[i].ScopeType, runs[i].ScopeID, false) {
			out = append(out, runs[i])
		}
	}
	return jsonResult(out)
}

func (s *Server) mcpShowExecBriefRun(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	if id <= 0 {
		return errResult("invalid id"), nil
	}
	st, ok := s.executiveBriefStore()
	if !ok {
		return errResult("executive brief unavailable"), nil
	}
	run, found, err := st.GetExecutiveBriefRun(id)
	if err != nil {
		return errResult("server error"), nil
	}
	if !found {
		return errResult("run not found"), nil
	}
	allowed, aErr := s.authorizeExecBrief(sess.auth.UserID, run.ScopeType, run.ScopeID, false)
	if aErr != nil {
		return errResult("server error"), nil
	}
	if !allowed {
		return errResult("forbidden: run outside caller scope"), nil
	}
	return jsonResult(run)
}
