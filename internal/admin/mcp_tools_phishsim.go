package admin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpPhishSimIDIn struct {
	ID int64 `json:"id"`
}

type mcpPhishSimTemplateIn struct {
	ID            int64    `json:"id,omitempty"`
	Name          string   `json:"name"`
	Mode          string   `json:"mode,omitempty"`
	Lang          string   `json:"lang,omitempty"`
	SenderName    string   `json:"sender_name,omitempty"`
	SenderEmail   string   `json:"sender_email"`
	Subject       string   `json:"subject"`
	HTMLBody      string   `json:"html_body,omitempty"`
	TextBody      string   `json:"text_body,omitempty"`
	TrainingTitle string   `json:"training_title"`
	TrainingBody  string   `json:"training_body"`
	RedFlags      []string `json:"red_flags,omitempty"`
	ScopeType     string   `json:"scope_type,omitempty"`
	ScopeID       int64    `json:"scope_id,omitempty"`
}

func (in mcpPhishSimTemplateIn) toTemplate() directory.PhishingSimTemplate {
	return directory.PhishingSimTemplate{
		ID: in.ID, Name: in.Name, Mode: in.Mode, Lang: in.Lang,
		SenderName: in.SenderName, SenderEmail: in.SenderEmail, Subject: in.Subject,
		HTMLBody: in.HTMLBody, TextBody: in.TextBody,
		TrainingTitle: in.TrainingTitle, TrainingBody: in.TrainingBody,
		RedFlags: in.RedFlags, ScopeType: in.ScopeType, ScopeID: in.ScopeID,
	}
}

type mcpPhishSimCampaignIn struct {
	Name        string   `json:"name"`
	TemplateID  int64    `json:"template_id"`
	ScopeType   string   `json:"scope_type"`
	ScopeID     int64    `json:"scope_id"`
	TargetType  string   `json:"target_type,omitempty"`
	TargetValue string   `json:"target_value,omitempty"`
	TargetUsers []string `json:"target_users,omitempty"`
	BaseURL     string   `json:"base_url,omitempty"`
	Lang        string   `json:"lang,omitempty"`
	ScheduledAt int64    `json:"scheduled_at,omitempty"`
	ExpiresAt   int64    `json:"expires_at,omitempty"`
}

func (in mcpPhishSimCampaignIn) toCampaign() directory.PhishingSimCampaign {
	return directory.PhishingSimCampaign{
		Name: in.Name, TemplateID: in.TemplateID, ScopeType: in.ScopeType, ScopeID: in.ScopeID,
		TargetType: in.TargetType, TargetValue: in.TargetValue, TargetUsers: in.TargetUsers,
		BaseURL: in.BaseURL, Lang: in.Lang, ScheduledAt: in.ScheduledAt, ExpiresAt: in.ExpiresAt,
	}
}

func (s *Server) registerPhishingSimMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerPhishSimReadMCPTools(srv, sess)
	s.registerPhishSimWriteMCPTools(srv, sess)
}

func (s *Server) registerPhishSimReadMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierComplianceRead, false, "list_phishing_sim_templates",
		"List built-in and scoped custom phishing simulation templates",
		func(_ context.Context, _ struct{}) (*mcp.CallToolResult, error) {
			return s.mcpListPhishSimTemplates(sess)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_phishing_sim_template",
		"Show one phishing simulation template by ID",
		func(_ context.Context, in mcpPhishSimIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowPhishSimTemplate(sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "list_phishing_sim_campaigns",
		"List phishing simulation awareness campaigns inside caller scope",
		func(_ context.Context, _ struct{}) (*mcp.CallToolResult, error) {
			return s.mcpListPhishSimCampaigns(sess)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "show_phishing_sim_campaign",
		"Show one phishing simulation campaign by ID",
		func(_ context.Context, in mcpPhishSimIDIn) (*mcp.CallToolResult, error) {
			return s.mcpShowPhishSimCampaign(sess, in.ID)
		})
	addMCPTool(srv, sess, tierComplianceRead, false, "get_phishing_sim_metrics",
		"Return delivery, click, credential submit, and Report Phishing metrics for one campaign",
		func(_ context.Context, in mcpPhishSimIDIn) (*mcp.CallToolResult, error) {
			return s.mcpGetPhishSimMetrics(sess, in.ID)
		})
}

func (s *Server) registerPhishSimWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "create_phishing_sim_template",
		"Create a custom phishing simulation template",
		func(in mcpPhishSimTemplateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/phishing-sim/templates", in.toTemplate(), nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "update_phishing_sim_template",
		"Update a custom phishing simulation template (built-in templates are immutable)",
		func(in mcpPhishSimTemplateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/phishing-sim/templates/%d", in.ID), in.toTemplate(), nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_phishing_sim_template",
		"Delete a custom phishing simulation template by ID",
		func(in mcpPhishSimIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/phishing-sim/templates/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "create_phishing_sim_campaign",
		"Create a draft or scheduled phishing simulation campaign scoped to an org or domain",
		func(in mcpPhishSimCampaignIn) (string, string, any, error) {
			return http.MethodPost, "/admin/phishing-sim/campaigns", in.toCampaign(), nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "launch_phishing_sim_campaign",
		"Launch a draft or scheduled phishing simulation campaign directly to scoped mailboxes",
		func(in mcpPhishSimIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/phishing-sim/campaigns/%d/launch", in.ID), map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "cancel_phishing_sim_campaign",
		"Cancel a draft, scheduled, or running phishing simulation campaign",
		func(in mcpPhishSimIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/phishing-sim/campaigns/%d/cancel", in.ID), map[string]any{}, nil
		})
}

func (s *Server) mcpListPhishSimTemplates(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.phishingSimStore()
	if !ok {
		return errResult("phishing simulation unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil {
		return errResult("server error"), nil
	}
	all, err := st.ListPhishingSimTemplates()
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(filterPhishSimTemplates(sc, all))
}

func (s *Server) mcpShowPhishSimTemplate(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	if id <= 0 {
		return errResult("invalid id"), nil
	}
	st, ok := s.phishingSimStore()
	if !ok {
		return errResult("phishing simulation unavailable"), nil
	}
	tpl, found, err := st.GetPhishingSimTemplate(id)
	if err != nil {
		return errResult("server error"), nil
	}
	if !found {
		return errResult("template not found"), nil
	}
	allowed, aErr := s.authorizePhishSim(sess.auth.UserID, tpl.ScopeType, tpl.ScopeID, false)
	if aErr != nil {
		return errResult("server error"), nil
	}
	if !allowed {
		return errResult("forbidden: template outside caller scope"), nil
	}
	return jsonResult(tpl)
}

func (s *Server) mcpListPhishSimCampaigns(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.phishingSimStore()
	if !ok {
		return errResult("phishing simulation unavailable"), nil
	}
	sc, err := s.callerComplianceScopes(sess.auth.UserID, false)
	if err != nil {
		return errResult("server error"), nil
	}
	all, err := st.ListPhishingSimCampaigns()
	if err != nil {
		return errResult("server error"), nil
	}
	return jsonResult(filterPhishSimCampaigns(sc, all))
}

func (s *Server) mcpShowPhishSimCampaign(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	st, camp, errRes := s.mcpLoadAuthorizedCampaign(sess, id)
	if errRes != nil || st == nil {
		return errRes, nil
	}
	return jsonResult(camp)
}

func (s *Server) mcpGetPhishSimMetrics(sess mcpSession, id int64) (*mcp.CallToolResult, error) {
	st, camp, errRes := s.mcpLoadAuthorizedCampaign(sess, id)
	if errRes != nil || st == nil {
		return errRes, nil
	}
	metrics, found, err := st.GetPhishingSimMetrics(camp.ID)
	if err != nil {
		return errResult("server error"), nil
	}
	if !found {
		return errResult("campaign not found"), nil
	}
	return jsonResult(metrics)
}

func (s *Server) mcpLoadAuthorizedCampaign(sess mcpSession, id int64) (PhishingSimStore, directory.PhishingSimCampaign, *mcp.CallToolResult) {
	if id <= 0 {
		return nil, directory.PhishingSimCampaign{}, errResult("invalid id")
	}
	st, ok := s.phishingSimStore()
	if !ok {
		return nil, directory.PhishingSimCampaign{}, errResult("phishing simulation unavailable")
	}
	camp, found, err := st.GetPhishingSimCampaign(id)
	if err != nil {
		return nil, directory.PhishingSimCampaign{}, errResult("server error")
	}
	if !found {
		return nil, directory.PhishingSimCampaign{}, errResult("campaign not found")
	}
	allowed, aErr := s.authorizePhishSim(sess.auth.UserID, camp.ScopeType, camp.ScopeID, false)
	if aErr != nil {
		return nil, directory.PhishingSimCampaign{}, errResult("server error")
	}
	if !allowed {
		return nil, directory.PhishingSimCampaign{}, errResult("forbidden: campaign outside caller scope")
	}
	return st, camp, nil
}
