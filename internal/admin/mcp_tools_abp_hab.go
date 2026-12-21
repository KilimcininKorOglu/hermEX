package admin

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpABPIn struct {
	Name                  string   `json:"name" jsonschema:"Address Book Policy display name"`
	ScopeType             string   `json:"scope_type" jsonschema:"org or domain"`
	ScopeID               int64    `json:"scope_id" jsonschema:"Organization or domain ID"`
	Enabled               bool     `json:"enabled" jsonschema:"Whether the ABP is active"`
	GALDomains            []string `json:"gal_domains,omitempty" jsonschema:"Allowed GAL domains"`
	GALDepartments        []string `json:"gal_departments,omitempty" jsonschema:"Allowed GAL departments"`
	GALOffices            []string `json:"gal_offices,omitempty" jsonschema:"Allowed GAL offices"`
	GALCompanies          []string `json:"gal_companies,omitempty" jsonschema:"Allowed GAL companies"`
	GALFilterExpr         string   `json:"gal_filter_expr,omitempty" jsonschema:"Optional dynamic filter expression for GAL"`
	RoomDomains           []string `json:"room_domains,omitempty" jsonschema:"Allowed room domains"`
	RoomDepartments       []string `json:"room_departments,omitempty" jsonschema:"Allowed room departments"`
	RoomOffices           []string `json:"room_offices,omitempty" jsonschema:"Allowed room offices"`
	RoomFilterExpr        string   `json:"room_filter_expr,omitempty" jsonschema:"Optional dynamic filter expression for rooms"`
	BlockCrossABPFreeBusy bool     `json:"block_cross_abp_freebusy,omitempty" jsonschema:"Block Free/Busy across different ABPs"`
	Note                  string   `json:"note,omitempty" jsonschema:"Optional operator note"`
}

type mcpABPUpdateIn struct {
	ID int64 `json:"id" jsonschema:"ABP ID"`
	mcpABPIn
}

type mcpABPDomainDefaultIn struct {
	DomainID int64 `json:"domain_id" jsonschema:"Domain ID"`
	ABPID    int64 `json:"abp_id" jsonschema:"ABP ID"`
}

type mcpABPUserAssignIn struct {
	Username string `json:"username" jsonschema:"User email"`
	ABPID    int64  `json:"abp_id" jsonschema:"ABP ID"`
}

type mcpHABGroupIn struct {
	ScopeType      string `json:"scope_type" jsonschema:"org or domain"`
	ScopeID        int64  `json:"scope_id" jsonschema:"Organization or domain ID"`
	ParentID       *int64 `json:"parent_id,omitempty" jsonschema:"Optional parent HAB node ID"`
	Name           string `json:"name" jsonschema:"Department node name"`
	Email          string `json:"email,omitempty" jsonschema:"Optional group SMTP address"`
	Description    string `json:"description,omitempty" jsonschema:"Optional description"`
	SeniorityIndex int    `json:"seniority_index,omitempty" jsonschema:"Sort seniority (higher first)"`
	AutoDepartment string `json:"auto_department,omitempty" jsonschema:"Auto-populate from user department attribute"`
	Enabled        bool   `json:"enabled" jsonschema:"Whether the node is active"`
}

type mcpHABGroupUpdateIn struct {
	ID int64 `json:"id" jsonschema:"HAB node ID"`
	mcpHABGroupIn
}

type mcpHABMembersIn struct {
	GroupID int64                      `json:"group_id" jsonschema:"HAB node ID"`
	Members []directory.HABMemberInput `json:"members" jsonschema:"Explicit member list"`
}

type mcpUserHierarchyIn struct {
	Username       string `json:"username" jsonschema:"User email"`
	ManagerEmail   string `json:"manager_email,omitempty" jsonschema:"Manager email (empty clears)"`
	SeniorityIndex int    `json:"seniority_index,omitempty" jsonschema:"Sort seniority (higher first)"`
}

type mcpHABTreeIn struct {
	Caller string `json:"caller,omitempty" jsonschema:"Optional user email to view ABP-filtered HAB tree"`
}

func (s *Server) registerABPHABMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerABPMCPTools(srv, sess)
	s.registerHABMCPTools(srv, sess)
}

func (s *Server) registerABPMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_abps", "List Address Book Policies",
		func(mcpEmptyIn) (string, string, any, error) { return http.MethodGet, "/admin/abp", nil, nil })
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_abp", "Create an Address Book Policy",
		func(in mcpABPIn) (string, string, any, error) { return http.MethodPost, "/admin/abp", in, nil })
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_abp", "Update an Address Book Policy",
		func(in mcpABPUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/abp/%d", in.ID), in.mcpABPIn, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_abp", "Delete an Address Book Policy",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/abp/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "preview_abp", "Preview GAL and rooms visible under an ABP",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/abp/%d/preview", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_default_abp", "Set a domain's default Address Book Policy",
		func(in mcpABPDomainDefaultIn) (string, string, any, error) {
			return http.MethodPost, "/admin/abp/domain-defaults", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "assign_user_abp", "Assign an explicit Address Book Policy to a user",
		func(in mcpABPUserAssignIn) (string, string, any, error) {
			return http.MethodPost, "/admin/abp/user-assignments", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_abp_assignments", "List domain default and user ABP assignments",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/abp/assignments", nil, nil
		})
}

func (s *Server) registerHABMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_hab_groups", "List Hierarchical Address Book nodes",
		func(mcpEmptyIn) (string, string, any, error) { return http.MethodGet, "/admin/hab/groups", nil, nil })
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_hab_group", "Create a Hierarchical Address Book node",
		func(in mcpHABGroupIn) (string, string, any, error) {
			return http.MethodPost, "/admin/hab/groups", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_hab_group", "Update a Hierarchical Address Book node",
		func(in mcpHABGroupUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/hab/groups/%d", in.ID), in.mcpHABGroupIn, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_hab_group", "Delete a Hierarchical Address Book node",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/hab/groups/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_hab_group_members", "Replace explicit members on an HAB node",
		func(in mcpHABMembersIn) (string, string, any, error) {
			if in.GroupID <= 0 {
				return "", "", nil, fmt.Errorf("group_id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/hab/groups/%d/members", in.GroupID), map[string]any{"members": in.Members}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_user_hierarchy", "Set a user's manager and SeniorityIndex",
		func(in mcpUserHierarchyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/hab/hierarchy", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "get_hab_tree", "Read the ABP-filtered HAB department tree and Org Chart",
		func(in mcpHABTreeIn) (string, string, any, error) {
			path := "/admin/hab/tree"
			if in.Caller != "" {
				path += "?caller=" + url.QueryEscape(in.Caller)
			}
			return http.MethodGet, path, nil, nil
		})
}
