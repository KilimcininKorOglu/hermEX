package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDMARCFailureFilterIn struct {
	Domain      string `json:"domain,omitempty" jsonschema:"domain name or numeric ID"`
	From        string `json:"from,omitempty" jsonschema:"start date YYYY-MM-DD"`
	To          string `json:"to,omitempty" jsonschema:"end date YYYY-MM-DD"`
	SourceIP    string `json:"source_ip,omitempty"`
	AuthFailure string `json:"auth_failure,omitempty"`
	DKIMDomain  string `json:"dkim_domain,omitempty"`
	Query       string `json:"q,omitempty"`
	Raw         bool   `json:"raw,omitempty" jsonschema:"unredacted headers (SystemAdmin/ComplianceAdmin only)"`
}

type mcpDMARCDomainIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
}

type mcpSetDomainDMARCPolicyIn struct {
	Domain       string `json:"domain" jsonschema:"domain name or numeric ID"`
	P            string `json:"p" jsonschema:"none, quarantine, or reject"`
	SP           string `json:"sp,omitempty" jsonschema:"optional subdomain policy"`
	Pct          int    `json:"pct" jsonschema:"0..100"`
	ADKIM        string `json:"adkim,omitempty" jsonschema:"r or s"`
	ASPF         string `json:"aspf,omitempty" jsonschema:"r or s"`
	RUAURI       string `json:"rua_uri,omitempty"`
	RUFEnabled   bool   `json:"ruf_enabled"`
	RUFURI       string `json:"ruf_uri,omitempty"`
	FO           string `json:"fo,omitempty"`
	RedactRUFPII bool   `json:"redact_ruf_pii"`
}

type mcpSimulateDMARCPolicyIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	ADKIM  string `json:"adkim,omitempty" jsonschema:"r or s"`
	ASPF   string `json:"aspf,omitempty" jsonschema:"r or s"`
	Pct    *int   `json:"pct,omitempty" jsonschema:"0..100"`
	SP     string `json:"sp,omitempty" jsonschema:"optional subdomain policy"`
	Days   int    `json:"days,omitempty" jsonschema:"lookback window in days (0 = all)"`
}

type mcpValidateSPFIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	Record string `json:"record,omitempty" jsonschema:"optional candidate SPF TXT record"`
}

type mcpSetSPFFlattenerIn struct {
	Domain           string `json:"domain" jsonschema:"domain name or numeric ID"`
	Enabled          bool   `json:"enabled"`
	SourceRecord     string `json:"source_record"`
	RefreshIntervalS int    `json:"refresh_interval_s,omitempty" jsonschema:"seconds (>= 300)"`
}

func (s *Server) registerDMARCSPFMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerDMARCSPFReadMCPTools(srv, sess)
	s.registerDMARCSPFWriteMCPTools(srv, sess)
}

func (s *Server) failureMCPQuery(in mcpDMARCFailureFilterIn) (string, error) {
	params := map[string]string{
		"from": in.From, "to": in.To, "source_ip": in.SourceIP,
		"auth_failure": in.AuthFailure, "dkim_domain": in.DKIMDomain, "q": in.Query,
	}
	if in.Domain != "" {
		id, err := s.resolveDomainID(in.Domain)
		if err != nil {
			return "", err
		}
		params["domain_id"] = id
	}
	if in.Raw {
		params["raw"] = "1"
	}
	return makeQuery(params), nil
}

func (s *Server) registerDMARCSPFReadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_dmarc_failures",
		"List RFC 6591 DMARC forensic (ruf) failure reports with optional filtering and PII redaction",
		func(in mcpDMARCFailureFilterIn) (string, string, any, error) {
			q, err := s.failureMCPQuery(in)
			return http.MethodGet, "/admin/reports/failures" + q, nil, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "summarize_dmarc_failures",
		"Summarize RFC 6591 DMARC forensic (ruf) failure reports by source IP, reason, and DKIM domain",
		func(in mcpDMARCFailureFilterIn) (string, string, any, error) {
			q, err := s.failureMCPQuery(in)
			return http.MethodGet, "/admin/reports/failures/summary" + q, nil, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_domain_dmarc_policy",
		"Show a domain's DMARC/ruf policy and generated _dmarc TXT record",
		func(in mcpDMARCDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dmarc-policy", nil, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "simulate_dmarc_policy",
		"Simulate none/quarantine/reject DMARC policy transitions against stored rua aggregate records",
		func(in mcpSimulateDMARCPolicyIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPost, "/admin/domains/" + id + "/dmarc-simulate", in, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "validate_spf",
		"Validate an SPF record against the RFC 7208 10-lookup and 2-void-lookup limits",
		func(in mcpValidateSPFIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPost, "/admin/domains/" + id + "/spf-validate", map[string]any{"record": in.Record}, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_spf_flattener",
		"Show a domain's SPF flattener configuration, chunks, lookup count, and drift status",
		func(in mcpDMARCDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/spf-flattener", nil, err
		})
}

func (s *Server) registerDMARCSPFWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_dmarc_policy",
		"Update a domain's DMARC/ruf policy and prescribed _dmarc TXT record",
		func(in mcpSetDomainDMARCPolicyIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/dmarc-policy", in, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_spf_flattener",
		"Validate and save a domain's SPF flattener profile and generated TXT chunks",
		func(in mcpSetSPFFlattenerIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			if len(in.SourceRecord) > 4096 {
				return "", "", nil, fmt.Errorf("source_record exceeds 4096 bytes")
			}
			return http.MethodPut, "/admin/domains/" + id + "/spf-flattener", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "refresh_spf_flattener",
		"Re-resolve upstream SPF includes, update flattened chunks, and detect IP drift",
		func(in mcpDMARCDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPost, "/admin/domains/" + id + "/spf-flattener/refresh", map[string]any{}, err
		})
}
