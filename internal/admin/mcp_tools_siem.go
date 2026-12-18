package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSIEMUpdateIn struct {
	ID                 int64     `json:"id"`
	Name               *string   `json:"name,omitempty"`
	Kind               *string   `json:"kind,omitempty"`
	Format             *string   `json:"format,omitempty"`
	Endpoint           *string   `json:"endpoint,omitempty"`
	Framing            *string   `json:"framing,omitempty"`
	Facility           *int      `json:"facility,omitempty"`
	AppName            *string   `json:"app_name,omitempty"`
	HECToken           *string   `json:"hec_token,omitempty"`
	HECIndex           *string   `json:"hec_index,omitempty"`
	HECSource          *string   `json:"hec_source,omitempty"`
	HECSourcetype      *string   `json:"hec_sourcetype,omitempty"`
	CACertPEM          *string   `json:"ca_cert_pem,omitempty"`
	ClearCACert        bool      `json:"clear_ca_cert,omitempty"`
	ClientCertPEM      *string   `json:"client_cert_pem,omitempty"`
	ClientKeyPEM       *string   `json:"client_key_pem,omitempty"`
	ClearClientCert    bool      `json:"clear_client_cert,omitempty"`
	InsecureSkipVerify *bool     `json:"insecure_skip_verify,omitempty"`
	AllowInternal      *bool     `json:"allow_internal,omitempty"`
	Sources            *[]string `json:"sources,omitempty"`
	Categories         *[]string `json:"categories,omitempty"`
	Outcomes           *[]string `json:"outcomes,omitempty"`
	BatchSize          *int      `json:"batch_size,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
}

type mcpSIEMPauseIn struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason,omitempty"`
}

func (s *Server) registerSIEMMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAuditVerify, false, "list_siem_sinks",
		"List configured real-time SIEM streaming sinks (RFC 5424 TLS Syslog, CEF, LEEF, Splunk HEC) with secrets redacted",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/siem/sinks", nil, nil
		})
	apiCallTool(s, srv, sess, tierAuditVerify, false, "show_siem_sink",
		"Show one real-time SIEM streaming sink with secrets redacted",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/siem/sinks/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_siem_sink",
		"Create a real-time SIEM streaming sink (syslog_tls or splunk_hec) with RFC 5424, CEF, LEEF, or Splunk JSON output",
		func(in siemCreateInput) (string, string, any, error) {
			return http.MethodPost, "/admin/siem/sinks", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_siem_sink",
		"Update an existing SIEM streaming sink while preserving omitted tokens and keys",
		func(in mcpSIEMUpdateIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/siem/sinks/%d", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_siem_sink",
		"Delete a SIEM streaming sink by ID",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/siem/sinks/%d", in.ID), nil, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "pause_siem_sink",
		"Pause audit streaming to a SIEM sink",
		func(in mcpSIEMPauseIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/siem/sinks/%d/pause", in.ID), in, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "resume_siem_sink",
		"Resume audit streaming to a paused SIEM sink and reset failure backoff",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/siem/sinks/%d/resume", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "test_siem_sink",
		"Send one synthetic audit event to verify SIEM collector connectivity, TLS/mTLS, and auth",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/siem/sinks/%d/test", in.ID), map[string]any{}, validateMCPPositiveID(in.ID)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "flush_siem",
		"Run an immediate SIEM audit streaming sweep across all due sinks",
		func(_ struct{}) (string, string, any, error) {
			return http.MethodPost, "/admin/siem/flush", map[string]any{}, nil
		})
}
