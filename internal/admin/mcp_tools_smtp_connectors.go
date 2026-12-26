package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpListSMTPConnectorsIn struct {
	Type string `json:"type,omitempty"`
}

type mcpSMTPConnectorIDIn struct {
	ID int64 `json:"id"`
}

type mcpSMTPConnectorBodyIn struct {
	Name                 string   `json:"name"`
	ConnectorType        string   `json:"connector_type"`
	Enabled              bool     `json:"enabled,omitempty"`
	Priority             int      `json:"priority,omitempty"`
	OrgID                int64    `json:"org_id,omitempty"`
	DomainID             int64    `json:"domain_id,omitempty"`
	MatchDomains         []string `json:"match_domains,omitempty"`
	SourceCIDRs          []string `json:"source_cidrs,omitempty"`
	AllowedSenders       []string `json:"allowed_senders,omitempty"`
	AllowedRecipients    []string `json:"allowed_recipients,omitempty"`
	SmarthostHost        string   `json:"smarthost_host,omitempty"`
	SmarthostPort        int      `json:"smarthost_port,omitempty"`
	SmarthostEncrypt     string   `json:"smarthost_encryption,omitempty"`
	SmarthostUsername    string   `json:"smarthost_username,omitempty"`
	SmarthostPassword    string   `json:"smarthost_password,omitempty"`
	KeepExistingPassword bool     `json:"keep_existing_password,omitempty"`
	RequireTLS           bool     `json:"require_tls,omitempty"`
	RequireAuth          bool     `json:"require_auth,omitempty"`
	RequireCert          bool     `json:"require_cert,omitempty"`
	CertFingerprints     []string `json:"cert_fingerprints,omitempty"`
	CertSANs             []string `json:"cert_sans,omitempty"`
	AllowExternalRelay   bool     `json:"allow_external_relay,omitempty"`
	HourlyQuota          int      `json:"hourly_quota,omitempty"`
	Note                 string   `json:"note,omitempty"`
}

type mcpUpdateSMTPConnectorIn struct {
	ID int64 `json:"id"`
	mcpSMTPConnectorBodyIn
}

func (b mcpSMTPConnectorBodyIn) toDir() directory.SMTPConnectorInput {
	return directory.SMTPConnectorInput{
		Name:                 b.Name,
		ConnectorType:        b.ConnectorType,
		Enabled:              b.Enabled,
		Priority:             b.Priority,
		OrgID:                b.OrgID,
		DomainID:             b.DomainID,
		MatchDomains:         b.MatchDomains,
		SourceCIDRs:          b.SourceCIDRs,
		AllowedSenders:       b.AllowedSenders,
		AllowedRecipients:    b.AllowedRecipients,
		SmarthostHost:        b.SmarthostHost,
		SmarthostPort:        b.SmarthostPort,
		SmarthostEncrypt:     b.SmarthostEncrypt,
		SmarthostUsername:    b.SmarthostUsername,
		SmarthostPassword:    b.SmarthostPassword,
		KeepExistingPassword: b.KeepExistingPassword,
		RequireTLS:           b.RequireTLS,
		RequireAuth:          b.RequireAuth,
		RequireCert:          b.RequireCert,
		CertFingerprints:     b.CertFingerprints,
		CertSANs:             b.CertSANs,
		AllowExternalRelay:   b.AllowExternalRelay,
		HourlyQuota:          b.HourlyQuota,
		Note:                 b.Note,
	}
}

func (s *Server) registerSMTPConnectorMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_smtp_connectors",
		"List partner and Direct Send SMTP connectors",
		func(in mcpListSMTPConnectorsIn) (string, string, any, error) {
			path := "/admin/smtp-connectors"
			if t := strings.TrimSpace(in.Type); t != "" {
				q := url.Values{}
				q.Set("type", t)
				path += "?" + q.Encode()
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_smtp_connector",
		"Show one SMTP connector by ID",
		func(in mcpSMTPConnectorIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/smtp-connectors/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_smtp_connector",
		"Create an outbound_partner, inbound_partner, or direct_send SMTP connector",
		func(in mcpSMTPConnectorBodyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/smtp-connectors", in.toDir(), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_smtp_connector",
		"Update an existing SMTP connector",
		func(in mcpUpdateSMTPConnectorIn) (string, string, any, error) {
			return http.MethodPut, "/admin/smtp-connectors/" + strconv.FormatInt(in.ID, 10), in.toDir(), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_smtp_connector",
		"Delete an SMTP connector",
		func(in mcpSMTPConnectorIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/smtp-connectors/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
}
