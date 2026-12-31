package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/securitytxt"
)

type mcpSecTxtDomainIn struct {
	DomainID int64 `json:"domain_id,omitempty" jsonschema:"0 for global policy or a hosted domain ID"`
}

type mcpSecTxtSetIn struct {
	DomainID             int64                  `json:"domain_id,omitempty" jsonschema:"0 for global policy or a hosted domain ID"`
	Enabled              bool                   `json:"enabled"`
	SignMode             string                 `json:"sign_mode,omitempty" jsonschema:"unsigned, managed, or presigned"`
	Contacts             []string               `json:"contacts,omitempty" jsonschema:"One or more mailto:, tel:, or https:// URIs"`
	Expires              string                 `json:"expires,omitempty" jsonschema:"RFC 3339 future timestamp (within 366 days)"`
	AutoCanonical        *bool                  `json:"auto_canonical,omitempty"`
	CanonicalURLs        []string               `json:"canonical_urls,omitempty"`
	PublishEncryptionURL *bool                  `json:"publish_encryption_url,omitempty"`
	EncryptionURLs       []string               `json:"encryption_urls,omitempty"`
	AcknowledgmentsURLs  []string               `json:"acknowledgments_urls,omitempty"`
	HiringURLs           []string               `json:"hiring_urls,omitempty"`
	PolicyURLs           []string               `json:"policy_urls,omitempty"`
	PreferredLanguages   string                 `json:"preferred_languages,omitempty"`
	Comments             []string               `json:"comments,omitempty"`
	ExtFields            []securitytxt.ExtField `json:"ext_fields,omitempty"`
	PresignedBody        string                 `json:"presigned_body,omitempty"`
	PublicKeyArmor       string                 `json:"public_key_armor,omitempty"`
}

type mcpSecTxtGenKeyIn struct {
	DomainID   int64  `json:"domain_id,omitempty"`
	Algorithm  string `json:"algorithm,omitempty" jsonschema:"curve25519 or rsa4096"`
	ExpiryDays int    `json:"expiry_days,omitempty" jsonschema:"Key lifetime in days (0..3650, default 365)"`
}

type mcpSecTxtImportKeyIn struct {
	DomainID        int64  `json:"domain_id,omitempty"`
	PrivateKeyArmor string `json:"private_key_armor"`
	Passphrase      string `json:"passphrase"`
	PublicKeyArmor  string `json:"public_key_armor,omitempty"`
}

type mcpSecTxtPreviewIn struct {
	DomainID int64  `json:"domain_id,omitempty"`
	Host     string `json:"host,omitempty"`
}

func (s *Server) registerSecurityTxtMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_security_txt",
		"Show global (domain_id=0) or per-domain RFC 9116 security.txt policy",
		func(in mcpSecTxtDomainIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/security-txt?domain_id=%d", in.DomainID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_security_txt_overrides",
		"List per-domain RFC 9116 security.txt overrides in scope",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/security-txt/overrides", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_security_txt",
		"Create or update global or per-domain RFC 9116 security.txt policy",
		func(in mcpSecTxtSetIn) (string, string, any, error) {
			return http.MethodPut, "/admin/security-txt", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_security_txt_override",
		"Delete a per-domain RFC 9116 security.txt override (domain_id > 0)",
		func(in mcpSecTxtDomainIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/security-txt?domain_id=%d", in.DomainID), nil, nil
		})
	s.registerSecurityTxtKeyMCPTools(srv, sess)
}

func (s *Server) registerSecurityTxtKeyMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "generate_security_txt_key",
		"Generate an encrypted OpenPGP signing keypair for RFC 9116 security.txt",
		func(in mcpSecTxtGenKeyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/security-txt/key/generate", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "import_security_txt_key",
		"Import a passphrase-protected OpenPGP signing keypair for RFC 9116 security.txt",
		func(in mcpSecTxtImportKeyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/security-txt/key/import", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_security_txt_key",
		"Delete the stored OpenPGP signing key for global or per-domain security.txt",
		func(in mcpSecTxtDomainIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/security-txt/key?domain_id=%d", in.DomainID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "preview_security_txt",
		"Preview the rendered (and clearsigned when managed) RFC 9116 security.txt output",
		func(in mcpSecTxtPreviewIn) (string, string, any, error) {
			q := url.Values{"domain_id": {strconv.FormatInt(in.DomainID, 10)}}
			if h := strings.TrimSpace(in.Host); h != "" {
				q.Set("host", h)
			}
			return http.MethodGet, "/admin/security-txt/preview?" + q.Encode(), nil, nil
		})
}
