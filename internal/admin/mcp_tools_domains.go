package admin

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpEmptyIn struct{}

type mcpDomainIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
}

type mcpCreateDomainIn struct {
	Domain   string `json:"domain" jsonschema:"domain name to create"`
	MaxUsers int64  `json:"max_users,omitempty" jsonschema:"optional max users (0 for unlimited)"`
}

type mcpUpdateDomainIn struct {
	Domain         string  `json:"domain" jsonschema:"domain name or numeric ID"`
	Status         *int    `json:"status,omitempty" jsonschema:"domain status (0 active, 1 suspended)"`
	MaxUsers       *int64  `json:"max_users,omitempty" jsonschema:"max users (0 for unlimited)"`
	OrgID          *int64  `json:"org_id,omitempty" jsonschema:"organization ID"`
	Title          *string `json:"title,omitempty"`
	Address        *string `json:"address,omitempty"`
	AdminName      *string `json:"admin_name,omitempty"`
	Tel            *string `json:"tel,omitempty"`
	PlusAddressing *bool   `json:"plus_addressing,omitempty"`
	MTASTSEnabled  *bool   `json:"mta_sts_enabled,omitempty"`
}

type mcpDeleteDomainIn struct {
	Domain      string `json:"domain" jsonschema:"domain name or numeric ID"`
	DeleteFiles bool   `json:"delete_files,omitempty" jsonschema:"also remove on-disk mailboxes"`
}

type mcpCatchallIn struct {
	Domain  string `json:"domain" jsonschema:"domain name or numeric ID"`
	Address string `json:"address,omitempty" jsonschema:"catch-all target email, empty to clear"`
}

type mcpSplitDomainIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	Host   string `json:"host,omitempty" jsonschema:"split relay host:port, empty to clear"`
}

type mcpDomainGatewayIn struct {
	Domain     string `json:"domain" jsonschema:"domain name or numeric ID"`
	Enabled    bool   `json:"enabled"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Encryption string `json:"encryption,omitempty" jsonschema:"starttls, tls, or none"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Clear      bool   `json:"clear,omitempty" jsonschema:"remove domain gateway override"`
}

type mcpDomainBrandingIn struct {
	Domain       string `json:"domain" jsonschema:"domain name or numeric ID"`
	AppName      string `json:"app_name,omitempty"`
	LogoURL      string `json:"logo_url,omitempty"`
	PrimaryColor string `json:"primary_color,omitempty"`
	FooterText   string `json:"footer_text,omitempty"`
}

type mcpDomainSenderNameIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Internal string `json:"internal,omitempty"`
	External string `json:"external,omitempty"`
}

type mcpDomainDefaultsIn struct {
	Domain    string `json:"domain" jsonschema:"domain name or numeric ID"`
	Lang      string `json:"lang,omitempty"`
	POP3IMAP  *bool  `json:"pop3_imap,omitempty"`
	SMTP      *bool  `json:"smtp,omitempty"`
	ChgPasswd *bool  `json:"chgpasswd,omitempty"`
	Web       *bool  `json:"web,omitempty"`
	EAS       *bool  `json:"eas,omitempty"`
	DAV       *bool  `json:"dav,omitempty"`
	StorageMB *int64 `json:"storage_mb,omitempty"`
	ReceiveMB *int64 `json:"receive_mb,omitempty"`
	SendMB    *int64 `json:"send_mb,omitempty"`
}

type mcpDomainSyncPolicyIn struct {
	Domain string         `json:"domain" jsonschema:"domain name or numeric ID"`
	Policy map[string]any `json:"policy" jsonschema:"EAS policy override fields"`
}

type mcpDomainSpamIn struct {
	Domain    string `json:"domain" jsonschema:"domain name or numeric ID"`
	Threshold *int   `json:"threshold,omitempty" jsonschema:"spam threshold, null/omitted to inherit"`
}

type mcpDomainAVIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Inbound  bool   `json:"inbound"`
	Outbound bool   `json:"outbound"`
}

type mcpDKIMGenIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector,omitempty" jsonschema:"DKIM selector (default hermex)"`
	KeyType  string `json:"key_type,omitempty" jsonschema:"rsa or ed25519"`
}

type mcpDKIMSelectorIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

func (s *Server) registerDomainMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerDomainCoreTools(srv, sess)
	s.registerDomainPolicyTools(srv, sess)
	s.registerDomainDKIMTools(srv, sess)
}

func (s *Server) registerDomainCoreTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_domains", "List domains visible to the admin",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/domains", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_domain", "Show detailed configuration for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id, nil, err
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_domain", "Create a new served domain",
		func(in mcpCreateDomainIn) (string, string, any, error) {
			body := map[string]any{"domain": in.Domain, "maxUser": in.MaxUsers}
			return http.MethodPost, "/admin/domains", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_domain", "Update domain settings",
		func(in mcpUpdateDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id, in, err
		})
	apiCallTool(s, srv, sess, tierPurge, true, "delete_domain", "Delete or purge a domain",
		func(in mcpDeleteDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			path := "/admin/domains/" + id
			if in.DeleteFiles {
				path += "?deleteFiles=true"
			}
			return http.MethodDelete, path, nil, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "dns_records", "Show prescribed DNS records for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dnsrecords", nil, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "check_dns", "Run live DNS health check for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dnscheck", nil, err
		})
}

func (s *Server) registerDomainPolicyTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_catchall", "Set or clear a domain catch-all address",
		func(in mcpCatchallIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/catchall", map[string]string{"address": in.Address}, err
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_split_domain", "Set or clear split-delivery relay host for a domain",
		func(in mcpSplitDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/split", map[string]string{"host": in.Host}, err
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_gateway", "Set or clear per-domain outbound SMTP gateway",
		func(in mcpDomainGatewayIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			if in.Clear {
				return http.MethodDelete, "/admin/domains/" + id + "/gateway", nil, nil
			}
			return http.MethodPut, "/admin/domains/" + id + "/gateway", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_branding", "Configure domain webmail branding",
		func(in mcpDomainBrandingIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/branding", in, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_sendername", "Configure domain sender display-name templates",
		func(in mcpDomainSenderNameIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/sendername", in, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_defaults", "Set per-domain new-user creation defaults",
		func(in mcpDomainDefaultsIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/createdefaults", in, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_domain_defaults", "Clear per-domain new-user creation defaults",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodDelete, "/admin/domains/" + id + "/createdefaults", nil, err
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_syncpolicy", "Set per-domain ActiveSync policy override",
		func(in mcpDomainSyncPolicyIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/syncpolicy", in.Policy, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_spam_threshold", "Set per-domain spam kill threshold",
		func(in mcpDomainSpamIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/spam-threshold", map[string]any{"threshold": in.Threshold}, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_av_scan", "Enable or disable inbound/outbound AV scanning for a domain",
		func(in mcpDomainAVIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/avscan", map[string]bool{"inbound": in.Inbound, "outbound": in.Outbound}, err
		})
}

func (s *Server) registerDomainDKIMTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_dkim", "List DKIM keys for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dkim", nil, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "generate_dkim", "Generate a DKIM key for a domain",
		func(in mcpDKIMGenIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			body := map[string]string{"selector": in.Selector, "key_type": in.KeyType}
			return http.MethodPost, "/admin/domains/" + id + "/dkim/generate", body, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "enable_dkim", "Enable or disable DKIM signing for a domain",
		func(in mcpDKIMSelectorIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			body := map[string]any{"enabled": enabled, "selector": in.Selector}
			return http.MethodPut, "/admin/domains/" + id + "/dkim/enable", body, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "activate_dkim", "Set a DKIM selector as active for signing",
		func(in mcpDKIMSelectorIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			sel := strings.TrimSpace(in.Selector)
			if sel == "" {
				return "", "", nil, fmt.Errorf("selector is required")
			}
			return http.MethodPost, "/admin/domains/" + id + "/dkim/" + pathEscape(sel) + "/activate", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_dkim", "Delete a DKIM key (or selector) for a domain",
		func(in mcpDKIMSelectorIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			if sel := strings.TrimSpace(in.Selector); sel != "" {
				return http.MethodDelete, "/admin/domains/" + id + "/dkim/" + pathEscape(sel), nil, nil
			}
			return http.MethodDelete, "/admin/domains/" + id + "/dkim", nil, nil
		})
}
