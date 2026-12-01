package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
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
			body := map[string]any{"name": in.Domain, "maxUser": in.MaxUsers}
			return http.MethodPost, "/admin/domains", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_domain", "Update domain settings",
		func(in mcpUpdateDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			body := map[string]any{
				"status":         in.Status,
				"maxUser":        in.MaxUsers,
				"title":          in.Title,
				"address":        in.Address,
				"adminName":      in.AdminName,
				"tel":            in.Tel,
				"plusAddressing": in.PlusAddressing,
				"mtaSTSEnabled":  in.MTASTSEnabled,
			}
			return http.MethodPut, "/admin/domains/" + id, body, err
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
	addMCPTool(srv, sess, tierDomainRead, false, "dns_records", "Show prescribed DNS records for a domain",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			dkimInfo, hasDKIM, err := s.dir.GetDKIMKeyInfo(dd.Name)
			if err != nil {
				return errResult(err.Error()), nil
			}
			var dkimName, dkimVal string
			if hasDKIM {
				dkimName = dkimInfo.Selector + "._domainkey." + dd.Name
				dkimVal = dkimInfo.PublicTXT
			}
			sts, _, err := s.dir.GetMTASTSSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			recs := PrescribeDomainDNS(dd.Name, s.paths.ServerHostname(), dkimName, dkimVal, sts, dd.MTASTSEnabled)
			return jsonResult(recs)
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "check_dns", "Run live DNS health check for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dnscheck", nil, err
		})
}

func (s *Server) registerDomainPolicyTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "set_catchall", "Set or clear a domain catch-all address",
		func(_ context.Context, in mcpCatchallIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetDomainCatchAll(dd.Name, strings.TrimSpace(in.Address)); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("catchall updated"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_split_domain", "Set or clear split-delivery relay host for a domain",
		func(_ context.Context, in mcpSplitDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetSplitRelayHost(dd.Name, strings.TrimSpace(in.Host)); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("split delivery updated"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_domain_gateway", "Set or clear per-domain outbound SMTP gateway",
		func(_ context.Context, in mcpDomainGatewayIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if in.Clear {
				if _, err := s.dir.DeleteSMTPGateway(dd.Name); err != nil {
					return errResult(err.Error()), nil
				}
				return textResult("domain gateway cleared"), nil
			}
			gw := directory.SMTPGateway{
				Enabled: in.Enabled, Host: in.Host, Port: in.Port,
				Encryption: in.Encryption, Username: in.Username, Password: in.Password,
			}
			if err := s.dir.SetSMTPGateway(dd.Name, gw); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain gateway updated"), nil
		})
	s.registerDomainBrandingAndDefaultsTools(srv, sess)
}

func (s *Server) registerDomainBrandingAndDefaultsTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "set_domain_branding", "Configure domain webmail branding",
		func(_ context.Context, in mcpDomainBrandingIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			b := directory.DomainBranding{
				AppName: in.AppName, LogoURL: in.LogoURL, PrimaryColor: in.PrimaryColor, FooterText: in.FooterText,
			}
			if err := s.dir.SetDomainBranding(dd.Name, b); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain branding updated"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_domain_sendername", "Configure domain sender display-name templates",
		func(_ context.Context, in mcpDomainSenderNameIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetDomainNameTemplates(dd.Name, in.Internal, in.External); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("sender name templates updated"), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_defaults", "Set per-domain new-user creation defaults",
		func(in mcpDomainDefaultsIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/createdefaults", in, err
		})
	s.registerDomainDefaultsAndThresholdTools(srv, sess)
}

func (s *Server) registerDomainDefaultsAndThresholdTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_domain_defaults", "Clear per-domain new-user creation defaults",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if _, err := s.dir.DeleteCreateDefaults(dd.ID); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain defaults cleared"), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_syncpolicy", "Set per-domain ActiveSync policy override",
		func(in mcpDomainSyncPolicyIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/syncpolicy", in.Policy, err
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_domain_spam_threshold", "Set per-domain spam kill threshold",
		func(_ context.Context, in mcpDomainSpamIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetDomainSpamThreshold(dd.Name, in.Threshold); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain spam threshold updated"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "set_av_scan", "Enable or disable inbound/outbound AV scanning for a domain",
		func(_ context.Context, in mcpDomainAVIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetDomainAVScan(dd.Name, in.Inbound, in.Outbound); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain AV scan updated"), nil
		})
}

func (s *Server) registerDomainDKIMTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_dkim", "List DKIM keys for a domain",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			keys, err := s.dir.ListDKIMKeys(dd.Name)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(keys)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "generate_dkim", "Generate a DKIM key for a domain",
		func(_ context.Context, in mcpDKIMGenIn) (*mcp.CallToolResult, error) {
			return s.mcpGenerateDKIM(sess, in)
		})
	s.registerDomainDKIMMutationTools(srv, sess)
}

func (s *Server) mcpGenerateDKIM(sess mcpSession, in mcpDKIMGenIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	sel := strings.TrimSpace(in.Selector)
	if sel == "" {
		sel = "hermex"
	}
	kt := strings.TrimSpace(in.KeyType)
	if kt == "" {
		kt = "rsa"
	}
	privPEM, dnsTXT, err := dkimsign.GenerateKey(kt)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.dir.SetDKIMKey(dd.Name, sel, privPEM, dnsTXT); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]string{"selector": sel, "public_txt": dnsTXT})
}

func (s *Server) registerDomainDKIMMutationTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "enable_dkim", "Enable or disable DKIM signing for a domain",
		func(_ context.Context, in mcpDKIMSelectorIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			enabled := in.Enabled == nil || *in.Enabled
			if err := s.dir.SetDKIMEnabled(dd.Name, enabled); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult(fmt.Sprintf("dkim enabled=%v", enabled)), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "activate_dkim", "Set a DKIM selector as active for signing",
		func(_ context.Context, in mcpDKIMSelectorIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			sel := strings.TrimSpace(in.Selector)
			if sel == "" {
				return errResult("selector is required"), nil
			}
			if err := s.dir.SetActiveDKIMKey(dd.Name, sel); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("dkim selector activated"), nil
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_dkim", "Delete a DKIM key (or selector) for a domain",
		func(_ context.Context, in mcpDKIMSelectorIn) (*mcp.CallToolResult, error) {
			return s.mcpDeleteDKIM(sess, in)
		})
}

func (s *Server) mcpDeleteDKIM(sess mcpSession, in mcpDKIMSelectorIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if sel := strings.TrimSpace(in.Selector); sel != "" {
		if err := s.dir.DeleteDKIMKeySelector(dd.Name, sel); err != nil {
			return errResult(err.Error()), nil
		}
		return textResult("dkim selector deleted"), nil
	}
	if err := s.dir.DeleteDKIMKey(dd.Name); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("dkim keys deleted"), nil
}
