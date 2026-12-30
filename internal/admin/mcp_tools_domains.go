package admin

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
	"hermex/internal/easpolicy"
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
	Domain                    string  `json:"domain" jsonschema:"domain name or numeric ID"`
	Status                    *int    `json:"status,omitempty" jsonschema:"domain status (0 active, 1 suspended)"`
	Homeserver                *int    `json:"homeserver,omitempty" jsonschema:"default backend node ID for new mailboxes (0-255)"`
	MaxUsers                  *int64  `json:"max_users,omitempty" jsonschema:"max users (0 for unlimited)"`
	OrgID                     *int64  `json:"org_id,omitempty" jsonschema:"organization ID"`
	Title                     *string `json:"title,omitempty"`
	Address                   *string `json:"address,omitempty"`
	AdminName                 *string `json:"admin_name,omitempty"`
	Tel                       *string `json:"tel,omitempty"`
	PlusAddressing            *bool   `json:"plus_addressing,omitempty"`
	MTASTSEnabled             *bool   `json:"mta_sts_enabled,omitempty"`
	WKDEnabled                *bool   `json:"wkd_enabled,omitempty"`
	AutocryptEnabled          *bool   `json:"autocrypt_enabled,omitempty"`
	HKPEnabled                *bool   `json:"hkp_enabled,omitempty"`
	DANEEnabled               *bool   `json:"dane_enabled,omitempty"`
	LDAPSRVEnabled            *bool   `json:"ldap_srv_enabled,omitempty"`
	MobileConfigEnabled       *bool   `json:"mobileconfig_enabled,omitempty"`
	SieveRuleMode             *string `json:"sieve_rule_mode,omitempty" jsonschema:"domain sieve order: empty to inherit, sieve_first, sieve_only, or rules_first"`
	DefaultRelayPriority      *int    `json:"default_relay_priority,omitempty" jsonschema:"default RFC 6710 MT-PRIORITY (-9 to 9) for outbound mail from this domain"`
	ClearDefaultRelayPriority *bool   `json:"clear_default_relay_priority,omitempty" jsonschema:"clear domain default_relay_priority back to inherit"`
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
	Domain              string `json:"domain" jsonschema:"domain name or numeric ID"`
	AppName             string `json:"app_name,omitempty"`
	LogoURL             string `json:"logo_url,omitempty"`
	FaviconURL          string `json:"favicon_url,omitempty"`
	LoginBgURL          string `json:"login_bg_url,omitempty"`
	LoginBgColor        string `json:"login_bg_color,omitempty"`
	PrimaryColor        string `json:"primary_color,omitempty"`
	AccentColor         string `json:"accent_color,omitempty"`
	BackgroundColor     string `json:"background_color,omitempty"`
	SurfaceColor        string `json:"surface_color,omitempty"`
	TextColor           string `json:"text_color,omitempty"`
	SidebarColor        string `json:"sidebar_color,omitempty"`
	DarkPrimaryColor    string `json:"dark_primary_color,omitempty"`
	DarkBackgroundColor string `json:"dark_background_color,omitempty"`
	DarkSurfaceColor    string `json:"dark_surface_color,omitempty"`
	DarkTextColor       string `json:"dark_text_color,omitempty"`
	FooterText          string `json:"footer_text,omitempty"`
	PrivacyURL          string `json:"privacy_url,omitempty"`
	TermsURL            string `json:"terms_url,omitempty"`
	SupportURL          string `json:"support_url,omitempty"`
	LegalNotice         string `json:"legal_notice,omitempty"`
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
	Sieve     *bool  `json:"sieve,omitempty"`
	JMAP      *bool  `json:"jmap,omitempty"`
	StorageMB *int64 `json:"storage_mb,omitempty"`
	ReceiveMB *int64 `json:"receive_mb,omitempty"`
	SendMB    *int64 `json:"send_mb,omitempty"`
}

type mcpDomainSyncPolicyIn struct {
	Domain string         `json:"domain" jsonschema:"domain name or numeric ID"`
	Policy map[string]any `json:"policy" jsonschema:"EAS policy override fields (scalars, ApprovedApplicationList, UnapprovedInROMApplicationList)"`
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

type mcpEnableDKIMIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector,omitempty" jsonschema:"optional selector to activate before enabling"`
	Enabled  *bool  `json:"enabled,omitempty" jsonschema:"enable or disable DKIM signing (default true)"`
}

type mcpActivateDKIMIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector" jsonschema:"DKIM selector to activate"`
}

type mcpDeleteDKIMIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector,omitempty" jsonschema:"optional selector to delete; omit to delete all"`
}

type mcpSetDKIMModeIn struct {
	Domain      string `json:"domain" jsonschema:"domain name or numeric ID"`
	SigningMode string `json:"signing_mode" jsonschema:"single or dual (concurrent RSA + Ed25519)"`
}

type mcpSetDKIMRotationIn struct {
	Domain          string `json:"domain" jsonschema:"domain name or numeric ID"`
	SigningMode     string `json:"signing_mode,omitempty" jsonschema:"single or dual"`
	Enabled         *bool  `json:"enabled,omitempty"`
	IntervalDays    *int   `json:"interval_days,omitempty"`
	GracePeriodDays *int   `json:"grace_period_days,omitempty"`
	KeyType         string `json:"key_type,omitempty" jsonschema:"rsa, ed25519, or dual"`
	SelectorPrefix  string `json:"selector_prefix,omitempty"`
	AutoPublishDNS  *bool  `json:"auto_publish_dns,omitempty"`
	RevokeMode      string `json:"revoke_mode,omitempty"`
	DNSProviderID   *int64 `json:"dns_provider_id,omitempty"`
	Reset           bool   `json:"reset,omitempty" jsonschema:"true to clear domain override and inherit global defaults"`
}

type mcpRotateDKIMIn struct {
	Domain    string `json:"domain" jsonschema:"domain name or numeric ID"`
	CheckOnly bool   `json:"check_only,omitempty" jsonschema:"true to only check DNS propagation and promote/retire due keys without staging a new key"`
}

type mcpRetireDKIMIn struct {
	Domain   string `json:"domain" jsonschema:"domain name or numeric ID"`
	Selector string `json:"selector" jsonschema:"non-active DKIM selector to retire immediately"`
}

type mcpCreateCannedIn struct {
	Domain       string   `json:"domain" jsonschema:"domain name or numeric ID"`
	Name         string   `json:"name" jsonschema:"template display name"`
	Category     string   `json:"category,omitempty" jsonschema:"optional template category"`
	Shortcut     string   `json:"shortcut,omitempty" jsonschema:"optional /shortcut trigger ([a-z0-9_-])"`
	Subject      string   `json:"subject,omitempty" jsonschema:"optional subject template"`
	Body         string   `json:"body" jsonschema:"template body"`
	IsHTML       bool     `json:"is_html,omitempty" jsonschema:"true when body contains HTML"`
	Scope        string   `json:"scope,omitempty" jsonschema:"sharing scope: domain, team, or personal"`
	OwnerEmail   string   `json:"owner_email,omitempty" jsonschema:"optional owner email for personal or user-owned team templates"`
	DefaultTo    []string `json:"default_to,omitempty" jsonschema:"optional default To recipient emails"`
	DefaultCc    []string `json:"default_cc,omitempty" jsonschema:"optional default Cc recipient emails"`
	DefaultBcc   []string `json:"default_bcc,omitempty" jsonschema:"optional default Bcc recipient emails"`
	WorkspaceIDs []string `json:"workspace_ids,omitempty" jsonschema:"team workspace IDs when scope is team"`
}

type mcpUpdateCannedIn struct {
	Domain       string   `json:"domain" jsonschema:"domain name or numeric ID"`
	ID           int64    `json:"id" jsonschema:"canned response ID"`
	Name         string   `json:"name" jsonschema:"template display name"`
	Category     string   `json:"category,omitempty" jsonschema:"optional template category"`
	Shortcut     string   `json:"shortcut,omitempty" jsonschema:"optional /shortcut trigger ([a-z0-9_-])"`
	Subject      string   `json:"subject,omitempty" jsonschema:"optional subject template"`
	Body         string   `json:"body" jsonschema:"template body"`
	IsHTML       bool     `json:"is_html,omitempty" jsonschema:"true when body contains HTML"`
	Scope        string   `json:"scope,omitempty" jsonschema:"sharing scope: domain, team, or personal"`
	OwnerEmail   string   `json:"owner_email,omitempty" jsonschema:"optional owner email"`
	DefaultTo    []string `json:"default_to,omitempty" jsonschema:"optional default To recipient emails"`
	DefaultCc    []string `json:"default_cc,omitempty" jsonschema:"optional default Cc recipient emails"`
	DefaultBcc   []string `json:"default_bcc,omitempty" jsonschema:"optional default Bcc recipient emails"`
	WorkspaceIDs []string `json:"workspace_ids,omitempty" jsonschema:"team workspace IDs when scope is team"`
}

type mcpDeleteCannedIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	ID     int64  `json:"id" jsonschema:"canned response ID"`
}

type mcpListCannedAttachmentsIn struct {
	Domain string `json:"domain" jsonschema:"domain name or numeric ID"`
	ID     int64  `json:"id" jsonschema:"canned response ID"`
}

type mcpAddCannedAttachmentIn struct {
	Domain        string `json:"domain" jsonschema:"domain name or numeric ID"`
	ID            int64  `json:"id" jsonschema:"canned response ID"`
	Filename      string `json:"filename" jsonschema:"attachment filename"`
	ContentBase64 string `json:"content_base64" jsonschema:"base64-encoded file payload (max 5 MiB decoded)"`
}

type mcpDeleteCannedAttachmentIn struct {
	Domain       string `json:"domain" jsonschema:"domain name or numeric ID"`
	ID           int64  `json:"id" jsonschema:"canned response ID"`
	AttachmentID int64  `json:"attachment_id" jsonschema:"attachment ID to delete"`
}

func (s *Server) registerDomainMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerDomainCoreTools(srv, sess)
	s.registerDomainAliasMCPTools(srv, sess)
	s.registerDomainPolicyTools(srv, sess)
	s.registerDomainDKIMTools(srv, sess)
	s.registerDomainCannedResponseTools(srv, sess)
}

type mcpDomainAliasIDIn struct {
	Alias string `json:"alias" jsonschema:"alias domain name or numeric ID"`
}

type mcpCreateDomainAliasIn struct {
	AliasDomain   string `json:"alias_domain" jsonschema:"secondary alias domain name"`
	TargetDomain  string `json:"target_domain" jsonschema:"primary target domain name or numeric ID"`
	AllowSendAs   *bool  `json:"allow_send_as,omitempty"`
	MTASTSEnabled bool   `json:"mta_sts_enabled,omitempty"`
	WKDEnabled    bool   `json:"wkd_enabled,omitempty"`
	DANEEnabled   bool   `json:"dane_enabled,omitempty"`
}

type mcpUpdateDomainAliasIn struct {
	Alias         string `json:"alias" jsonschema:"alias domain name or numeric ID"`
	Status        *int   `json:"status,omitempty" jsonschema:"0 active, 1 suspended"`
	AllowSendAs   *bool  `json:"allow_send_as,omitempty"`
	MTASTSEnabled *bool  `json:"mta_sts_enabled,omitempty"`
	WKDEnabled    *bool  `json:"wkd_enabled,omitempty"`
	DANEEnabled   *bool  `json:"dane_enabled,omitempty"`
}

func (s *Server) resolveMCPDomainAlias(sess mcpSession, nameOrID string, write bool) (DomainAliasStore, directory.DomainAlias, error) {
	st, ok := s.domainAliasStore()
	if !ok {
		return nil, directory.DomainAlias{}, fmt.Errorf("domain aliases unavailable")
	}
	var (
		alias directory.DomainAlias
		found bool
		err   error
	)
	var id int64
	if _, scanErr := fmt.Sscanf(strings.TrimSpace(nameOrID), "%d", &id); scanErr == nil && id > 0 {
		alias, found, err = st.GetDomainAlias(id)
	} else {
		alias, found, err = st.GetDomainAliasByName(nameOrID)
	}
	if err != nil {
		return nil, directory.DomainAlias{}, err
	}
	if !found {
		return nil, directory.DomainAlias{}, fmt.Errorf("domain alias %q not found", nameOrID)
	}
	if _, err := s.requireDomainAccess(sess, fmt.Sprintf("%d", alias.TargetDomainID), write); err != nil {
		return nil, directory.DomainAlias{}, err
	}
	return st, alias, nil
}

func (s *Server) resolveDomainOrAliasAccess(sess mcpSession, nameOrID string, write bool) (domainName string, alias *directory.DomainAlias, err error) {
	dd, dErr := s.requireDomainAccess(sess, nameOrID, write)
	if dErr == nil {
		return dd.Name, nil, nil
	}
	if strings.Contains(strings.ToLower(dErr.Error()), "forbidden") {
		return "", nil, dErr
	}
	_, al, aErr := s.resolveMCPDomainAlias(sess, nameOrID, write)
	if aErr != nil {
		if strings.Contains(strings.ToLower(aErr.Error()), "forbidden") {
			return "", nil, aErr
		}
		return "", nil, dErr
	}
	return al.AliasDomain, &al, nil
}

func (s *Server) registerDomainAliasMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_domain_aliases", "List domain aliases visible to the admin",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			return s.mcpListDomainAliases(sess)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_domain_alias", "Show a domain alias record",
		func(_ context.Context, in mcpDomainAliasIDIn) (*mcp.CallToolResult, error) {
			_, al, err := s.resolveMCPDomainAlias(sess, in.Alias, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(al)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "create_domain_alias", "Create a domain alias mirroring a primary domain",
		func(_ context.Context, in mcpCreateDomainAliasIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateDomainAlias(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "update_domain_alias", "Update a domain alias",
		func(_ context.Context, in mcpUpdateDomainAliasIn) (*mcp.CallToolResult, error) {
			return s.mcpUpdateDomainAlias(sess, in)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_domain_alias", "Delete a domain alias and its DKIM keys",
		func(_ context.Context, in mcpDomainAliasIDIn) (*mcp.CallToolResult, error) {
			st, al, err := s.resolveMCPDomainAlias(sess, in.Alias, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if _, err := st.DeleteDomainAlias(al.ID); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain alias deleted"), nil
		})
}

func (s *Server) mcpListDomainAliases(sess mcpSession) (*mcp.CallToolResult, error) {
	st, ok := s.domainAliasStore()
	if !ok {
		return errResult("domain aliases unavailable"), nil
	}
	list, err := st.ListDomainAliases()
	if err != nil {
		return errResult(err.Error()), nil
	}
	out := make([]directory.DomainAlias, 0, len(list))
	for i := range list {
		if domainReadAllowed(sess.perms, list[i].TargetDomainID) {
			out = append(out, list[i])
		}
	}
	return jsonResult(out)
}

func (s *Server) mcpCreateDomainAlias(sess mcpSession, in mcpCreateDomainAliasIn) (*mcp.CallToolResult, error) {
	st, ok := s.domainAliasStore()
	if !ok {
		return errResult("domain aliases unavailable"), nil
	}
	dd, err := s.requireDomainAccess(sess, in.TargetDomain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	allowSendAs := in.AllowSendAs == nil || *in.AllowSendAs
	id, err := st.CreateDomainAlias(in.AliasDomain, dd.ID, allowSendAs, in.MTASTSEnabled, in.WKDEnabled, in.DANEEnabled)
	if err != nil {
		return errResult(err.Error()), nil
	}
	al, found, gErr := st.GetDomainAlias(id)
	if gErr != nil || !found {
		return errResult(errMsgOr(gErr, "domain alias not found")), nil
	}
	return jsonResult(al)
}

func (s *Server) mcpUpdateDomainAlias(sess mcpSession, in mcpUpdateDomainAliasIn) (*mcp.CallToolResult, error) {
	st, cur, err := s.resolveMCPDomainAlias(sess, in.Alias, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	upd := directory.DomainAliasUpdate{
		Status:        orKeep(in.Status, cur.Status),
		AllowSendAs:   orKeep(in.AllowSendAs, cur.AllowSendAs),
		MTASTSEnabled: orKeep(in.MTASTSEnabled, cur.MTASTSEnabled),
		WKDEnabled:    orKeep(in.WKDEnabled, cur.WKDEnabled),
		DANEEnabled:   orKeep(in.DANEEnabled, cur.DANEEnabled),
	}
	if _, err := st.UpdateDomainAlias(cur.ID, upd); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("domain alias updated"), nil
}

type mcpDomainView struct {
	directory.DomainDetail
	CatchAll       string                        `json:"catchall,omitempty"`
	SplitRelayHost string                        `json:"split_relay_host,omitempty"`
	Gateway        *mcpRedactedGateway           `json:"gateway,omitempty"`
	AVScan         mcpAVScanView                 `json:"av_scan"`
	SpamThreshold  *int                          `json:"spam_threshold,omitempty"`
	Branding       *directory.DomainBranding     `json:"branding,omitempty"`
	SenderName     *mcpSenderNameView            `json:"sender_name,omitempty"`
	CreateDefaults *directory.UserCreateDefaults `json:"create_defaults,omitempty"`
	SyncPolicy     easpolicy.Policy              `json:"sync_policy,omitempty"`
}

type mcpRedactedGateway struct {
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Encryption  string `json:"encryption"`
	Username    string `json:"username,omitempty"`
	PasswordSet bool   `json:"password_set"`
}

type mcpAVScanView struct {
	Inbound  bool `json:"inbound"`
	Outbound bool `json:"outbound"`
}

type mcpSenderNameView struct {
	Internal string `json:"internal,omitempty"`
	External string `json:"external,omitempty"`
}

func (s *Server) buildDomainView(dd directory.DomainDetail) (mcpDomainView, error) {
	view := mcpDomainView{DomainDetail: dd}
	if err := s.fillDomainRouting(&view, dd.Name); err != nil {
		return mcpDomainView{}, err
	}
	if err := s.fillDomainCustomization(&view, dd.Name, dd.ID); err != nil {
		return mcpDomainView{}, err
	}
	return view, nil
}

func (s *Server) fillDomainRouting(view *mcpDomainView, domain string) error {
	if addr, found, err := s.dir.GetDomainCatchAll(domain); err != nil {
		return err
	} else if found {
		view.CatchAll = addr
	}
	host, err := s.dir.SplitRelayHost(domain)
	if err != nil {
		return err
	}
	view.SplitRelayHost = host
	if gw, found, err := s.dir.GetSMTPGateway(domain); err != nil {
		return err
	} else if found {
		view.Gateway = &mcpRedactedGateway{
			Enabled: gw.Enabled, Host: gw.Host, Port: gw.Port,
			Encryption: gw.Encryption, Username: gw.Username, PasswordSet: gw.Password != "",
		}
	}
	inScan, outScan, err := s.dir.GetDomainAVScan(domain)
	if err != nil {
		return err
	}
	view.AVScan = mcpAVScanView{Inbound: inScan, Outbound: outScan}
	th, err := s.dir.GetDomainSpamThreshold(domain)
	if err != nil {
		return err
	}
	view.SpamThreshold = th
	return nil
}

func (s *Server) fillDomainCustomization(view *mcpDomainView, domain string, domID int64) error {
	if err := s.fillDomainBrandingAndSender(view, domain); err != nil {
		return err
	}
	if cd, found, err := s.dir.GetCreateDefaults(domID); err != nil {
		return err
	} else if found {
		view.CreateDefaults = &cd.User
	}
	pol, err := s.dir.GetDomainSyncPolicy(domain)
	if err != nil {
		return err
	}
	if len(pol) > 0 {
		view.SyncPolicy = pol
	}
	return nil
}

func (s *Server) fillDomainBrandingAndSender(view *mcpDomainView, domain string) error {
	if br, found, err := s.dir.GetDomainBranding(domain); err != nil {
		return err
	} else if found {
		view.Branding = &br
	}
	inTpl, exTpl, err := s.dir.GetDomainNameTemplates(domain)
	if err != nil {
		return err
	}
	if inTpl != "" || exTpl != "" {
		view.SenderName = &mcpSenderNameView{Internal: inTpl, External: exTpl}
	}
	return nil
}

func (s *Server) registerDomainCoreTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_domains", "List domains visible to the admin",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/domains", nil, nil
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_domain", "Show detailed configuration for a domain",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			view, err := s.buildDomainView(dd)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(view)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_domain", "Create a new served domain",
		func(in mcpCreateDomainIn) (string, string, any, error) {
			body := map[string]any{"name": in.Domain, "maxUser": in.MaxUsers}
			return http.MethodPost, "/admin/domains", body, nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "update_domain", "Update domain settings",
		func(_ context.Context, in mcpUpdateDomainIn) (*mcp.CallToolResult, error) {
			return s.mcpUpdateDomain(sess, in)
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
			return s.mcpDNSRecords(sess, in)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "check_dns", "Run live DNS health check for a domain",
		func(ctx context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			return s.mcpCheckDNS(ctx, sess, in)
		})
}

func (s *Server) mcpDNSRecords(sess mcpSession, in mcpDomainIn) (*mcp.CallToolResult, error) {
	domName, alias, err := s.resolveDomainOrAliasAccess(sess, in.Domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if alias != nil {
		recs, rErr := s.buildAliasDNSRecords(*alias)
		if rErr != nil {
			return errResult(rErr.Error()), nil
		}
		return jsonResult(recs)
	}
	dd, err := s.requireDomainAccess(sess, domName, false)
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
	sts, found, err := s.dir.GetMTASTSSettings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		sts = directory.MTASTSSettings{}
	}
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	opts := DomainDNSOptions{
		MTASTSEnabled:       dd.MTASTSEnabled,
		WKDEnabled:          dd.WKDEnabled,
		HKPEnabled:          dd.HKPEnabled,
		DANEEnabled:         dd.DANEEnabled,
		LDAPSRVEnabled:      dd.LDAPSRVEnabled,
		TLSAValue:           ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(dd.Name),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(dd.Name),
		ExtraDKIMKeys:       s.extraDKIMKeys(dd.Name),
		DMARCPolicy:         s.domainDMARCPolicyOptByName(dd.Name),
		SPFFlattener:        s.domainSPFFlattenerOptByName(dd.Name),
		WildcardSubdomainMX: s.wildcardSubdomainMXEnabled(dd.Name),
		HTTPSRecordEnabled:  hasHTTPS,
		HTTPSRecordValue:    httpsRec,
	}
	recs := PrescribeDomainDNSWithOptions(dd.Name, s.paths.ServerHostname(), dkimName, dkimVal, sts, opts)
	return jsonResult(recs)
}

func (s *Server) mcpCheckDNS(ctx context.Context, sess mcpSession, in mcpDomainIn) (*mcp.CallToolResult, error) {
	domName, alias, err := s.resolveDomainOrAliasAccess(sess, in.Domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if alias != nil {
		rep, rErr := s.runAliasDNSCheck(ctx, *alias)
		if rErr != nil {
			return errResult(rErr.Error()), nil
		}
		return jsonResult(rep)
	}
	dd, err := s.requireDomainAccess(sess, domName, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	selector, err := s.dkimSelectorOf(dd.Name)
	if err != nil {
		return errResult(err.Error()), nil
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	opts := DomainCheckOptions{
		MTASTSEnabled:       s.mtaSTSEnabled(),
		WKDEnabled:          dd.WKDEnabled,
		HKPEnabled:          dd.HKPEnabled,
		DANEEnabled:         dd.DANEEnabled,
		LDAPSRVEnabled:      dd.LDAPSRVEnabled,
		ExpectedTLSA:        ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(dd.Name),
		DNSBLStatuses:       s.dnsblStatusMap(),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(dd.Name),
		ExtraDKIMKeys:       s.extraDKIMKeys(dd.Name),
		WildcardSubdomainMX: s.wildcardSubdomainMXEnabled(dd.Name),
		HTTPSRecordEnabled:  hasHTTPS,
		ExpectedHTTPS:       httpsRec,
	}
	return jsonResult(checkDomainDNSWithOptions(qctx, s.resolver, dd.Name, s.paths.ServerHostname(), selector, opts))
}

func (s *Server) mcpUpdateDomain(sess mcpSession, in mcpUpdateDomainIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	sieveMode := orKeep(in.SieveRuleMode, dd.SieveRuleMode)
	if !directory.ValidDomainSieveRuleMode(sieveMode) {
		return errResult("invalid sieve_rule_mode"), nil
	}
	defaultPrio, pErr := resolveDomainRelayPriorityUpdate(dd.DefaultRelayPriority, in.DefaultRelayPriority, in.ClearDefaultRelayPriority)
	if pErr != nil {
		return errResult(pErr.Error()), nil
	}
	upd := directory.DomainUpdate{
		Status:               orKeep(in.Status, dd.Status),
		Homeserver:           orKeep(in.Homeserver, dd.Homeserver),
		MaxUser:              orKeep(in.MaxUsers, dd.MaxUser),
		Title:                orKeep(in.Title, dd.Title),
		Address:              orKeep(in.Address, dd.Address),
		AdminName:            orKeep(in.AdminName, dd.AdminName),
		Tel:                  orKeep(in.Tel, dd.Tel),
		PlusAddressing:       orKeep(in.PlusAddressing, dd.PlusAddressing),
		MTASTSEnabled:        orKeep(in.MTASTSEnabled, dd.MTASTSEnabled),
		WKDEnabled:           orKeep(in.WKDEnabled, dd.WKDEnabled),
		AutocryptEnabled:     orKeep(in.AutocryptEnabled, dd.AutocryptEnabled),
		HKPEnabled:           orKeep(in.HKPEnabled, dd.HKPEnabled),
		DANEEnabled:          orKeep(in.DANEEnabled, dd.DANEEnabled),
		LDAPSRVEnabled:       in.LDAPSRVEnabled,
		MobileConfigEnabled:  in.MobileConfigEnabled,
		SieveRuleMode:        sieveMode,
		DefaultRelayPriority: defaultPrio,
	}
	updated, err := s.dir.UpdateDomain(dd.ID, upd)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !updated {
		return errResult("domain not found"), nil
	}
	if in.OrgID != nil {
		assigned, orgErr := s.dir.AssignDomainToOrg(dd.ID, *in.OrgID)
		if orgErr != nil {
			return errResult(orgErr.Error()), nil
		}
		if !assigned {
			return errResult("organization or domain not found"), nil
		}
	}
	return textResult("domain updated"), nil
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
				AppName: in.AppName, LogoURL: in.LogoURL, FaviconURL: in.FaviconURL,
				LoginBgURL: in.LoginBgURL, LoginBgColor: in.LoginBgColor,
				PrimaryColor: in.PrimaryColor, AccentColor: in.AccentColor,
				BackgroundColor: in.BackgroundColor, SurfaceColor: in.SurfaceColor,
				TextColor: in.TextColor, SidebarColor: in.SidebarColor,
				DarkPrimaryColor: in.DarkPrimaryColor, DarkBackgroundColor: in.DarkBackgroundColor,
				DarkSurfaceColor: in.DarkSurfaceColor, DarkTextColor: in.DarkTextColor,
				FooterText: in.FooterText, PrivacyURL: in.PrivacyURL,
				TermsURL: in.TermsURL, SupportURL: in.SupportURL, LegalNotice: in.LegalNotice,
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
	addMCPTool(srv, sess, tierDomainWrite, true, "set_domain_defaults", "Set per-domain new-user creation defaults",
		func(_ context.Context, in mcpDomainDefaultsIn) (*mcp.CallToolResult, error) {
			dd, err := s.requireDomainAccess(sess, in.Domain, true)
			if err != nil {
				return errResult(err.Error()), nil
			}
			u := buildDomainUserDefaults(in)
			if !quotasValid(u) || !u.LangValid() {
				return errResult("invalid domain defaults"), nil
			}
			if err := s.storeDomainOverride(dd.ID, u); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("domain defaults updated"), nil
		})
	s.registerDomainDefaultsAndThresholdTools(srv, sess)
}

func buildDomainUserDefaults(in mcpDomainDefaultsIn) directory.UserCreateDefaults {
	var langP *string
	if l := strings.TrimSpace(in.Lang); l != "" {
		langP = &l
	}
	return directory.UserCreateDefaults{
		Lang:      langP,
		POP3IMAP:  in.POP3IMAP,
		SMTP:      in.SMTP,
		ChgPasswd: in.ChgPasswd,
		Web:       in.Web,
		EAS:       in.EAS,
		DAV:       in.DAV,
		Sieve:     in.Sieve,
		JMAP:      in.JMAP,
		StorageKB: quotaKBFromMB(in.StorageMB),
		ReceiveKB: quotaKBFromMB(in.ReceiveMB),
		SendKB:    quotaKBFromMB(in.SendMB),
	}
}

func quotaKBFromMB(mb *int64) *int64 {
	if mb == nil {
		return nil
	}
	v := int64(-1)
	if *mb >= 0 && fitsInBytes(*mb, 10) {
		v = *mb * 1024
	}
	return &v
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
	addMCPTool(srv, sess, tierDomainRead, false, "list_dkim", "List DKIM keys for a domain or domain alias",
		func(_ context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			domName, aliasPtr, err := s.resolveDomainOrAliasAccess(sess, in.Domain, false)
			if err != nil || aliasPtr != nil && domName == "" {
				return errResult(errMsgOr(err, "domain not found")), nil
			}
			keys, err := s.dir.ListDKIMKeys(domName)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(keys)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "generate_dkim", "Generate a DKIM key for a domain or domain alias",
		func(_ context.Context, in mcpDKIMGenIn) (*mcp.CallToolResult, error) {
			return s.mcpGenerateDKIM(sess, in)
		})
	s.registerDomainDKIMMutationTools(srv, sess)
}

func (s *Server) mcpGenerateDKIM(sess mcpSession, in mcpDKIMGenIn) (*mcp.CallToolResult, error) {
	domName, aliasPtr, err := s.resolveDomainOrAliasAccess(sess, in.Domain, true)
	if err != nil || aliasPtr != nil && domName == "" {
		return errResult(errMsgOr(err, "domain not found")), nil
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
	if err := s.dir.SetDKIMKey(domName, sel, privPEM, dnsTXT); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]string{"selector": sel, "public_txt": dnsTXT})
}

func (s *Server) mcpEnableDKIM(sess mcpSession, in mcpEnableDKIMIn) (*mcp.CallToolResult, error) {
	domName, aliasPtr, err := s.resolveDomainOrAliasAccess(sess, in.Domain, true)
	if err != nil || aliasPtr != nil && domName == "" {
		return errResult(errMsgOr(err, "domain not found")), nil
	}
	if sel := strings.TrimSpace(in.Selector); sel != "" {
		if err := s.dir.SetActiveDKIMKey(domName, sel); err != nil {
			return errResult(err.Error()), nil
		}
	}
	enabled := in.Enabled == nil || *in.Enabled
	if err := s.dir.SetDKIMEnabled(domName, enabled); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult(fmt.Sprintf("dkim enabled=%v", enabled)), nil
}

func (s *Server) mcpActivateDKIM(sess mcpSession, in mcpActivateDKIMIn) (*mcp.CallToolResult, error) {
	domName, aliasPtr, err := s.resolveDomainOrAliasAccess(sess, in.Domain, true)
	if err != nil || aliasPtr != nil && domName == "" {
		return errResult(errMsgOr(err, "domain not found")), nil
	}
	sel := strings.TrimSpace(in.Selector)
	if sel == "" {
		return errResult("selector is required"), nil
	}
	if err := s.dir.SetActiveDKIMKey(domName, sel); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("dkim selector activated"), nil
}

func (s *Server) registerDomainDKIMMutationTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainWrite, true, "enable_dkim", "Enable or disable DKIM signing for a domain or domain alias",
		func(_ context.Context, in mcpEnableDKIMIn) (*mcp.CallToolResult, error) {
			return s.mcpEnableDKIM(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "activate_dkim", "Set a DKIM selector as active for signing",
		func(_ context.Context, in mcpActivateDKIMIn) (*mcp.CallToolResult, error) {
			return s.mcpActivateDKIM(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_dkim", "Delete a DKIM key (or selector) for a domain",
		func(_ context.Context, in mcpDeleteDKIMIn) (*mcp.CallToolResult, error) {
			return s.mcpDeleteDKIM(sess, in)
		})
	s.registerDomainDKIMRotationMCPTools(srv, sess)
}

func (s *Server) registerDomainDKIMRotationMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_dkim_mode", "Show DKIM signing mode (single or dual) and active selectors for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dkim/mode", nil, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_dkim_mode", "Set DKIM signing mode to single or dual (concurrent RSA + Ed25519)",
		func(in mcpSetDKIMModeIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPut, "/admin/domains/" + id + "/dkim/mode", dkimModeInput{SigningMode: in.SigningMode}, err
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_dkim_rotation", "Show effective DKIM rotation policy and lifecycle keys for a domain",
		func(in mcpDomainIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodGet, "/admin/domains/" + id + "/dkim/rotation", nil, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_dkim_rotation", "Configure or reset per-domain DKIM rotation policy",
		func(in mcpSetDKIMRotationIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			if in.Reset {
				return http.MethodDelete, "/admin/domains/" + id + "/dkim/rotation", nil, nil
			}
			return http.MethodPut, "/admin/domains/" + id + "/dkim/rotation", dkimRotationPolicyInput{
				SigningMode: in.SigningMode, Enabled: in.Enabled, IntervalDays: in.IntervalDays, GracePeriodDays: in.GracePeriodDays,
				KeyType: in.KeyType, SelectorPrefix: in.SelectorPrefix, AutoPublishDNS: in.AutoPublishDNS,
				RevokeMode: in.RevokeMode, DNSProviderID: in.DNSProviderID,
			}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "rotate_dkim", "Stage a new DKIM selector immediately or check/promote pending DNS",
		func(in mcpRotateDKIMIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPost, "/admin/domains/" + id + "/dkim/rotate", dkimRotateInput{CheckOnly: in.CheckOnly}, err
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "retire_dkim", "Retire a non-active DKIM selector and clean up or revoke its DNS TXT record",
		func(in mcpRetireDKIMIn) (string, string, any, error) {
			id, err := s.resolveDomainID(in.Domain)
			return http.MethodPost, "/admin/domains/" + id + "/dkim/" + pathEscape(in.Selector) + "/retire", nil, err
		})
}

func (s *Server) mcpDeleteDKIM(sess mcpSession, in mcpDeleteDKIMIn) (*mcp.CallToolResult, error) {
	domName, aliasPtr, err := s.resolveDomainOrAliasAccess(sess, in.Domain, true)
	if err != nil || aliasPtr != nil && domName == "" {
		return errResult(errMsgOr(err, "domain not found")), nil
	}
	if sel := strings.TrimSpace(in.Selector); sel != "" {
		if err := s.dir.DeleteDKIMKeySelector(domName, sel); err != nil {
			return errResult(err.Error()), nil
		}
		return textResult("dkim selector deleted"), nil
	}
	if err := s.dir.DeleteDKIMKey(domName); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("dkim keys deleted"), nil
}

func (s *Server) mcpListCannedResponses(sess mcpSession, in mcpDomainIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	list, err := s.dir.ListDomainCannedResponses(dd.ID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(list)
}

func (s *Server) mcpCreateCannedResponse(sess mcpSession, in mcpCreateCannedIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	cr := directory.CannedResponse{
		DomainID: dd.ID, Name: in.Name, Category: in.Category,
		Shortcut: in.Shortcut, Subject: in.Subject, Body: in.Body, IsHTML: in.IsHTML,
		Scope: in.Scope, OwnerEmail: in.OwnerEmail,
		DefaultTo: in.DefaultTo, DefaultCc: in.DefaultCc, DefaultBcc: in.DefaultBcc,
		WorkspaceIDs: in.WorkspaceIDs,
	}
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return errResult(err.Error()), nil
	}
	id, err := s.dir.CreateDomainCannedResponse(cr)
	if err != nil {
		return errResult(err.Error()), nil
	}
	cr.ID = id
	return jsonResult(cr)
}

func (s *Server) mcpUpdateCannedResponse(sess mcpSession, in mcpUpdateCannedIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	cr := directory.CannedResponse{
		ID: in.ID, DomainID: dd.ID, Name: in.Name, Category: in.Category,
		Shortcut: in.Shortcut, Subject: in.Subject, Body: in.Body, IsHTML: in.IsHTML,
		Scope: in.Scope, OwnerEmail: in.OwnerEmail,
		DefaultTo: in.DefaultTo, DefaultCc: in.DefaultCc, DefaultBcc: in.DefaultBcc,
		WorkspaceIDs: in.WorkspaceIDs,
	}
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return errResult(err.Error()), nil
	}
	updated, err := s.dir.UpdateDomainCannedResponse(cr)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !updated {
		return errResult("canned response not found"), nil
	}
	return jsonResult(cr)
}

func (s *Server) mcpDeleteCannedResponse(sess mcpSession, in mcpDeleteCannedIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	deleted, err := s.dir.DeleteDomainCannedResponse(dd.ID, in.ID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !deleted {
		return errResult("canned response not found"), nil
	}
	return textResult("canned response deleted"), nil
}

func (s *Server) mcpListCannedAttachments(sess mcpSession, in mcpListCannedAttachmentsIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, false)
	if err != nil {
		return errResult(err.Error()), nil
	}
	cr, found, err := s.dir.GetCannedResponse(dd.ID, in.ID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		return errResult("canned response not found"), nil
	}
	if cr.Attachments == nil {
		return jsonResult([]directory.CannedResponseAttachment{})
	}
	return jsonResult(cr.Attachments)
}

func (s *Server) mcpAddCannedAttachment(sess mcpSession, in mcpAddCannedAttachmentIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.ContentBase64))
	if err != nil {
		return errResult("invalid content_base64"), nil
	}
	if !s.scanCannedAttachment(dd.ID, in.Filename, raw) {
		return errResult("attachment blocked by antivirus scan"), nil
	}
	att, err := s.dir.AddCannedResponseAttachment(dd.ID, in.ID, in.Filename, raw)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(att)
}

func (s *Server) mcpDeleteCannedAttachment(sess mcpSession, in mcpDeleteCannedAttachmentIn) (*mcp.CallToolResult, error) {
	dd, err := s.requireDomainAccess(sess, in.Domain, true)
	if err != nil {
		return errResult(err.Error()), nil
	}
	deleted, err := s.dir.DeleteCannedResponseAttachment(dd.ID, in.ID, in.AttachmentID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !deleted {
		return errResult("attachment not found"), nil
	}
	return textResult("attachment deleted"), nil
}

func (s *Server) registerDomainCannedResponseTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierDomainRead, false, "list_canned_responses", "List canned responses configured for a domain",
		func(ctx context.Context, in mcpDomainIn) (*mcp.CallToolResult, error) {
			return s.mcpListCannedResponses(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "create_canned_response", "Create a canned response template with optional defaults, team sharing, and placeholders",
		func(ctx context.Context, in mcpCreateCannedIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateCannedResponse(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "update_canned_response", "Update an existing canned response template",
		func(ctx context.Context, in mcpUpdateCannedIn) (*mcp.CallToolResult, error) {
			return s.mcpUpdateCannedResponse(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_canned_response", "Delete a canned response template",
		func(ctx context.Context, in mcpDeleteCannedIn) (*mcp.CallToolResult, error) {
			return s.mcpDeleteCannedResponse(sess, in)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "list_canned_response_attachments", "List reusable attachments stored on a canned response template",
		func(ctx context.Context, in mcpListCannedAttachmentsIn) (*mcp.CallToolResult, error) {
			return s.mcpListCannedAttachments(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "add_canned_response_attachment", "Upload a base64-encoded reusable attachment to a canned response template",
		func(ctx context.Context, in mcpAddCannedAttachmentIn) (*mcp.CallToolResult, error) {
			return s.mcpAddCannedAttachment(sess, in)
		})
	addMCPTool(srv, sess, tierDomainWrite, true, "delete_canned_response_attachment", "Delete a reusable attachment from a canned response template",
		func(ctx context.Context, in mcpDeleteCannedAttachmentIn) (*mcp.CallToolResult, error) {
			return s.mcpDeleteCannedAttachment(sess, in)
		})
}
