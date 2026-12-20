package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type smimeDomainQueryInput struct {
	DomainID int64  `json:"domain_id,omitempty"`
	Status   string `json:"status,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type smimeIDInput struct {
	ID int64 `json:"id"`
}

type smimeIssuerInput struct {
	ID                    int64  `json:"id,omitempty"`
	DomainID              int64  `json:"domain_id,omitempty"`
	Name                  string `json:"name"`
	Protocol              string `json:"protocol"`
	Enabled               bool   `json:"enabled"`
	AutoEnroll            bool   `json:"auto_enroll,omitempty"`
	AutoRenew             bool   `json:"auto_renew,omitempty"`
	RenewBeforeDays       int    `json:"renew_before_days,omitempty"`
	KeyAlgorithm          string `json:"key_algorithm,omitempty"`
	KeyUsageMode          string `json:"key_usage_mode,omitempty"`
	EndpointURL           string `json:"endpoint_url"`
	ACMEAccountEmail      string `json:"acme_account_email,omitempty"`
	ACMEEABKID            string `json:"acme_eab_kid,omitempty"`
	ACMEEABHMACKey        string `json:"acme_eab_hmac_key,omitempty"`
	ESTAuthMode           string `json:"est_auth_mode,omitempty"`
	ESTUsername           string `json:"est_username,omitempty"`
	ESTPassword           string `json:"est_password,omitempty"`
	SCEPChallengePassword string `json:"scep_challenge_password,omitempty"`
	CARootPEM             string `json:"ca_root_pem,omitempty"`
	AllowInternal         bool   `json:"allow_internal,omitempty"`
}

type smimeEnrollInput struct {
	Username  string `json:"username"`
	DomainID  int64  `json:"domain_id,omitempty"`
	ProfileID int64  `json:"profile_id,omitempty"`
	Force     bool   `json:"force,omitempty"`
}

type gwRuleInput struct {
	ID                  int64  `json:"id,omitempty"`
	DomainID            int64  `json:"domain_id,omitempty"`
	Name                string `json:"name"`
	PartnerDomain       string `json:"partner_domain,omitempty"`
	PartnerEmail        string `json:"partner_email,omitempty"`
	Enabled             bool   `json:"enabled"`
	Priority            int    `json:"priority,omitempty"`
	Mode                string `json:"mode,omitempty"`
	Policy              string `json:"policy,omitempty"`
	AutoSign            bool   `json:"auto_sign,omitempty"`
	EncryptSentCopy     bool   `json:"encrypt_sent_copy,omitempty"`
	LookupDNSSMIMEA     bool   `json:"lookup_dns_smimea,omitempty"`
	LookupDNSOpenPGPKey bool   `json:"lookup_dns_openpgpkey,omitempty"`
	LookupWKD           bool   `json:"lookup_wkd,omitempty"`
	SMIMECipher         string `json:"smime_cipher,omitempty"`
}

type gwPartnerKeyInput struct {
	DomainID      int64  `json:"domain_id,omitempty"`
	PartnerDomain string `json:"partner_domain,omitempty"`
	PartnerEmail  string `json:"partner_email,omitempty"`
	Kind          string `json:"kind"`
	Label         string `json:"label,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	KeyData       string `json:"key_data"`
	Enabled       bool   `json:"enabled"`
}

func (s *Server) registerSMIMEGatewayMCPTools(srv *mcp.Server, sess mcpSession) {
	registerSMIMEIssuerMCP(s, srv, sess)
	registerGatewayRuleMCP(s, srv, sess)
	registerGatewayKeyMCP(s, srv, sess)
}

func registerSMIMEIssuerMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_smime_issuers", "List automated S/MIME issuer profiles (ACME email-reply-00, EST, SCEP) with secrets redacted.",
		func(in smimeDomainQueryInput) (string, string, any, error) {
			return http.MethodGet, withDomainQuery("/admin/smime/issuers", in.DomainID, "", "", 0), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_smime_issuer", "Create an automated S/MIME issuer profile.",
		func(in smimeIssuerInput) (string, string, any, error) {
			return http.MethodPost, "/admin/smime/issuers", issuerInputToModel(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_smime_issuer", "Update an automated S/MIME issuer profile.",
		func(in smimeIssuerInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodPut, "/admin/smime/issuers/" + strconv.FormatInt(in.ID, 10), issuerInputToModel(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_smime_issuer", "Delete an automated S/MIME issuer profile.",
		func(in smimeIDInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodDelete, "/admin/smime/issuers/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_smime_user_certs", "List managed user S/MIME certificate statuses.",
		func(in smimeDomainQueryInput) (string, string, any, error) {
			return http.MethodGet, withDomainQuery("/admin/smime/certs", in.DomainID, in.Status, "", in.Limit), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "enroll_smime_user", "Enroll or renew a user's S/MIME certificate using the configured issuer profile.",
		func(in smimeEnrollInput) (string, string, any, error) {
			return http.MethodPost, "/admin/smime/enroll", in, nil
		})
}

func registerGatewayRuleMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_gateway_encryption_rules", "List automatic outbound gateway encryption rules.",
		func(in smimeDomainQueryInput) (string, string, any, error) {
			return http.MethodGet, withDomainQuery("/admin/gateway-encryption/rules", in.DomainID, "", "", 0), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_gateway_encryption_rule", "Create an outbound gateway encryption rule for a partner domain or email.",
		func(in gwRuleInput) (string, string, any, error) {
			return http.MethodPost, "/admin/gateway-encryption/rules", gwRuleInputToModel(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_gateway_encryption_rule", "Update an outbound gateway encryption rule.",
		func(in gwRuleInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodPut, "/admin/gateway-encryption/rules/" + strconv.FormatInt(in.ID, 10), gwRuleInputToModel(in), nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_gateway_encryption_rule", "Delete an outbound gateway encryption rule.",
		func(in smimeIDInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodDelete, "/admin/gateway-encryption/rules/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
}

func registerGatewayKeyMCP(s *Server, srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_gateway_partner_keys", "List pinned partner S/MIME certificates and OpenPGP public keys.",
		func(in smimeDomainQueryInput) (string, string, any, error) {
			return http.MethodGet, withDomainQuery("/admin/gateway-encryption/partner-keys", in.DomainID, "", in.Kind, 0), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "upsert_gateway_partner_key", "Create or update a pinned partner S/MIME certificate or OpenPGP public key.",
		func(in gwPartnerKeyInput) (string, string, any, error) {
			return http.MethodPost, "/admin/gateway-encryption/partner-keys", directory.GatewayPartnerKey{
				DomainID: in.DomainID, PartnerDomain: in.PartnerDomain, PartnerEmail: in.PartnerEmail,
				Kind: in.Kind, Label: in.Label, Fingerprint: in.Fingerprint, KeyData: in.KeyData, Enabled: in.Enabled,
			}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_gateway_partner_key", "Delete a pinned partner key.",
		func(in smimeIDInput) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be > 0")
			}
			return http.MethodDelete, "/admin/gateway-encryption/partner-keys/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_gateway_encryption_events", "List recent outbound gateway encryption audit events.",
		func(in smimeDomainQueryInput) (string, string, any, error) {
			return http.MethodGet, withDomainQuery("/admin/gateway-encryption/events", in.DomainID, "", "", in.Limit), nil, nil
		})
}

func withDomainQuery(base string, domainID int64, status, kind string, limit int) string {
	q := url.Values{}
	if domainID > 0 {
		q.Set("domain_id", strconv.FormatInt(domainID, 10))
	}
	if status != "" {
		q.Set("status", status)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if enc := q.Encode(); enc != "" {
		return base + "?" + enc
	}
	return base
}

func issuerInputToModel(in smimeIssuerInput) directory.SMIMEIssuerProfile {
	return directory.SMIMEIssuerProfile{
		ID: in.ID, DomainID: in.DomainID, Name: in.Name, Protocol: in.Protocol, Enabled: in.Enabled,
		AutoEnroll: in.AutoEnroll, AutoRenew: in.AutoRenew, RenewBeforeDays: in.RenewBeforeDays,
		KeyAlgorithm: in.KeyAlgorithm, KeyUsageMode: in.KeyUsageMode, EndpointURL: in.EndpointURL,
		ACMEAccountEmail: in.ACMEAccountEmail, ACMEEABKID: in.ACMEEABKID, ACMEEABHMACKey: in.ACMEEABHMACKey,
		ESTAuthMode: in.ESTAuthMode, ESTUsername: in.ESTUsername, ESTPassword: in.ESTPassword,
		SCEPChallengePassword: in.SCEPChallengePassword, CARootPEM: in.CARootPEM, AllowInternal: in.AllowInternal,
	}
}

func gwRuleInputToModel(in gwRuleInput) directory.GatewayEncryptionRule {
	return directory.GatewayEncryptionRule{
		ID: in.ID, DomainID: in.DomainID, Name: in.Name, PartnerDomain: in.PartnerDomain, PartnerEmail: in.PartnerEmail,
		Enabled: in.Enabled, Priority: in.Priority, Mode: in.Mode, Policy: in.Policy, AutoSign: in.AutoSign,
		EncryptSentCopy: in.EncryptSentCopy, LookupDNSSMIMEA: in.LookupDNSSMIMEA,
		LookupDNSOpenPGPKey: in.LookupDNSOpenPGPKey, LookupWKD: in.LookupWKD, SMIMECipher: in.SMIMECipher,
	}
}
