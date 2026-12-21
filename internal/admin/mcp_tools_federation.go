package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpFederationSettingsIn struct {
	Enabled          bool `json:"enabled" jsonschema:"Enable cross-organization Free/Busy federation"`
	TokenTTLSeconds  int  `json:"token_ttl_seconds" jsonschema:"Signed JWT TTL in seconds (15..600)"`
	ClockSkewSeconds int  `json:"clock_skew_seconds" jsonschema:"Allowed clock skew in seconds (0..300)"`
	MaxWindowDays    int  `json:"max_window_days" jsonschema:"Maximum query window in days (1..180)"`
	AllowInternal    bool `json:"allow_internal" jsonschema:"Allow internal or plain HTTP partner endpoints"`
}

type mcpFederationRelationshipIn struct {
	Name                string  `json:"name" jsonschema:"Display name for the partner relationship"`
	SourceDomain        string  `json:"source_domain" jsonschema:"Local domain name"`
	PartnerDomain       string  `json:"partner_domain" jsonschema:"Trusted partner domain name"`
	Enabled             bool    `json:"enabled" jsonschema:"Whether the relationship is active"`
	TargetType          string  `json:"target_type" jsonschema:"local, hermex, or exchange_ews"`
	TargetEndpoint      string  `json:"target_endpoint,omitempty" jsonschema:"Partner HTTPS endpoint for hermex or exchange_ews"`
	AuthMode            string  `json:"auth_mode" jsonschema:"hmac, ed25519, ews_basic, or ews_bearer"`
	OutboundDetail      string  `json:"outbound_detail" jsonschema:"none, availability_only, or limited_details"`
	InboundDetail       string  `json:"inbound_detail" jsonschema:"none, availability_only, or limited_details"`
	SharedSecret        *string `json:"shared_secret,omitempty" jsonschema:"Optional HMAC shared secret"`
	PartnerJWKSURL      string  `json:"partner_jwks_url,omitempty" jsonschema:"Partner Ed25519 JWKS URL"`
	PartnerPublicKeyPEM string  `json:"partner_public_key_pem,omitempty" jsonschema:"Pinned partner Ed25519 public key PEM"`
	EWSAuthUser         string  `json:"ews_auth_user,omitempty" jsonschema:"Username for ews_basic"`
	EWSCredential       *string `json:"ews_credential,omitempty" jsonschema:"Password or bearer token for Exchange EWS"`
	Note                string  `json:"note,omitempty" jsonschema:"Optional operator note"`
}

type mcpFederationUpdateIn struct {
	ID int64 `json:"id" jsonschema:"Relationship ID"`
	mcpFederationRelationshipIn
}

type mcpFederationLogsIn struct {
	RelationshipID int64 `json:"relationship_id,omitempty" jsonschema:"Optional relationship filter"`
	Limit          int   `json:"limit,omitempty" jsonschema:"Maximum log entries (default 100, max 500)"`
}

func (s *Server) registerFederationMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_federation_settings", "Show global cross-org Free/Busy federation settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/federation/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_federation_settings", "Update global cross-org Free/Busy federation settings",
		func(in mcpFederationSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/federation/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "rotate_federation_key", "Rotate the server Ed25519 federation signing key",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/federation/rotate-key", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_federation_relationships", "List cross-org Free/Busy federation relationships",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/federation/relationships", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_federation_relationship", "Create a cross-org Free/Busy federation relationship",
		func(in mcpFederationRelationshipIn) (string, string, any, error) {
			return http.MethodPost, "/admin/federation/relationships", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_federation_relationship", "Update a cross-org Free/Busy federation relationship",
		func(in mcpFederationUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/federation/relationships/%d", in.ID), in.mcpFederationRelationshipIn, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_federation_relationship", "Delete a cross-org Free/Busy federation relationship",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/federation/relationships/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "rotate_federation_secret", "Rotate the HMAC shared secret of a federation relationship",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/federation/relationships/%d/rotate-secret", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "test_federation_relationship", "Run a diagnostic probe against a federation relationship",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/federation/relationships/%d/test", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_federation_logs", "List recent cross-org Free/Busy federation query logs",
		func(in mcpFederationLogsIn) (string, string, any, error) {
			path := "/admin/federation/logs"
			sep := "?"
			if in.RelationshipID > 0 {
				path += fmt.Sprintf("%srelationship_id=%d", sep, in.RelationshipID)
				sep = "&"
			}
			if in.Limit > 0 {
				path += fmt.Sprintf("%slimit=%d", sep, in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
}
