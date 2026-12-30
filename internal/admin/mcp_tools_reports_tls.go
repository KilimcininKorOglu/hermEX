package admin

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

func (s *Server) registerReportsAndTLSTools(srv *mcp.Server, sess mcpSession) {
	s.registerTLSMCPTools(srv, sess)
	s.registerTransportSecurityMCPTools(srv, sess)
	s.registerReportAndHealthMCPTools(srv, sess)
}

func (s *Server) registerTLSMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "list_tls_certs", "List stored TLS certificates",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			certs, err := s.dir.ListTLSCerts()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(certs)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "upload_tls_cert", "Upload a manual TLS certificate and key",
		func(_ context.Context, in mcpTLSCertIn) (*mcp.CallToolResult, error) {
			return s.mcpUploadTLSCert(in)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_tls_cert", "Delete a stored TLS certificate",
		func(_ context.Context, in mcpNameIn) (*mcp.CallToolResult, error) {
			if err := s.dir.DeleteTLSCert(strings.TrimSpace(in.Name)); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("tls certificate deleted"), nil
		})
	s.registerTLSSettingsTools(srv, sess)
}

func (s *Server) mcpUploadTLSCert(in mcpTLSCertIn) (*mcp.CallToolResult, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return errResult("certificate name is required"), nil
	}
	notAfter, _, err := validateTLSCert(in.Cert, in.Key)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.dir.SetTLSCert(name, in.Cert, in.Key, notAfter); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(map[string]any{"name": name, "not_after": notAfter})
}

func (s *Server) registerTLSSettingsTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "set_tls_mode", "Configure TLS mode (manual or acme)",
		func(_ context.Context, in mcpTLSModeIn) (*mcp.CallToolResult, error) {
			cur, _, err := s.dir.GetTLSSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			applyTLSModeInput(&cur, in)
			if err := s.dir.SetTLSSettings(cur); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(cur)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_tls_acme", "Configure ACME (Let's Encrypt) certificate provisioning",
		func(_ context.Context, in mcpTLSModeIn) (*mcp.CallToolResult, error) {
			cur, _, err := s.dir.GetTLSSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			in.Mode = "acme"
			applyTLSModeInput(&cur, in)
			if err := s.dir.SetTLSSettings(cur); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(cur)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_mtasts", "Configure server MTA-STS policy",
		func(_ context.Context, in mcpMTASTSIn) (*mcp.CallToolResult, error) {
			return s.mcpSetMTASTS(in)
		})
	s.registerACMEDNSMCPTools(srv, sess)
	s.registerBIMIRootMCPTools(srv, sess)
}

func (s *Server) registerACMEDNSMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerACMESettingsMCPTools(srv, sess)
	s.registerACMEDNSProviderMCPTools(srv, sess)
}

func (s *Server) registerACMESettingsMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_tls_settings", "Show global TLS mode, ACME challenge/wildcard settings, and reconcile status",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			st, _, err := s.dir.GetTLSSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(st)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "reconcile_tls_acme", "Trigger an immediate ACME certificate reconcile on the gateway",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			ts, err := s.dir.TriggerACMEReconcile()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"requested_at": ts})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_domain_acme_dns", "Bind a domain to a DNS-01 provider profile and/or wildcard override",
		func(_ context.Context, in mcpDomainACMEDNSIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.SetDomainACMEDNS(in.DomainID, in.ACMEDNSProviderID, in.ACMEWildcard)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("no such domain"), nil
			}
			dd, ok, gErr := s.dir.GetDomain(in.DomainID)
			if gErr != nil {
				return errResult(gErr.Error()), nil
			}
			if !ok {
				return errResult("no such domain"), nil
			}
			return jsonResult(dd)
		})
}

func (s *Server) registerACMEDNSProviderMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "list_acme_dns_providers", "List configured ACME DNS-01 providers (credentials redacted)",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			rows, err := s.dir.ListACMEDNSProviders()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(redactACMEDNSProviders(rows))
		})
	addMCPTool(srv, sess, tierSystemRead, false, "show_acme_dns_provider", "Show one ACME DNS-01 provider by ID (credentials redacted)",
		func(_ context.Context, in mcpIDIn) (*mcp.CallToolResult, error) {
			p, ok, err := s.dir.GetACMEDNSProvider(in.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("provider not found"), nil
			}
			return jsonResult(redactACMEDNSProvider(p))
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "create_acme_dns_provider", "Create an ACME DNS-01 provider profile",
		func(_ context.Context, in mcpACMEDNSProviderCreateIn) (*mcp.CallToolResult, error) {
			return s.mcpCreateACMEDNSProvider(in)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "update_acme_dns_provider", "Update an ACME DNS-01 provider profile",
		func(_ context.Context, in mcpACMEDNSProviderUpdateIn) (*mcp.CallToolResult, error) {
			return s.mcpUpdateACMEDNSProvider(in)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_acme_dns_provider", "Delete an ACME DNS-01 provider profile",
		func(_ context.Context, in mcpIDIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.DeleteACMEDNSProvider(in.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("provider not found"), nil
			}
			return textResult("acme dns provider deleted"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "test_acme_dns_provider", "Verify ACME DNS-01 provider connectivity and credentials",
		func(ctx context.Context, in mcpIDIn) (*mcp.CallToolResult, error) {
			return s.mcpTestACMEDNSProvider(ctx, in.ID)
		})
}

func (s *Server) mcpCreateACMEDNSProvider(in mcpACMEDNSProviderCreateIn) (*mcp.CallToolResult, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id, err := s.dir.CreateACMEDNSProvider(directory.ACMEDNSProvider{
		Name: in.Name, Provider: in.Provider, IsDefault: in.IsDefault, Enabled: enabled,
		DomainPatterns: in.DomainPatterns, Config: in.Config, Credentials: in.Credentials,
		OverrideDomain: in.OverrideDomain, Resolvers: in.Resolvers, TTLSeconds: in.TTLSeconds,
		PropagationDelaySeconds: in.PropagationDelaySeconds, PropagationTimeoutSeconds: in.PropagationTimeoutSeconds,
	})
	if err != nil {
		return errResult(err.Error()), nil
	}
	created, _, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(redactACMEDNSProvider(created))
}

func (s *Server) mcpUpdateACMEDNSProvider(in mcpACMEDNSProviderUpdateIn) (*mcp.CallToolResult, error) {
	cur, ok, err := s.dir.GetACMEDNSProvider(in.ID)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !ok {
		return errResult("provider not found"), nil
	}
	next := mergeMCPACMEDNSUpdate(cur, in)
	updOK, err := s.dir.UpdateACMEDNSProvider(next, in.ClearCredentials)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !updOK {
		return errResult("provider not found"), nil
	}
	updated, _, gErr := s.dir.GetACMEDNSProvider(in.ID)
	if gErr != nil {
		return errResult(gErr.Error()), nil
	}
	return jsonResult(redactACMEDNSProvider(updated))
}

func mergeMCPACMEDNSUpdate(cur directory.ACMEDNSProvider, in mcpACMEDNSProviderUpdateIn) directory.ACMEDNSProvider {
	next := cur
	if strings.TrimSpace(in.Name) != "" {
		next.Name = in.Name
	}
	if strings.TrimSpace(in.Provider) != "" {
		next.Provider = in.Provider
	}
	if in.IsDefault != nil {
		next.IsDefault = *in.IsDefault
	}
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	mergeMCPACMEDNSFields(&next, in)
	return next
}

func mergeMCPACMEDNSFields(next *directory.ACMEDNSProvider, in mcpACMEDNSProviderUpdateIn) {
	if in.DomainPatterns != nil {
		next.DomainPatterns = in.DomainPatterns
	}
	if in.Config != nil {
		next.Config = in.Config
	}
	next.Credentials = in.Credentials
	if in.OverrideDomain != nil {
		next.OverrideDomain = *in.OverrideDomain
	}
	if in.Resolvers != nil {
		next.Resolvers = in.Resolvers
	}
	if in.TTLSeconds != 0 {
		next.TTLSeconds = in.TTLSeconds
	}
	if in.PropagationDelaySeconds != 0 {
		next.PropagationDelaySeconds = in.PropagationDelaySeconds
	}
	if in.PropagationTimeoutSeconds != 0 {
		next.PropagationTimeoutSeconds = in.PropagationTimeoutSeconds
	}
}

func (s *Server) mcpTestACMEDNSProvider(ctx context.Context, id int64) (*mcp.CallToolResult, error) {
	cfg, found, err := s.dir.GetACMEDNSProvider(id)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		return errResult("provider not found"), nil
	}
	prov, bErr := dns01.Build(cfg)
	var testErr string
	ok := false
	if bErr != nil {
		testErr = bErr.Error()
	} else if vErr := prov.Verify(ctx); vErr != nil {
		testErr = vErr.Error()
	} else {
		ok = true
	}
	if recErr := s.dir.RecordACMEDNSProviderTest(id, ok, testErr); recErr != nil {
		return errResult(recErr.Error()), nil
	}
	return jsonResult(map[string]any{"id": id, "ok": ok, "error": testErr})
}

func (s *Server) registerBIMIRootMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "list_bimi_roots", "List operator-configured BIMI VMC root CAs",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			roots, err := s.dir.ListBIMIRootCAs()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(roots)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "add_bimi_root", "Add a trusted PEM CA certificate for BIMI VMC verification",
		func(_ context.Context, in mcpAddBIMIRootIn) (*mcp.CallToolResult, error) {
			created, err := s.dir.AddBIMIRootCA(in.Label, in.CertPEM)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(created)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_bimi_root", "Delete a BIMI VMC root CA by ID",
		func(_ context.Context, in mcpBIMIRootIDIn) (*mcp.CallToolResult, error) {
			deleted, err := s.dir.DeleteBIMIRootCA(in.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !deleted {
				return errResult("bimi root CA not found"), nil
			}
			return textResult("bimi root CA deleted"), nil
		})
}

func (s *Server) mcpSetMTASTS(in mcpMTASTSIn) (*mcp.CallToolResult, error) {
	cur, has, err := s.dir.GetMTASTSSettings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !has && cur == (directory.MTASTSSettings{}) {
		cur = directory.MTASTSSettings{Mode: "testing", MaxAge: directory.MTASTSDefaultMaxAge}
	}
	cur.Enabled = in.Enabled
	if in.Mode != "" {
		cur.Mode = in.Mode
	}
	if in.MaxAge > 0 {
		cur.MaxAge = in.MaxAge
	}
	if cur.Enabled && cur.Mode == "enforce" && !in.ConfirmEnforce {
		return errResult("enforce mode requires confirm_enforce=true"), nil
	}
	if err := s.dir.SetMTASTSSettings(cur); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(cur)
}

func applyTLSModeInput(cur *directory.TLSSettings, in mcpTLSModeIn) {
	if in.Mode != "" {
		cur.Mode = in.Mode
	}
	if in.ACMEEmail != "" {
		cur.ACMEEmail = in.ACMEEmail
	}
	if in.ACMECAURL != "" {
		cur.ACMECAURL = in.ACMECAURL
	}
	if in.ACMEAgreed {
		cur.ACMEAgreed = true
	}
	if strings.TrimSpace(in.ACMEChallenge) != "" {
		cur.ACMEChallenge = strings.ToLower(strings.TrimSpace(in.ACMEChallenge))
	}
	if in.ACMEWildcard != nil {
		cur.ACMEWildcard = *in.ACMEWildcard
	}
	if strings.TrimSpace(in.SMIMECipher) != "" {
		cur.SMIMECipher = strings.ToLower(strings.TrimSpace(in.SMIMECipher))
	}
	if in.PQCEnabled != nil {
		cur.PQCEnabled = *in.PQCEnabled
	}
}

type mcpDeliverabilityObsIn struct {
	Days      int    `json:"days,omitempty" jsonschema:"lookback window in days (1, 7, 30, or 90)"`
	DomainID  int64  `json:"domain_id,omitempty" jsonschema:"optional domain ID filter"`
	Direction string `json:"direction,omitempty" jsonschema:"optional inbound, outbound, or client"`
	Protocol  string `json:"protocol,omitempty" jsonschema:"optional smtp, submission, relay, https, imap, pop3, sieve"`
}

func (s *Server) registerReportAndHealthMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false,
		"show_deliverability_observatory", "Show TLS version/PQC X25519MLKEM768 adoption, DANE/MTA-STS policy outcomes, RFC 3463 bounce classes, and (for system admins) egress IP warmup health.",
		func(in mcpDeliverabilityObsIn) (string, string, any, error) {
			path := buildDeliverabilityQueryPath(in)
			return "GET", path, nil, nil
		})
	addMCPTool(srv, sess, tierDomainRead, false, "list_mail_reports", "List DMARC, TLS-RPT, or failure reports",
		func(_ context.Context, in mcpListReportsIn) (*mcp.CallToolResult, error) {
			return s.mcpListMailReports(sess, in.Kind)
		})
	addMCPTool(srv, sess, tierDomainRead, false, "show_mail_report", "Show a specific DMARC, TLS-RPT, or failure report",
		func(_ context.Context, in mcpReportIn) (*mcp.CallToolResult, error) {
			return s.mcpShowMailReport(sess, in.Kind, in.ID)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_health_targets", "List configured daemon health targets",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			targets, err := s.dir.ListHealthTargets()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(targets)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "add_health_target", "Add a daemon health target",
		func(_ context.Context, in mcpAddHealthTargetIn) (*mcp.CallToolResult, error) {
			id, err := s.dir.AddHealthTarget(directory.HealthTarget{Name: in.Name, URL: in.URL})
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": id, "name": in.Name, "url": in.URL})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_health_target", "Delete a daemon health target by ID",
		func(_ context.Context, in mcpIDIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.DeleteHealthTarget(in.ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult(fmt.Sprintf("health target %d not found", in.ID)), nil
			}
			return textResult("health target deleted"), nil
		})
}

func (s *Server) mcpListMailReports(sess mcpSession, kind string) (*mcp.CallToolResult, error) {
	all, ids, err := s.scopedDomainFilter(sess)
	if err != nil {
		return errResult(err.Error()), nil
	}
	f := directory.ReportFilter{All: all, DomainIDs: ids, Limit: reportListLimit}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "dmarc":
		rows, lerr := s.dir.ListDMARCReports(f)
		if lerr != nil {
			return errResult(lerr.Error()), nil
		}
		return jsonResult(rows)
	case "tlsrpt":
		rows, lerr := s.dir.ListTLSReports(f)
		if lerr != nil {
			return errResult(lerr.Error()), nil
		}
		return jsonResult(rows)
	case "failure":
		rows, lerr := s.dir.ListDMARCFailures(f)
		if lerr != nil {
			return errResult(lerr.Error()), nil
		}
		return jsonResult(rows)
	default:
		return errResult("kind must be dmarc, tlsrpt, or failure"), nil
	}
}

func (s *Server) mcpShowMailReport(sess mcpSession, kind string, id int64) (*mcp.CallToolResult, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "dmarc":
		rep, ok, err := s.dir.GetDMARCReport(id)
		return s.finishReportLookup(sess, rep.DomainID, rep, ok, err)
	case "tlsrpt":
		rep, ok, err := s.dir.GetTLSReport(id)
		return s.finishReportLookup(sess, rep.DomainID, rep, ok, err)
	case "failure":
		rep, ok, err := s.dir.GetDMARCFailure(id)
		return s.finishReportLookup(sess, rep.DomainID, rep, ok, err)
	default:
		return errResult("kind must be dmarc, tlsrpt, or failure"), nil
	}
}

func (s *Server) finishReportLookup(sess mcpSession, domID int64, rep any, ok bool, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !ok {
		return errResult("report not found"), nil
	}
	if !domainReadAllowed(sess.perms, domID) {
		return errResult("forbidden: no read access to report domain"), nil
	}
	return jsonResult(rep)
}
