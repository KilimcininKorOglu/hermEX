package admin

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func (s *Server) registerReportsAndTLSTools(srv *mcp.Server, sess mcpSession) {
	s.registerTLSMCPTools(srv, sess)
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
	s.registerBIMIRootMCPTools(srv, sess)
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
	if strings.TrimSpace(in.SMIMECipher) != "" {
		cur.SMIMECipher = strings.ToLower(strings.TrimSpace(in.SMIMECipher))
	}
}

func (s *Server) registerReportAndHealthMCPTools(srv *mcp.Server, sess mcpSession) {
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
