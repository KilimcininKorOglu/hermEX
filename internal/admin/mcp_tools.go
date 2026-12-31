package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/buildinfo"
)

func (s *Server) mcpServerForRequest(r *http.Request) *mcp.Server {
	sess, ok := r.Context().Value(mcpSessionKey{}).(mcpSession)
	if !ok {
		return nil
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "hermex-admin",
		Version: buildinfo.Display(),
	}, nil)

	s.registerDomainMCPTools(srv, sess)
	s.registerUserMCPTools(srv, sess)
	s.registerDirectoryMCPTools(srv, sess)
	s.registerTransportMCPTools(srv, sess)
	s.registerDLPMCPTools(srv, sess)
	s.registerOABMCPTools(srv, sess)
	s.registerComplianceMCPTools(srv, sess)
	s.registerMRMMCPTools(srv, sess)
	s.registerSystemMCPTools(srv, sess)
	s.registerAuditMCPTools(srv, sess)
	s.registerOperatorMCPTools(srv, sess)
	s.registerMigrationMCPTools(srv, sess)
	s.registerOAuthMCPTools(srv, sess)
	s.registerSSOMCPTools(srv, sess)
	s.registerSCIMMCPTools(srv, sess)
	s.registerMessageTraceMCPTools(srv, sess)
	s.registerMailFlowMCPTools(srv, sess)
	s.registerSignatureMCPTools(srv, sess)
	s.registerExecutiveBriefMCPTools(srv, sess)
	s.registerPhishingSimMCPTools(srv, sess)
	s.registerWORMMCPTools(srv, sess)
	s.registerExpiringGrantMCPTools(srv, sess)
	s.registerJITAccessMCPTools(srv, sess)
	s.registerSecurityCenterMCPTools(srv, sess)
	s.registerOffboardingMCPTools(srv, sess)
	s.registerMailboxAuditMCPTools(srv, sess)
	s.registerIPDefenseMCPTools(srv, sess)
	s.registerSensitivityMCPTools(srv, sess)
	s.registerVERPMCPTools(srv, sess)
	s.registerTransactionalMCPTools(srv, sess)
	s.registerConditionalAccessMCPTools(srv, sess)
	s.registerApprovalMCPTools(srv, sess)
	s.registerSMTPConnectorMCPTools(srv, sess)
	s.registerDMARCSPFMCPTools(srv, sess)
	s.registerZAPMCPTools(srv, sess)
	s.registerAntiBECMCPTools(srv, sess)
	s.registerObservabilityMCPTools(srv, sess)
	s.registerWebhookMCPTools(srv, sess)
	s.registerInboundRouteMCPTools(srv, sess)
	s.registerSIEMMCPTools(srv, sess)
	s.registerBackupMCPTools(srv, sess)
	s.registerDNSSyncMCPTools(srv, sess)
	s.registerDomainOnboardingMCPTools(srv, sess)
	s.registerStatusPageMCPTools(srv, sess)
	s.registerMobileConfigMCPTools(srv, sess)
	s.registerCalendarMCPTools(srv, sess)
	s.registerWorkspaceMCPTools(srv, sess)
	s.registerContactDedupMCPTools(srv, sess)
	s.registerRoomKioskMCPTools(srv, sess)
	s.registerWhiteLabelMCPTools(srv, sess)
	s.registerQuotaWarningMCPTools(srv, sess)
	s.registerStorageAnalyticsMCPTools(srv, sess)
	s.registerMobilePushMCPTools(srv, sess)
	s.registerSMIMEGatewayMCPTools(srv, sess)
	s.registerFederationMCPTools(srv, sess)
	s.registerABPHABMCPTools(srv, sess)
	s.registerOutlookSyncMCPTools(srv, sess)
	s.registerSQLiteMaintenanceMCPTools(srv, sess)
	s.registerSecurityTxtMCPTools(srv, sess)
	s.registerConfigReloadMCPTools(srv, sess)
	s.registerBenchMCPTools(srv, sess)
	return srv
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}
}

func addMCPTool[In any](
	srv *mcp.Server,
	sess mcpSession,
	tier accessTier,
	isWrite bool,
	name, desc string,
	fn func(context.Context, In) (*mcp.CallToolResult, error),
) {
	if !sessionAllows(sess, tier, isWrite) {
		return
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        name,
		Description: desc,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		marker := &mcpAPICalledMarker{}
		actx := context.WithValue(ctx, mcpAPICalledKey{}, marker)
		res, err := fn(actx, in)
		if !marker.called.Load() && shouldAuditDirectMCP(name, isWrite) {
			sess.srv.recordDirectMCPToolAudit(sess, name, in, res, err)
		}
		if err != nil {
			return errResult(err.Error()), nil, nil
		}
		return res, nil, nil
	})
}

func apiCallTool[In any](
	s *Server,
	srv *mcp.Server,
	sess mcpSession,
	tier accessTier,
	isWrite bool,
	name, desc string,
	build func(In) (method, path string, body any, err error),
) {
	addMCPTool(srv, sess, tier, isWrite, name, desc, func(ctx context.Context, in In) (*mcp.CallToolResult, error) {
		method, path, body, err := build(in)
		if err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, method, path, body)
		if err != nil {
			return errResult(err.Error()), nil
		}
		out := strings.TrimSpace(string(resp))
		if status >= 400 {
			if out == "" {
				out = fmt.Sprintf("HTTP %d", status)
			}
			return errResult(fmt.Sprintf("HTTP %d: %s", status, out)), nil
		}
		if out == "" {
			out = fmt.Sprintf("HTTP %d OK", status)
		}
		return textResult(out), nil
	})
}

func pathEscape(v string) string {
	return url.PathEscape(strings.TrimSpace(v))
}

func (s *Server) resolveDomainID(nameOrID string) (string, error) {
	trimmed := strings.TrimSpace(nameOrID)
	if trimmed == "" {
		return "", fmt.Errorf("domain is required")
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return "", err
	}
	for _, d := range domains {
		if strings.EqualFold(d.Name, trimmed) || fmt.Sprintf("%d", d.ID) == trimmed {
			return fmt.Sprintf("%d", d.ID), nil
		}
	}
	return "", fmt.Errorf("domain %q not found", trimmed)
}
