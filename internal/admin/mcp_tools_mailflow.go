package admin

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/mailflow"
)

func (s *Server) registerMailFlowMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "simulate_mail_flow",
		"Run a read-only dry-run mail flow simulation across envelope, routing, antispam/Bayes, Anti-BEC, transport rules, moderation, DLP, journaling, Sieve, inbox rules, and egress IP pools without delivering or mutating state",
		func(in mailflow.SimulateRequest) (string, string, any, error) {
			return http.MethodPost, "/admin/mailflow/simulate", in, nil
		})
}
