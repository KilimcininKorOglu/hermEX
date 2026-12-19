package admin

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/mailflow"
)

func (s *Server) registerMailFlowMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierComplianceRead, false, "simulate_mail_flow",
		"Run a read-only dry-run mail flow simulation across envelope, routing, antispam/Bayes, Anti-BEC, transport rules, moderation, DLP, journaling, Sieve, inbox rules, and egress IP pools without delivering or mutating state",
		func(ctx context.Context, in mailflow.SimulateRequest) (*mcp.CallToolResult, error) {
			return s.runSimulateMailFlowMCP(ctx, sess, in)
		})
}

func (s *Server) runSimulateMailFlowMCP(ctx context.Context, sess mcpSession, in mailflow.SimulateRequest) (*mcp.CallToolResult, error) {
	dir, ok := s.mailflowDir()
	if !ok {
		return errResult("mail flow simulator unavailable"), nil
	}
	prep, err := mailflow.PrepareMessage(in, time.Now().UTC())
	if err != nil {
		return errResult(err.Error()), nil
	}
	allowed, denyMsg, err := s.authorizeMailFlowSimulation(sess.auth.UserID, prep)
	if err != nil {
		return errResult("server error"), nil
	}
	if !allowed {
		return errResult(denyMsg), nil
	}
	res, err := mailflow.Simulate(ctx, s.mailflowDeps(dir), in)
	if err != nil {
		return errResult("simulation failed"), nil
	}
	return jsonResult(res)
}
