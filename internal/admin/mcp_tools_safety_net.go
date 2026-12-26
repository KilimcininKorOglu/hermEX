package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSafetyNetListIn struct {
	Kind      string `json:"kind,omitempty" jsonschema:"optional filter: local, relay, or all"`
	NodeID    *int   `json:"node_id,omitempty" jsonschema:"optional source pod node ID"`
	Sender    string `json:"sender,omitempty" jsonschema:"optional envelope sender filter"`
	Recipient string `json:"recipient,omitempty" jsonschema:"optional recipient email filter"`
	Domain    string `json:"domain,omitempty" jsonschema:"optional recipient domain filter"`
	Since     int64  `json:"since,omitempty" jsonschema:"optional lower delivered_at unix timestamp"`
	Until     int64  `json:"until,omitempty" jsonschema:"optional upper delivered_at unix timestamp"`
	Limit     int    `json:"limit,omitempty" jsonschema:"max rows (default 50, max 500)"`
}

type mcpSafetyNetIDIn struct {
	ID int64 `json:"id" jsonschema:"Safety Net record ID"`
}

type mcpSafetyNetReplayIn struct {
	ID           int64   `json:"id,omitempty" jsonschema:"single record ID to replay"`
	IDs          []int64 `json:"ids,omitempty" jsonschema:"multiple record IDs to replay"`
	Kind         string  `json:"kind,omitempty" jsonschema:"optional filter: local or relay"`
	NodeID       *int    `json:"node_id,omitempty" jsonschema:"optional node ID filter"`
	Sender       string  `json:"sender,omitempty" jsonschema:"optional sender filter"`
	Recipient    string  `json:"recipient,omitempty" jsonschema:"optional recipient filter"`
	Domain       string  `json:"domain,omitempty" jsonschema:"optional domain filter"`
	Since        int64   `json:"since,omitempty" jsonschema:"optional lower delivered_at unix timestamp"`
	Until        int64   `json:"until,omitempty" jsonschema:"optional upper delivered_at unix timestamp"`
	Limit        int     `json:"limit,omitempty" jsonschema:"max matched entries"`
	Mode         string  `json:"mode,omitempty" jsonschema:"replay mode: auto, local, or relay"`
	SkipExisting *bool   `json:"skip_existing,omitempty" jsonschema:"skip local replay when Message-ID already exists in Inbox (default true)"`
	DryRun       bool    `json:"dry_run,omitempty" jsonschema:"preview matched records without re-delivering"`
}

type mcpSafetyNetPurgeIn struct {
	All bool `json:"all,omitempty" jsonschema:"true to purge all records instead of expired only"`
}

func buildSafetyNetQueryPath(in mcpSafetyNetListIn) string {
	q := url.Values{}
	if v := strings.TrimSpace(in.Kind); v != "" {
		q.Set("kind", v)
	}
	if in.NodeID != nil {
		q.Set("node_id", strconv.Itoa(*in.NodeID))
	}
	if v := strings.TrimSpace(in.Sender); v != "" {
		q.Set("sender", v)
	}
	if v := strings.TrimSpace(in.Recipient); v != "" {
		q.Set("recipient", v)
	}
	if v := strings.TrimSpace(in.Domain); v != "" {
		q.Set("domain", v)
	}
	if in.Since > 0 {
		q.Set("since", strconv.FormatInt(in.Since, 10))
	}
	if in.Until > 0 {
		q.Set("until", strconv.FormatInt(in.Until, 10))
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := q.Encode(); enc != "" {
		return "/admin/safety-net?" + enc
	}
	return "/admin/safety-net"
}

func (s *Server) registerSafetyNetMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueRead, false, "list_safety_net", "List retained post-delivery Safety Net recovery copies (metadata only)",
		func(in mcpSafetyNetListIn) (string, string, any, error) {
			return http.MethodGet, buildSafetyNetQueryPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false, "safety_net_stats", "Show Safety Net record counts, storage usage, and timestamp span",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/safety-net/stats", nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false, "show_safety_net", "Inspect one Safety Net recovery record and verify its SHA-256 digest",
		func(in mcpSafetyNetIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/safety-net/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true, "replay_safety_net", "Replay retained Safety Net messages to local mailboxes or the outbound relay spool",
		func(in mcpSafetyNetReplayIn) (string, string, any, error) {
			return http.MethodPost, "/admin/safety-net/replay", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_safety_net", "Delete a single Safety Net recovery record",
		func(in mcpSafetyNetIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/safety-net/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "purge_safety_net", "Purge expired (or all) Safety Net recovery records",
		func(in mcpSafetyNetPurgeIn) (string, string, any, error) {
			return http.MethodPost, "/admin/safety-net/purge", in, nil
		})
}
