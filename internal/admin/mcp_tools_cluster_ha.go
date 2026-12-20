package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSetClusterHAIn struct {
	ProbeIntervalSeconds     *int  `json:"probe_interval_seconds,omitempty"`
	ProbeTimeoutMS           *int  `json:"probe_timeout_ms,omitempty"`
	FailureThreshold         *int  `json:"failure_threshold,omitempty"`
	RecoveryCooldownSeconds  *int  `json:"recovery_cooldown_seconds,omitempty"`
	HalfOpenMaxProbes        *int  `json:"half_open_max_probes,omitempty"`
	AutoFailoverEnabled      *bool `json:"auto_failover_enabled,omitempty"`
	MaxFailoverLagSeconds    *int  `json:"max_failover_lag_seconds,omitempty"`
	AutoRebalanceEnabled     *bool `json:"auto_rebalance_enabled,omitempty"`
	RebalanceThresholdPct    *int  `json:"rebalance_threshold_pct,omitempty"`
	RebalanceCooldownSeconds *int  `json:"rebalance_cooldown_seconds,omitempty"`
	RebalanceMaxConcurrent   *int  `json:"rebalance_max_concurrent,omitempty"`
}

type mcpNodeIDIn struct {
	NodeID int `json:"node_id" jsonschema:"backend server node ID (0-255)"`
}

type mcpRebalanceExecIn struct {
	MaxMoves int `json:"max_moves,omitempty" jsonschema:"maximum pod-move jobs to queue in this batch"`
}

type mcpDrainPodIn struct {
	NodeID             int    `json:"node_id" jsonschema:"backend server node ID (0-255)"`
	Reason             string `json:"reason,omitempty"`
	TimeoutSeconds     int    `json:"timeout_seconds,omitempty"`
	EvacuateMailboxes  bool   `json:"evacuate_mailboxes,omitempty"`
	IgnoreDeferredMail bool   `json:"ignore_deferred_mail,omitempty"`
	Force              bool   `json:"force,omitempty"`
}

type mcpListPodDrainsIn struct {
	NodeID *int `json:"node_id,omitempty"`
	Limit  int  `json:"limit,omitempty"`
}

type mcpSetDAGPolicyIn struct {
	ID                   int64  `json:"id,omitempty"`
	Name                 string `json:"name"`
	ScopeType            string `json:"scope_type" jsonschema:"global or domain"`
	DomainID             int64  `json:"domain_id,omitempty"`
	Enabled              *bool  `json:"enabled,omitempty"`
	TargetNodes          []int  `json:"target_nodes,omitempty"`
	CopyCount            int    `json:"copy_count"`
	SyncIntervalSeconds  int    `json:"sync_interval_seconds"`
	IncludePrimary       *bool  `json:"include_primary,omitempty"`
	IncludeArchive       *bool  `json:"include_archive,omitempty"`
	IncludePublicFolders *bool  `json:"include_public_folders,omitempty"`
}

type mcpListDAGCopiesIn struct {
	StoreKey  string `json:"store_key,omitempty"`
	StoreKind string `json:"store_kind,omitempty" jsonschema:"primary, archive, or public"`
	NodeID    *int   `json:"node_id,omitempty"`
	Role      string `json:"role,omitempty" jsonschema:"active or passive"`
	Status    string `json:"status,omitempty"`
}

type mcpSyncDAGIn struct {
	StoreKey   string `json:"store_key"`
	TargetNode *int   `json:"target_node,omitempty"`
	ForceSeed  bool   `json:"force_seed,omitempty"`
}

type mcpSwitchoverDAGIn struct {
	StoreKey   string `json:"store_key"`
	TargetNode int    `json:"target_node"`
}

type mcpFailoverDAGIn struct {
	StoreKey   string `json:"store_key"`
	TargetNode *int   `json:"target_node,omitempty"`
	Force      bool   `json:"force,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type mcpReseedDAGIn struct {
	StoreKey   string `json:"store_key"`
	TargetNode int    `json:"target_node"`
}

type mcpListDAGEventsIn struct {
	StoreKey string `json:"store_key,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

func (s *Server) registerClusterHATools(srv *mcp.Server, sess mcpSession) {
	s.registerClusterHealthTools(srv, sess)
	s.registerDAGReplicationTools(srv, sess)
}

func (s *Server) registerClusterHealthTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_cluster_ha_settings", "Show cluster health probe, circuit-breaker, failover, and rebalance settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/cluster/ha-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_cluster_ha_settings", "Update cluster health probe, circuit-breaker, failover, and rebalance settings",
		func(in mcpSetClusterHAIn) (string, string, any, error) {
			return http.MethodPut, "/admin/cluster/ha-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_cluster_health", "List backend pod circuit-breaker health states and pending Undo Send count",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/cluster/health", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "probe_cluster_health", "Run immediate inter-pod health probes against enabled backend servers",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/cluster/health/probe", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reset_node_circuit", "Reset a backend pod circuit-breaker back to healthy",
		func(in mcpNodeIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/cluster/nodes/" + strconv.Itoa(in.NodeID) + "/reset-circuit", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "plan_cluster_rebalance", "Compute the current weighted pod mailbox rebalance plan",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/cluster/rebalance/plan", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "execute_cluster_rebalance", "Queue weighted pod-move migration jobs from the current rebalance plan",
		func(in mcpRebalanceExecIn) (string, string, any, error) {
			return http.MethodPost, "/admin/cluster/rebalance/execute", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "get_pod_drain_status", "Show drain state, queue counters, active DAG copies, and recent runs for one pod",
		func(in mcpNodeIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/cluster/nodes/" + strconv.Itoa(in.NodeID) + "/drain", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "drain_pod", "Drain a cluster pod into planned maintenance mode",
		func(in mcpDrainPodIn) (string, string, any, error) {
			body := drainReqPayload{
				Reason:             in.Reason,
				TimeoutSeconds:     in.TimeoutSeconds,
				EvacuateMailboxes:  in.EvacuateMailboxes,
				IgnoreDeferredMail: in.IgnoreDeferredMail,
				Force:              in.Force,
			}
			return http.MethodPost, "/admin/cluster/nodes/" + strconv.Itoa(in.NodeID) + "/drain", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "resume_pod", "Resume a draining or maintenance pod back to active traffic",
		func(in mcpNodeIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/cluster/nodes/" + strconv.Itoa(in.NodeID) + "/resume", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_pod_drains", "List recent pod drain and maintenance workflow executions",
		func(in mcpListPodDrainsIn) (string, string, any, error) {
			return http.MethodGet, buildPodDrainsQueryPath(in), nil, nil
		})
}

func buildPodDrainsQueryPath(in mcpListPodDrainsIn) string {
	v := url.Values{}
	if in.NodeID != nil {
		v.Set("node_id", strconv.Itoa(*in.NodeID))
	}
	if in.Limit > 0 {
		v.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := v.Encode(); enc != "" {
		return "/admin/cluster/drains?" + enc
	}
	return "/admin/cluster/drains"
}

func (s *Server) registerDAGReplicationTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_dag_policies", "List configured DAG store replication policies",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dag/policies", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_dag_policy", "Create or update a global or domain DAG store replication policy",
		func(in mcpSetDAGPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dag/policies", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_dag_policy", "Delete a DAG store replication policy by ID",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/dag/policies/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_dag_copies", "List active and passive DAG replicated store copies with lag and watermark state",
		func(in mcpListDAGCopiesIn) (string, string, any, error) {
			return http.MethodGet, buildDAGCopiesQueryPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "sync_dag_copy", "Synchronize passive DAG store copies from the active store",
		func(in mcpSyncDAGIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dag/copies/sync", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "switchover_dag_copy", "Perform a planned zero-data-loss DAG active role switchover to a healthy passive node",
		func(in mcpSwitchoverDAGIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dag/copies/switchover", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "failover_dag_copy", "Promote a passive DAG copy during an active pod outage",
		func(in mcpFailoverDAGIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dag/copies/failover", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reseed_dag_copy", "Reseed a fenced or failed passive DAG copy via full snapshot and cid transfer",
		func(in mcpReseedDAGIn) (string, string, any, error) {
			return http.MethodPost, "/admin/dag/copies/reseed", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_dag_events", "List recorded DAG switchover, failover, auto_failover, and reseed audit events",
		func(in mcpListDAGEventsIn) (string, string, any, error) {
			return http.MethodGet, buildDAGEventsQueryPath(in), nil, nil
		})
}

func buildDAGCopiesQueryPath(in mcpListDAGCopiesIn) string {
	v := url.Values{}
	if s := strings.TrimSpace(in.StoreKey); s != "" {
		v.Set("store_key", s)
	}
	if s := strings.TrimSpace(in.StoreKind); s != "" {
		v.Set("store_kind", s)
	}
	if in.NodeID != nil {
		v.Set("node_id", strconv.Itoa(*in.NodeID))
	}
	if s := strings.TrimSpace(in.Role); s != "" {
		v.Set("role", s)
	}
	if s := strings.TrimSpace(in.Status); s != "" {
		v.Set("status", s)
	}
	if enc := v.Encode(); enc != "" {
		return "/admin/dag/copies?" + enc
	}
	return "/admin/dag/copies"
}

func buildDAGEventsQueryPath(in mcpListDAGEventsIn) string {
	v := url.Values{}
	if s := strings.TrimSpace(in.StoreKey); s != "" {
		v.Set("store_key", s)
	}
	if in.Limit > 0 {
		v.Set("limit", strconv.Itoa(in.Limit))
	}
	if enc := v.Encode(); enc != "" {
		return "/admin/dag/events?" + enc
	}
	return "/admin/dag/events"
}
