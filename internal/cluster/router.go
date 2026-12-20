package cluster

import (
	"context"
	"net/http"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	refreshInterval      = 15 * time.Second
	cacheMissMinCooldown = 2 * time.Second
)

// ServerLister lists registered backend server nodes from MariaDB.
type ServerLister interface {
	ListServers() ([]directory.Server, error)
}

// RouteResolver resolves a recipient/user address to its store path and homeserver ID.
type RouteResolver interface {
	ResolveRoute(address string) (string, int, bool)
}

// RouteDecision describes where an account's mailbox lives relative to the local node.
type RouteDecision struct {
	Maildir         string
	NodeID          int
	Local           bool
	Server          directory.Server
	HasServer       bool
	NodeUnhealthy   bool
	NodeMaintenance bool
	FailoverApplied bool
}

// DomainHomeserverLookup resolves a domain name to its assigned homeserver node ID.
type DomainHomeserverLookup interface {
	DomainHomeserver(domain string) (nodeID int, found bool, err error)
}

type mailboxLockChecker interface {
	IsMailboxLocked(email string) (bool, error)
}

// Router caches cluster servers from MariaDB and resolves user routing targets.
type Router struct {
	localNodeID int
	edgeOnly    bool
	lister      ServerLister
	resolver    RouteResolver
	domains     DomainHomeserverLookup
	locks       mailboxLockChecker
	logger      *logging.Logger

	mu          sync.RWMutex
	servers     map[int]directory.Server
	defaultID   *int
	lastRefresh time.Time

	nowFn       func() time.Time
	secret      []byte
	healthStore HealthStore
	probeClient *http.Client
	probeFn     ProbeFunc
	failoverFn  FailoverFunc
	haSettings  directory.ClusterHASettings
	health      map[int]NodeHealthSnapshot
}

// NewRouter builds a live-refreshed cluster router for the local node identity.
func NewRouter(localNodeID int, edgeOnly bool, lister ServerLister, resolver RouteResolver, logger *logging.Logger) *Router {
	r := &Router{
		localNodeID: localNodeID,
		edgeOnly:    edgeOnly,
		lister:      lister,
		resolver:    resolver,
		logger:      logger,
		servers:     make(map[int]directory.Server),
		nowFn:       time.Now,
		haSettings:  directory.DefaultClusterHASettings(),
		health:      make(map[int]NodeHealthSnapshot),
	}
	if dl, ok := lister.(DomainHomeserverLookup); ok {
		r.domains = dl
	} else if dl, ok := resolver.(DomainHomeserverLookup); ok {
		r.domains = dl
	}
	if lc, ok := resolver.(mailboxLockChecker); ok {
		r.locks = lc
	} else if lc, ok := lister.(mailboxLockChecker); ok {
		r.locks = lc
	}
	if err := r.Refresh(); err != nil && logger != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.servers.refresh_fail", Err: err.Error()})
	}
	return r
}

// SetDomainLookup installs an optional DomainHomeserverLookup for domain-level routing.
func (r *Router) SetDomainLookup(dl DomainHomeserverLookup) {
	if r != nil {
		r.domains = dl
	}
}

// LocalNodeID reports the local pod's configured node_id.
func (r *Router) LocalNodeID() int { return r.localNodeID }

// EdgeOnly reports whether this node runs in diskless front-door proxy mode.
func (r *Router) EdgeOnly() bool { return r.edgeOnly }

// IsMailboxLocked reports whether email currently holds an active cutover write lock.
func (r *Router) IsMailboxLocked(email string) bool {
	if r == nil || r.locks == nil {
		return false
	}
	locked, err := r.locks.IsMailboxLocked(email)
	return err == nil && locked
}

// IsLocal reports whether nodeID should be served locally by this pod.
func (r *Router) IsLocal(nodeID int) bool {
	if r == nil {
		return true
	}
	if r.edgeOnly {
		return false
	}
	return nodeID == r.localNodeID
}

// Refresh reloads the servers registry snapshot from MariaDB.
func (r *Router) Refresh() error {
	if r == nil || r.lister == nil {
		return nil
	}
	list, err := r.lister.ListServers()
	if err != nil {
		return err
	}
	next := make(map[int]directory.Server, len(list))
	var defID *int
	for idx := range list {
		s := list[idx]
		next[s.ID] = s
		if s.IsDefault && s.Enabled {
			id := s.ID
			defID = &id
		}
	}
	r.mu.Lock()
	r.servers = next
	r.defaultID = defID
	r.lastRefresh = r.nowFn()
	r.mu.Unlock()
	return nil
}

// RunMaintenance periodically refreshes the server registry, HA config, and probes
// remote pods until ctx is cancelled.
func (r *Router) RunMaintenance(ctx context.Context) {
	if r == nil || r.lister == nil {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	lastSrvSync := r.nowFn()
	lastProbe := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.maintenanceTick(ctx, now, &lastSrvSync, &lastProbe)
		}
	}
}

func (r *Router) maintenanceTick(ctx context.Context, now time.Time, lastSrvSync, lastProbe *time.Time) {
	if now.Sub(*lastSrvSync) >= refreshInterval {
		*lastSrvSync = now
		if err := r.Refresh(); err != nil && r.logger != nil {
			r.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.servers.refresh_fail", Err: err.Error()})
		}
		if err := r.RefreshHASettings(); err != nil && r.logger != nil {
			r.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.ha.refresh_fail", Err: err.Error()})
		}
	}
	if r.hasProbeConfigured() {
		interval := time.Duration(max(2, r.HASettings().ProbeIntervalSeconds)) * time.Second
		if lastProbe.IsZero() || now.Sub(*lastProbe) >= interval {
			*lastProbe = now
			r.ProbeAll(ctx)
		}
	}
}

func (r *Router) hasProbeConfigured() bool {
	r.mu.RLock()
	ok := r.healthStore != nil || r.probeFn != nil
	r.mu.RUnlock()
	return ok
}

// Server returns an enabled backend server record for nodeID, performing a single
// rate-limited refresh on cache miss.
func (r *Router) Server(nodeID int) (directory.Server, bool) {
	if r == nil {
		return directory.Server{}, false
	}
	if srv, ok := r.cachedServer(nodeID); ok {
		return srv, srv.Enabled
	}
	if r.shouldCooldownRefresh() {
		if err := r.Refresh(); err != nil && r.logger != nil {
			r.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.servers.refresh_fail", Err: err.Error()})
		}
		if srv, ok := r.cachedServer(nodeID); ok {
			return srv, srv.Enabled
		}
	}
	return directory.Server{}, false
}

func (r *Router) cachedServer(nodeID int) (directory.Server, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.servers[nodeID]
	return s, ok
}

func (r *Router) shouldCooldownRefresh() bool {
	r.mu.RLock()
	due := r.nowFn().Sub(r.lastRefresh) >= cacheMissMinCooldown
	r.mu.RUnlock()
	return due && r.lister != nil
}

// DefaultServer returns the active default backend server (or a healthy enabled
// fallback when the primary default server's circuit breaker is open).
func (r *Router) DefaultServer() (directory.Server, bool) {
	if r == nil {
		return directory.Server{}, false
	}
	srv, ok := r.cachedDefault()
	if !ok && r.shouldCooldownRefresh() {
		if err := r.Refresh(); err != nil && r.logger != nil {
			r.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.servers.refresh_fail", Err: err.Error()})
		}
		srv, ok = r.cachedDefault()
	}
	if ok && r.IsNodeAcceptingNewTraffic(srv.ID) {
		return srv, true
	}
	return r.firstRoutableServer()
}

func (r *Router) firstRoutableServer() (directory.Server, bool) {
	servers := r.EnabledServers()
	for idx := range servers {
		s := servers[idx]
		if r.IsNodeAcceptingNewTraffic(s.ID) {
			return s, true
		}
	}
	return directory.Server{}, false
}

func (r *Router) cachedDefault() (directory.Server, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.defaultID == nil {
		return directory.Server{}, false
	}
	srv, ok := r.servers[*r.defaultID]
	return srv, ok && srv.Enabled
}

// ResolveUser resolves email to its mailbox path, node_id, locality, and target Server,
// applying circuit-breaker checks and hybrid DAG auto-failover if enabled.
func (r *Router) ResolveUser(email string) (RouteDecision, bool) {
	if r == nil || r.resolver == nil {
		return RouteDecision{}, false
	}
	maildir, nodeID, ok := r.resolver.ResolveRoute(email)
	if !ok {
		return RouteDecision{}, false
	}
	if r.IsLocal(nodeID) {
		if r.IsNodeMaintenance(nodeID) {
			return r.resolveMaintenanceOrFailover(directory.DAGStorePrimary, email, maildir, nodeID, true), true
		}
		return RouteDecision{Maildir: maildir, NodeID: nodeID, Local: true}, true
	}
	return r.resolveRemoteOrFailover(directory.DAGStorePrimary, email, maildir, nodeID), true
}

// ResolveDomain resolves a domain name to its assigned homeserver node, locality, and target Server.
func (r *Router) ResolveDomain(domain string) (RouteDecision, bool) {
	if r == nil || r.domains == nil {
		return RouteDecision{}, false
	}
	nodeID, found, err := r.domains.DomainHomeserver(domain)
	if err != nil || !found {
		return RouteDecision{}, false
	}
	if r.IsLocal(nodeID) {
		if r.IsNodeMaintenance(nodeID) {
			return r.resolveMaintenanceOrFailover(directory.DAGStorePublic, domain, "", nodeID, true), true
		}
		return RouteDecision{NodeID: nodeID, Local: true}, true
	}
	return r.resolveRemoteOrFailover(directory.DAGStorePublic, domain, "", nodeID), true
}

func (r *Router) resolveMaintenanceOrFailover(kind, ref, maildir string, nodeID int, local bool) RouteDecision {
	if promotedNode, ok := r.tryHybridFailover(kind, ref, maildir, nodeID); ok {
		if r.IsLocal(promotedNode) {
			return RouteDecision{Maildir: maildir, NodeID: promotedNode, Local: true, FailoverApplied: true}
		}
		srv, hasSrv := r.Server(promotedNode)
		return RouteDecision{
			Maildir: maildir, NodeID: promotedNode, Local: false,
			Server: srv, HasServer: hasSrv, FailoverApplied: true,
		}
	}
	return RouteDecision{
		Maildir: maildir, NodeID: nodeID, Local: local,
		NodeUnhealthy: !local, NodeMaintenance: true,
	}
}

func (r *Router) resolveRemoteOrFailover(kind, ref, maildir string, nodeID int) RouteDecision {
	if r.IsNodeMaintenance(nodeID) {
		return r.resolveMaintenanceOrFailover(kind, ref, maildir, nodeID, false)
	}
	if !r.IsNodeRoutable(nodeID) {
		if promotedNode, ok := r.tryHybridFailover(kind, ref, maildir, nodeID); ok {
			if r.IsLocal(promotedNode) {
				return RouteDecision{Maildir: maildir, NodeID: promotedNode, Local: true, FailoverApplied: true}
			}
			srv, hasSrv := r.Server(promotedNode)
			return RouteDecision{
				Maildir: maildir, NodeID: promotedNode, Local: false,
				Server: srv, HasServer: hasSrv, FailoverApplied: true,
			}
		}
		return RouteDecision{Maildir: maildir, NodeID: nodeID, Local: false, NodeUnhealthy: true}
	}
	srv, hasSrv := r.Server(nodeID)
	return RouteDecision{
		Maildir:   maildir,
		NodeID:    nodeID,
		Local:     false,
		Server:    srv,
		HasServer: hasSrv,
	}
}

func (r *Router) tryHybridFailover(kind, ref, maildir string, deadNodeID int) (int, bool) {
	r.mu.RLock()
	fn := r.failoverFn
	autoEnabled := r.haSettings.AutoFailoverEnabled
	r.mu.RUnlock()
	if !autoEnabled || fn == nil {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	newNode, ok := fn(ctx, kind, ref, maildir, deadNodeID)
	if !ok || newNode == deadNodeID || !r.IsNodeRoutable(newNode) {
		return 0, false
	}
	return newNode, true
}

// EnabledServers returns a snapshot of enabled cluster server entries sorted by node ID.
func (r *Router) EnabledServers() []directory.Server {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]directory.Server, 0, len(r.servers))
	for id := range r.servers {
		s := r.servers[id]
		if s.Enabled {
			out = append(out, s)
		}
	}
	r.mu.RUnlock()
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
