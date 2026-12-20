package cluster

import (
	"context"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
)

// DrainStateReader loads a node's persisted drain state from MariaDB.
type DrainStateReader interface {
	GetServerDrainState(nodeID int) (state, reason string, found bool, err error)
}

// LocalDrainState returns the cached drain state ("active", "draining", or "maintenance")
// for this pod's configured localNodeID.
func (r *Router) LocalDrainState() string {
	if r == nil || r.edgeOnly {
		return r.edgeDrainState()
	}
	return r.NodeDrainState(r.localNodeID)
}

func (r *Router) edgeDrainState() string {
	if r == nil {
		return directory.PodDrainStateActive
	}
	return r.NodeDrainState(r.localNodeID)
}

// NodeDrainState returns the cached drain state for nodeID.
func (r *Router) NodeDrainState(nodeID int) string {
	if r == nil {
		return directory.PodDrainStateActive
	}
	r.mu.RLock()
	srv, ok := r.servers[nodeID]
	r.mu.RUnlock()
	if !ok {
		return directory.PodDrainStateActive
	}
	return directory.NormalizePodDrainState(srv.DrainState)
}

// IsLocalDrainingOrMaintenance reports whether this pod is draining or in maintenance.
func (r *Router) IsLocalDrainingOrMaintenance() bool {
	ds := r.LocalDrainState()
	return ds == directory.PodDrainStateDraining || ds == directory.PodDrainStateMaintenance
}

// IsLocalMaintenance reports whether this pod has entered planned maintenance mode.
func (r *Router) IsLocalMaintenance() bool {
	return r.LocalDrainState() == directory.PodDrainStateMaintenance
}

// IsNodeMaintenance reports whether nodeID is in planned maintenance mode.
func (r *Router) IsNodeMaintenance(nodeID int) bool {
	return r.NodeDrainState(nodeID) == directory.PodDrainStateMaintenance
}

// IsNodeAcceptingNewTraffic reports whether nodeID is enabled, active (not draining or
// in maintenance), and passes circuit-breaker checks.
func (r *Router) IsNodeAcceptingNewTraffic(nodeID int) bool {
	if r == nil {
		return true
	}
	r.mu.RLock()
	srv, ok := r.servers[nodeID]
	r.mu.RUnlock()
	if ok && (!srv.Enabled || directory.NormalizePodDrainState(srv.DrainState) != directory.PodDrainStateActive) {
		return false
	}
	return r.IsNodeRoutable(nodeID)
}

// StartDrainStateProvider polls MariaDB every 5 seconds for nodeID's drain_state
// and returns a thread-safe reader suitable for health.SetDrainStateProvider.
func StartDrainStateProvider(ctx context.Context, reader DrainStateReader, nodeID int) func() string {
	var state atomic.Value
	state.Store(directory.PodDrainStateActive)
	if reader == nil {
		return func() string { return directory.PodDrainStateActive }
	}
	poll := func() {
		st, _, found, err := reader.GetServerDrainState(nodeID)
		if err == nil && found {
			state.Store(directory.NormalizePodDrainState(st))
		}
	}
	poll()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				poll()
			}
		}
	}()
	return func() string {
		if v, ok := state.Load().(string); ok {
			return v
		}
		return directory.PodDrainStateActive
	}
}
