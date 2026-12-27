package jmap

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"hermex/internal/directory"
	"hermex/internal/notifyd"
	"hermex/internal/objectstore"
)

var allPushEntityTypes = []string{
	"Mailbox",
	"Email",
	"Thread",
	"EmailSubmission",
	"Identity",
	"VacationResponse",
	"SieveScript",
	"Quota",
	"AddressBook",
	"ContactCard",
	"Calendar",
	"CalendarEvent",
	"CalendarEventNotification",
	"TaskList",
	"Task",
	"ShareNotification",
}

type pushWorkerState struct {
	known     map[string]map[string]map[string]string
	throttled map[string]time.Time
}

func newPushWorkerState() *pushWorkerState {
	return &pushWorkerState{
		known:     map[string]map[string]map[string]string{},
		throttled: map[string]time.Time{},
	}
}

// StartPushWorker delivers RFC 8620/8291 StateChange notifications for verified
// PushSubscriptions until ctx is canceled, waking immediately via notifyd and
// falling back to periodic sweeps.
func (s *Server) StartPushWorker(ctx context.Context) {
	state := newPushWorkerState()
	watchID, internalWake := s.addWatcher()
	defer s.removeWatcher(watchID)

	var notifyCh <-chan notifyd.Event
	if s.notifier != nil {
		ch, unsub := s.notifier.RegisterAll()
		defer unsub()
		notifyCh = ch
	}
	sweep := time.NewTicker(15 * time.Second)
	defer sweep.Stop()

	s.sweepPushSubscriptions(ctx, state)
	for {
		select {
		case <-ctx.Done():
			return
		case <-internalWake:
			s.sweepPushSubscriptions(ctx, state)
		case <-notifyCh:
			s.sweepPushSubscriptions(ctx, state)
		case <-sweep.C:
			s.sweepPushSubscriptions(ctx, state)
		}
	}
}

func (s *Server) sweepPushSubscriptions(ctx context.Context, state *pushWorkerState) {
	if s.dir == nil || ctx.Err() != nil {
		return
	}
	jcfg := s.liveJMAPSettings()
	if !jcfg.PushEnabled {
		return
	}
	now := time.Now()
	if deleted, derr := s.dir.DeleteExpiredJMAPPushSubscriptions(now.Unix()); derr != nil {
		s.logErr("push.expire", derr)
	} else if deleted > 0 {
		prunePushState(state)
	}
	subs, err := s.dir.ListActiveJMAPPushSubscriptions(now.Unix())
	if err != nil {
		s.logErr("push.list_active", err)
		return
	}
	for i := range subs {
		if ctx.Err() != nil {
			return
		}
		s.processOnePushSub(subs[i], state, now)
	}
}

func prunePushState(state *pushWorkerState) {
	if len(state.known) > 1024 {
		state.known = map[string]map[string]map[string]string{}
	}
}

func (s *Server) processOnePushSub(sub directory.JMAPPushSubscription, state *pushWorkerState, now time.Time) {
	if until, ok := state.throttled[sub.ID]; ok && now.Before(until) {
		return
	}
	current := s.collectUserAccountStates(sub.Username, sub.Types)
	if len(current) == 0 {
		return
	}
	prev, seen := state.known[sub.ID]
	if !seen {
		state.known[sub.ID] = current
		return
	}
	changed := diffAccountStates(prev, current)
	if len(changed) == 0 {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"@type":   "StateChange",
		"changed": changed,
	})
	if err != nil {
		return
	}
	status, derr := s.deliverWebPush(sub, payload)
	s.handlePushResult(sub, current, status, derr, state, now)
}

func (s *Server) handlePushResult(
	sub directory.JMAPPushSubscription,
	current map[string]map[string]string,
	status int,
	derr error,
	state *pushWorkerState,
	now time.Time,
) {
	if derr != nil {
		s.logErr("push.deliver", derr)
		return
	}
	if status == http.StatusNotFound || status == http.StatusGone {
		if ok, err := s.dir.DeleteJMAPPushSubscription(sub.Username, sub.ID); err != nil || !ok {
			s.logErr("push.delete_gone", err)
		}
		delete(state.known, sub.ID)
		delete(state.throttled, sub.ID)
		return
	}
	if status == http.StatusTooManyRequests {
		state.throttled[sub.ID] = now.Add(30 * time.Second)
		return
	}
	if status >= 200 && status < 300 {
		state.known[sub.ID] = current
		delete(state.throttled, sub.ID)
	}
}

func (s *Server) collectUserAccountStates(user string, watchedTypes []string) map[string]map[string]string {
	if s.accounts == nil {
		return nil
	}
	mbox, ok := s.accounts.Resolve(user)
	if !ok || mbox == "" {
		return nil
	}
	out := map[string]map[string]string{}
	if states := s.snapshotStoreStates(mbox, watchedTypes); len(states) > 0 {
		out[AccountIDFor(user)] = states
	}
	if arch, hasArch := s.resolveArchiveForUser(user); hasArch {
		if archStates := s.snapshotStoreStates(arch.Maildir, watchedTypes); len(archStates) > 0 {
			out[AccountIDFor(user+"#archive")] = archStates
		}
	}
	return out
}

func (s *Server) snapshotStoreStates(storePath string, watchedTypes []string) map[string]string {
	st, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return nil
	}
	defer closeStoreLogged(s, st)
	types := watchedTypes
	if len(types) == 0 {
		types = allPushEntityTypes
	}
	out := make(map[string]string, len(types))
	for i := range types {
		if slices.Contains(allPushEntityTypes, types[i]) {
			out[types[i]] = stateToken(st, types[i])
		}
	}
	return out
}

func diffAccountStates(prev, cur map[string]map[string]string) map[string]map[string]string {
	changed := map[string]map[string]string{}
	for acctID, curTypes := range cur {
		prevTypes := prev[acctID]
		delta := map[string]string{}
		for typ, curVal := range curTypes {
			if prevTypes == nil || prevTypes[typ] != curVal {
				delta[typ] = curVal
			}
		}
		if len(delta) > 0 {
			changed[acctID] = delta
		}
	}
	return changed
}
