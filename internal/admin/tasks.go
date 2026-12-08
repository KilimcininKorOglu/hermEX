package admin

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ldapsync"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

// performLDAPSync runs the directory downsync of the bindings a task names and
// returns a human-readable result. params is one binding id; an empty params (a task
// queued before bindings existed) means every binding. Each binding syncs only its
// own domain. It is shared by the (async) enqueue path and the task worker so there
// is one sync implementation.
func (s *Server) performLDAPSync(params string) (string, error) {
	if s.syncer == nil {
		return "", errors.New("directory sync is not available")
	}
	ids, err := s.ldapSyncTargets(params)
	if err != nil {
		return "", err
	}
	summary, err := ldapsync.RunBindings(ids, s.dir, s.syncer, s.dir, s.paths.MaildirFor,
		func(f string, a ...any) { log.Printf("ldapsync: "+f, a...) })
	if err == nil {
		now := time.Now().Unix()
		for idx := range ids {
			if recErr := s.dir.RecordLDAPBindingSynced(ids[idx], now); recErr != nil {
				log.Printf("ldapsync: record sync time for binding %d: %v", ids[idx], recErr)
			}
		}
	}
	return summary, err
}

// ldapSyncTargets resolves a sync task's params to the binding ids it covers.
func (s *Server) ldapSyncTargets(params string) ([]int64, error) {
	if params != "" {
		id, err := strconv.ParseInt(params, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("malformed binding id %q: %w", params, err)
		}
		return []int64{id}, nil
	}
	bindings, err := s.dir.ListLDAPBindings(0)
	if err != nil {
		return nil, fmt.Errorf("read the directory bindings: %w", err)
	}
	if len(bindings) == 0 {
		return nil, errors.New("no domain is bound to a directory")
	}
	ids := make([]int64, len(bindings))
	for i, b := range bindings {
		ids[i] = b.ID
	}
	return ids, nil
}

// runTask executes one claimed task by type, returning its terminal status and a
// result message. An unknown type fails rather than silently succeeding.
func (s *Server) runTask(t directory.TaskInfo) (status, message string) {
	switch t.Type {
	case "ldapsync":
		msg, err := s.performLDAPSync(t.Params)
		if err != nil {
			return directory.TaskFailed, s.notice("tasks.syncFailed", err)
		}
		return directory.TaskDone, msg
	case "bayes-retrain":
		msg, err := s.performBayesRetrain()
		if err != nil {
			return directory.TaskFailed, s.notice("tasks.retrainFailed", err)
		}
		return directory.TaskDone, msg
	default:
		return directory.TaskFailed, msg("tasks.unknownType", t.Type)
	}
}

// runNextTask claims and runs one pending task, recording its result, and reports
// whether a task ran. It is the unit the worker loop repeats and the tests drive
// directly.
func (s *Server) runNextTask() (bool, error) {
	t, ok, err := s.dir.ClaimNextTask()
	if err != nil || !ok {
		return false, err
	}
	var status, message string
	// A panic in one task finishes that task as failed instead of ending the
	// daemon and leaving the task marked running for good. The stack goes to the
	// log; the task row, which the panel shows, gets a plain message.
	if err := lifecycle.Contain(func() error { status, message = s.runTask(t); return nil }); err != nil {
		s.logTaskPanic(t, err)
		status, message = directory.TaskFailed, "tasks.crashed"
	}
	return true, s.dir.FinishTask(t.ID, status, message)
}

// logTaskPanic records a panic a task raised, with its stack, under the same
// shape the protocol daemons use for a connection's panic.
func (s *Server) logTaskPanic(t directory.TaskInfo, err error) {
	fields := logging.Fields{"task": t.ID, "type": t.Type}
	if pe, ok := errors.AsType[*lifecycle.PanicError](err); ok {
		fields["stack"] = string(pe.Stack)
	}
	s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Admin, Name: "task.panic",
		Err: err.Error(), Fields: fields})
}

const (
	ldapScheduleCheckInterval = 30 * time.Second
	avQuarantinePruneInterval = 1 * time.Hour
)

// runScheduleTick enqueues due periodic LDAP sync tasks when an LDAP syncer
// is attached to the admin server.
func (s *Server) runScheduleTick(now int64) {
	if s.syncer != nil {
		if _, err := s.dir.ScheduleDueLDAPSyncs(now); err != nil {
			log.Printf("hermex-admin: ldap sync scheduler: %v", err)
		}
	}
	s.maybePruneAVQuarantine(now)
}

func (s *Server) maybePruneAVQuarantine(now int64) {
	if s.dir == nil {
		return
	}
	if s.lastAVPrune > 0 && now-s.lastAVPrune < int64(avQuarantinePruneInterval/time.Second) {
		return
	}
	s.lastAVPrune = now
	unlock, ok, err := s.dir.TryLock(context.Background(), "av_quarantine_prune")
	if err != nil || !ok {
		return
	}
	defer unlock()
	pruned, pErr := s.dir.PruneExpiredAVQuarantine(now)
	if pErr != nil {
		log.Printf("hermex-admin: prune av quarantine: %v", pErr)
		return
	}
	if pruned > 0 && s.logger != nil {
		s.logger.Info(logging.Admin, "av_quarantine.pruned", logging.Fields{"count": pruned})
	}
}

// RunTaskWorker drains the admin task queue until ctx is cancelled, running
// pending tasks back-to-back and polling every poll interval when the queue is
// empty. It also checks periodic LDAP sync schedules every 30 seconds.
func (s *Server) RunTaskWorker(ctx context.Context, poll time.Duration) {
	var nextSchedule time.Time
	for {
		if now := time.Now(); !now.Before(nextSchedule) {
			s.runScheduleTick(now.Unix())
			nextSchedule = now.Add(ldapScheduleCheckInterval)
		}
		ran, err := s.runNextTask()
		if err != nil {
			log.Printf("hermex-admin: task worker: %v", err)
		}
		if ran {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
