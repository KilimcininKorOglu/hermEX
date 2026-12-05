package migrateops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

const (
	moveLockTTL      = 120 * time.Second
	defaultDrainWait = 200 * time.Millisecond
)

// PodMoveOptions parameterizes one live pod-to-pod mailbox move job.
type PodMoveOptions struct {
	SourceNode int  `json:"source_node"`
	TargetNode int  `json:"target_node"`
	KeepSource bool `json:"keep_source,omitempty"`
}

// PodMoveBridge defines the remote pod-bridge calls needed for live mailbox moves.
type PodMoveBridge interface {
	ProvisionRemoteMailbox(nodeID int, maildir string) error
	AdminMoveStageStream(ctx context.Context, nodeID int, maildir, token string, tgz io.Reader) error
	AdminMoveCommit(ctx context.Context, nodeID int, maildir, token string) (podbridge.MoveCommitResp, error)
	AdminMoveAbort(ctx context.Context, nodeID int, maildir, token string) error
}

// PodMoveStore defines the directory lock and atomic cutover calls for mailbox moves.
type PodMoveStore interface {
	AcquireMailboxMoveLock(email string, jobID int64, srcNode, dstNode int, ttl time.Duration) error
	ReleaseMailboxMoveLock(email string, jobID int64) error
	CompleteMailboxMove(email string, srcNode, dstNode int, jobID int64) error
	DeleteWebmailSessionsFor(email string) (int64, error)
}

// PodUserLookup reads the moving account's current directory record.
type PodUserLookup interface {
	GetUser(email string) (directory.UserDetail, bool, error)
}

// PodMoveDeps bundles dependencies for RunPodMove.
type PodMoveDeps struct {
	Users      PodUserLookup
	MoveStore  PodMoveStore
	Bridge     PodMoveBridge
	DrainDelay time.Duration
	SkipDrain  bool
}

type moveExecState struct {
	deps      PodMoveDeps
	job       directory.MigrationJob
	opts      PodMoveOptions
	user      directory.UserDetail
	token     string
	prog      directory.MigrationProgress
	report    func(directory.MigrationProgress)
	locked    bool
	staged    bool
	committed bool
}

// RunPodMove performs a two-phase live mailbox move from source_node to target_node.
func RunPodMove(ctx context.Context, deps PodMoveDeps, job directory.MigrationJob, report func(directory.MigrationProgress)) (directory.MigrationProgress, error) {
	if deps.Users == nil || deps.MoveStore == nil || deps.Bridge == nil {
		return job.Progress, errors.New("migrateops: pod move dependencies are unavailable")
	}
	opts, err := parsePodMoveOptions(job.OptionsJSON)
	if err != nil {
		return job.Progress, err
	}
	u, err := lookupMoveAccount(deps.Users, job.TargetEmail, opts.SourceNode)
	if err != nil {
		return job.Progress, err
	}
	tok, err := randomMoveToken()
	if err != nil {
		return job.Progress, err
	}
	st := &moveExecState{
		deps:   deps,
		job:    job,
		opts:   opts,
		user:   u,
		token:  tok,
		prog:   job.Progress,
		report: report,
	}
	defer st.cleanupAborted()
	return st.execute(ctx)
}

func parsePodMoveOptions(raw string) (PodMoveOptions, error) {
	var opts PodMoveOptions
	if raw == "" {
		return opts, errors.New("migrateops: missing pod move options")
	}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, fmt.Errorf("migrateops: invalid pod move options: %w", err)
	}
	if opts.SourceNode < 0 || opts.SourceNode > 255 || opts.TargetNode < 0 || opts.TargetNode > 255 {
		return opts, errors.New("migrateops: pod move node IDs must be 0..255")
	}
	if opts.SourceNode == opts.TargetNode {
		return opts, errors.New("migrateops: source and target nodes must differ")
	}
	return opts, nil
}

func lookupMoveAccount(users PodUserLookup, email string, srcNode int) (directory.UserDetail, error) {
	u, ok, err := users.GetUser(email)
	if err != nil {
		return directory.UserDetail{}, err
	}
	if !ok {
		return directory.UserDetail{}, fmt.Errorf("migrateops: user %q not found", email)
	}
	if u.Maildir == "" {
		return directory.UserDetail{}, fmt.Errorf("migrateops: user %q has no maildir", email)
	}
	if u.Homeserver != srcNode {
		return directory.UserDetail{}, fmt.Errorf("migrateops: user %q is on node %d, expected node %d", email, u.Homeserver, srcNode)
	}
	return u, nil
}

func randomMoveToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *moveExecState) setPhase(phase string) {
	s.prog.CurrentFolder = phase
	if s.report != nil {
		s.report(s.prog)
	}
}

func (s *moveExecState) cleanupAborted() {
	if s.committed {
		return
	}
	if s.locked {
		if rErr := s.deps.MoveStore.ReleaseMailboxMoveLock(s.job.TargetEmail, s.job.ID); rErr != nil {
			s.prog.CurrentFolder = "unlock_failed"
		}
	}
	if s.staged {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if aErr := s.deps.Bridge.AdminMoveAbort(ctx, s.opts.TargetNode, s.user.Maildir, s.token); aErr != nil {
			return
		}
	}
}

func (s *moveExecState) execute(ctx context.Context) (directory.MigrationProgress, error) {
	_, statErr := os.Stat(filepath.Join(s.user.Maildir, "objects.sqlite3"))
	if errors.Is(statErr, os.ErrNotExist) {
		return s.executeUnprovisioned(ctx)
	}
	if statErr != nil {
		return s.prog, statErr
	}
	if err := s.runWarmCopy(ctx); err != nil {
		return s.prog, err
	}
	res, err := s.runCutover(ctx)
	if err != nil {
		return s.prog, err
	}
	return s.finishCleanup(res), nil
}

func (s *moveExecState) executeUnprovisioned(_ context.Context) (directory.MigrationProgress, error) {
	if err := s.acquireCutoverLock(); err != nil {
		return s.prog, err
	}
	if err := s.deps.Bridge.ProvisionRemoteMailbox(s.opts.TargetNode, s.user.Maildir); err != nil {
		return s.prog, err
	}
	if err := s.deps.MoveStore.CompleteMailboxMove(s.job.TargetEmail, s.opts.SourceNode, s.opts.TargetNode, s.job.ID); err != nil {
		return s.prog, err
	}
	s.committed = true
	s.locked = false
	s.setPhase("done")
	return s.prog, nil
}

func (s *moveExecState) runWarmCopy(ctx context.Context) error {
	s.setPhase("warm_copy")
	if err := stageMailboxSnapshot(ctx, s.deps.Bridge, s.user.Maildir, s.opts.TargetNode, s.token); err != nil {
		return err
	}
	s.staged = true
	return nil
}

func (s *moveExecState) acquireCutoverLock() error {
	s.setPhase("cutover_lock")
	if err := s.deps.MoveStore.AcquireMailboxMoveLock(s.job.TargetEmail, s.job.ID, s.opts.SourceNode, s.opts.TargetNode, moveLockTTL); err != nil {
		return err
	}
	s.locked = true
	return nil
}

func (s *moveExecState) runCutover(ctx context.Context) (podbridge.MoveCommitResp, error) {
	if err := s.acquireCutoverLock(); err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	if _, err := s.deps.MoveStore.DeleteWebmailSessionsFor(s.job.TargetEmail); err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	if err := waitMoveDrain(ctx, s.deps); err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	s.setPhase("final_sync")
	if err := stageMailboxSnapshot(ctx, s.deps.Bridge, s.user.Maildir, s.opts.TargetNode, s.token); err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	s.setPhase("verify_commit")
	res, err := s.deps.Bridge.AdminMoveCommit(ctx, s.opts.TargetNode, s.user.Maildir, s.token)
	if err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	if err := s.deps.MoveStore.CompleteMailboxMove(s.job.TargetEmail, s.opts.SourceNode, s.opts.TargetNode, s.job.ID); err != nil {
		return podbridge.MoveCommitResp{}, err
	}
	s.committed = true
	s.locked = false
	s.staged = false
	return res, nil
}

func waitMoveDrain(ctx context.Context, deps PodMoveDeps) error {
	if deps.SkipDrain {
		return ctx.Err()
	}
	delay := deps.DrainDelay
	if delay <= 0 {
		delay = defaultDrainWait
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *moveExecState) finishCleanup(res podbridge.MoveCommitResp) directory.MigrationProgress {
	s.prog.TotalItems = res.Messages
	s.prog.CopiedItems = res.Messages
	s.prog.FoldersTotal = res.Folders
	s.prog.FoldersDone = res.Folders
	s.setPhase("cleanup")
	if !s.opts.KeepSource {
		if err := os.RemoveAll(s.user.Maildir); err != nil {
			s.prog.CurrentFolder = "cleanup_warn"
			return s.prog
		}
	}
	s.setPhase("done")
	return s.prog
}

func stageMailboxSnapshot(ctx context.Context, bridge PodMoveBridge, maildir string, targetNode int, token string) error {
	snapDir, err := snapshotLocalStore(maildir)
	if err != nil {
		return err
	}
	defer func() {
		if rErr := os.RemoveAll(snapDir); rErr != nil {
			return
		}
	}()
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		sErr := podbridge.StreamDirTarGz(snapDir, pw)
		if cErr := pw.CloseWithError(sErr); cErr != nil && sErr == nil {
			sErr = cErr
		}
		errCh <- sErr
	}()
	stageErr := bridge.AdminMoveStageStream(ctx, targetNode, maildir, token, pr)
	if cErr := pr.Close(); cErr != nil && stageErr == nil {
		stageErr = cErr
	}
	streamErr := <-errCh
	return errors.Join(stageErr, streamErr)
}

func snapshotLocalStore(maildir string) (string, error) {
	snapDir, err := os.MkdirTemp("", "hermex-move-snap-*")
	if err != nil {
		return "", err
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return "", errors.Join(err, os.RemoveAll(snapDir))
	}
	bErr := st.Backup(snapDir)
	cErr := st.Close()
	if err := errors.Join(bErr, cErr); err != nil {
		return "", errors.Join(err, os.RemoveAll(snapDir))
	}
	return snapDir, nil
}
