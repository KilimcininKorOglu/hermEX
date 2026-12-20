package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Server drain lifecycle states persisted on servers.drain_state.
const (
	PodDrainStateActive      = "active"
	PodDrainStateDraining    = "draining"
	PodDrainStateMaintenance = "maintenance"
)

// Terminal and active statuses recorded on cluster_pod_drains.
const (
	PodDrainStatusDraining  = "draining"
	PodDrainStatusCompleted = "completed"
	PodDrainStatusFailed    = "failed"
	PodDrainStatusCancelled = "cancelled"
	PodDrainStatusResumed   = "resumed"
)

// ErrInvalidPodDrainState indicates an unrecognized server drain_state value.
var ErrInvalidPodDrainState = errors.New("directory: invalid pod drain state")

// PodDrainRun records one controlled drain workflow execution for a backend pod.
type PodDrainRun struct {
	ID                  int64  `json:"id"`
	NodeID              int    `json:"node_id"`
	Status              string `json:"status"`
	Reason              string `json:"reason"`
	Actor               string `json:"actor"`
	EvacuateMailboxes   bool   `json:"evacuate_mailboxes"`
	IgnoreDeferredMail  bool   `json:"ignore_deferred_mail"`
	Forced              bool   `json:"forced"`
	TimeoutSeconds      int    `json:"timeout_seconds"`
	DAGSwitched         int    `json:"dag_switched"`
	MailboxesEvacuated  int    `json:"mailboxes_evacuated"`
	RemainingRelay      int    `json:"remaining_relay"`
	RemainingDeferred   int    `json:"remaining_deferred"`
	RemainingUndoSend   int    `json:"remaining_undo_send"`
	RemainingMigrations int    `json:"remaining_migrations"`
	RemainingTasks      int    `json:"remaining_tasks"`
	RemainingDAGActive  int    `json:"remaining_dag_active"`
	LastStep            string `json:"last_step"`
	ErrorMessage        string `json:"error_message"`
	StartedAt           int64  `json:"started_at"`
	FinishedAt          int64  `json:"finished_at"`
	ResumedAt           int64  `json:"resumed_at"`
}

// IsValidPodDrainState reports whether state is one of active, draining, or maintenance.
func IsValidPodDrainState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case PodDrainStateActive, PodDrainStateDraining, PodDrainStateMaintenance:
		return true
	default:
		return false
	}
}

// NormalizePodDrainState maps empty or unknown strings to active for legacy rows.
func NormalizePodDrainState(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case PodDrainStateDraining:
		return PodDrainStateDraining
	case PodDrainStateMaintenance:
		return PodDrainStateMaintenance
	default:
		return PodDrainStateActive
	}
}

func truncateDrainField(s string, maxLen int) string {
	t := strings.TrimSpace(s)
	if len(t) > maxLen {
		return t[:maxLen]
	}
	return t
}

// SetServerDrainState updates drain metadata on servers without altering topology fields.
func (d *SQLDirectory) SetServerDrainState(nodeID int, state, reason, actor string) error {
	if nodeID < 0 || nodeID > 255 {
		return fmt.Errorf("directory: invalid server node_id %d", nodeID)
	}
	norm := strings.ToLower(strings.TrimSpace(state))
	if !IsValidPodDrainState(norm) {
		return fmt.Errorf("%w: %q", ErrInvalidPodDrainState, state)
	}
	now := time.Now().Unix()
	cleanReason := truncateDrainField(reason, 255)
	cleanActor := truncateDrainField(actor, 255)
	startedAt := now
	if norm == PodDrainStateActive {
		cleanReason = ""
		cleanActor = ""
		startedAt = 0
	}
	res, err := d.db.Exec(
		`UPDATE servers
		    SET drain_state = ?,
		        drain_reason = ?,
		        drain_started_at = CASE WHEN ? = 'draining' AND drain_started_at > 0 THEN drain_started_at WHEN ? = 'maintenance' AND drain_started_at > 0 THEN drain_started_at ELSE ? END,
		        drain_updated_at = ?,
		        drain_actor = ?
		  WHERE id = ?`,
		norm, cleanReason, norm, norm, startedAt, now, cleanActor, nodeID,
	)
	if err != nil {
		return fmt.Errorf("directory: update drain state for node %d: %w", nodeID, err)
	}
	affected, rErr := res.RowsAffected()
	if rErr != nil {
		return rErr
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetServerDrainState returns the persisted drain state and reason for nodeID.
func (d *SQLDirectory) GetServerDrainState(nodeID int) (state, reason string, found bool, err error) {
	if nodeID < 0 || nodeID > 255 {
		return PodDrainStateActive, "", false, nil
	}
	err = d.db.QueryRow(`SELECT drain_state, drain_reason FROM servers WHERE id = ?`, nodeID).Scan(&state, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return PodDrainStateActive, "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return NormalizePodDrainState(state), reason, true, nil
}

// CountServersByDrainState returns how many enabled servers are draining or in maintenance.
func (d *SQLDirectory) CountServersByDrainState() (draining, maintenance int, err error) {
	rows, qErr := d.db.Query(`SELECT drain_state, COUNT(*) FROM servers WHERE enabled = 1 GROUP BY drain_state`)
	if qErr != nil {
		return 0, 0, qErr
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var st string
		var cnt int
		if sErr := rows.Scan(&st, &cnt); sErr != nil {
			return 0, 0, sErr
		}
		switch NormalizePodDrainState(st) {
		case PodDrainStateDraining:
			draining += cnt
		case PodDrainStateMaintenance:
			maintenance += cnt
		}
	}
	return draining, maintenance, rows.Err()
}

// CountPendingUndoSendsForNode returns pending or claimed Undo Send jobs targeting nodeID.
func (d *SQLDirectory) CountPendingUndoSendsForNode(nodeID int) (int, error) {
	var cnt int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM undo_send_queue WHERE node_id = ? AND status IN (?, ?)`,
		nodeID, UndoSendStatusPending, UndoSendStatusClaimed,
	).Scan(&cnt)
	return cnt, err
}

// CountActiveMigrationsForNode counts pending, running, or cutover_pending migration jobs
// touching nodeID either as a pod-move source/target or via the target user's homeserver.
func (d *SQLDirectory) CountActiveMigrationsForNode(nodeID int) (cnt int, err error) {
	rows, qErr := d.db.Query(
		`SELECT m.kind, COALESCE(m.options_json, ''), COALESCE(u.homeserver, -1)
		   FROM migration_jobs m
		   LEFT JOIN users u ON LOWER(u.username) = LOWER(m.target_email)
		  WHERE m.status IN (?, ?, ?)`,
		MigrationStatusPending, MigrationStatusRunning, MigrationStatusCutoverPending,
	)
	if qErr != nil {
		return 0, qErr
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var kind, optsJSON string
		var userHS int
		if sErr := rows.Scan(&kind, &optsJSON, &userHS); sErr != nil {
			return 0, sErr
		}
		if migrationTouchesNode(kind, optsJSON, userHS, nodeID) {
			cnt++
		}
	}
	return cnt, rows.Err()
}

func migrationTouchesNode(kind, optsJSON string, userHS, nodeID int) bool {
	if kind == MigrationKindPodMove && strings.TrimSpace(optsJSON) != "" {
		var opts struct {
			SourceNode int `json:"source_node"`
			TargetNode int `json:"target_node"`
		}
		if err := json.Unmarshal([]byte(optsJSON), &opts); err == nil {
			return opts.SourceNode == nodeID || opts.TargetNode == nodeID
		}
	}
	return userHS == nodeID
}

// CountPendingAdminTasks returns the count of pending or running background admin_tasks.
func (d *SQLDirectory) CountPendingAdminTasks() (int, error) {
	var cnt int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM admin_tasks WHERE status IN (?, ?)`,
		TaskPending, TaskRunning,
	).Scan(&cnt)
	return cnt, err
}

const podDrainSelectCols = `id, node_id, status, reason, actor, evacuate_mailboxes, ignore_deferred_mail, forced, timeout_seconds, dag_switched, mailboxes_evacuated, remaining_relay, remaining_deferred, remaining_undo_send, remaining_migrations, remaining_tasks, remaining_dag_active, last_step, error_message, started_at, finished_at, resumed_at`

func scanPodDrainRun(scan func(dest ...any) error) (PodDrainRun, error) {
	var r PodDrainRun
	var evacInt, ignInt, forceInt int
	err := scan(
		&r.ID, &r.NodeID, &r.Status, &r.Reason, &r.Actor,
		&evacInt, &ignInt, &forceInt, &r.TimeoutSeconds,
		&r.DAGSwitched, &r.MailboxesEvacuated,
		&r.RemainingRelay, &r.RemainingDeferred, &r.RemainingUndoSend,
		&r.RemainingMigrations, &r.RemainingTasks, &r.RemainingDAGActive,
		&r.LastStep, &r.ErrorMessage, &r.StartedAt, &r.FinishedAt, &r.ResumedAt,
	)
	if err != nil {
		return PodDrainRun{}, err
	}
	r.EvacuateMailboxes = evacInt != 0
	r.IgnoreDeferredMail = ignInt != 0
	r.Forced = forceInt != 0
	return r, nil
}

// CreatePodDrainRun inserts a new cluster_pod_drains row and returns its ID.
func (d *SQLDirectory) CreatePodDrainRun(run PodDrainRun) (int64, error) {
	if run.NodeID < 0 || run.NodeID > 255 {
		return 0, fmt.Errorf("directory: invalid drain node_id %d", run.NodeID)
	}
	if run.StartedAt == 0 {
		run.StartedAt = time.Now().Unix()
	}
	if strings.TrimSpace(run.Status) == "" {
		run.Status = PodDrainStatusDraining
	}
	if strings.TrimSpace(run.LastStep) == "" {
		run.LastStep = "init"
	}
	res, err := d.db.Exec(
		`INSERT INTO cluster_pod_drains (
			node_id, status, reason, actor, evacuate_mailboxes, ignore_deferred_mail, forced,
			timeout_seconds, dag_switched, mailboxes_evacuated,
			remaining_relay, remaining_deferred, remaining_undo_send, remaining_migrations,
			remaining_tasks, remaining_dag_active, last_step, error_message, started_at, finished_at, resumed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.NodeID, truncateDrainField(run.Status, 16), truncateDrainField(run.Reason, 255), truncateDrainField(run.Actor, 255),
		boolToInt(run.EvacuateMailboxes), boolToInt(run.IgnoreDeferredMail), boolToInt(run.Forced),
		run.TimeoutSeconds, run.DAGSwitched, run.MailboxesEvacuated,
		run.RemainingRelay, run.RemainingDeferred, run.RemainingUndoSend, run.RemainingMigrations,
		run.RemainingTasks, run.RemainingDAGActive,
		truncateDrainField(run.LastStep, 64), truncateDrainField(run.ErrorMessage, 512),
		run.StartedAt, run.FinishedAt, run.ResumedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdatePodDrainRun persists updated progress counters and status for a drain run.
func (d *SQLDirectory) UpdatePodDrainRun(run PodDrainRun) error {
	if run.ID <= 0 {
		return errors.New("directory: pod drain run id must be positive")
	}
	_, err := d.db.Exec(
		`UPDATE cluster_pod_drains
		    SET status = ?, dag_switched = ?, mailboxes_evacuated = ?,
		        remaining_relay = ?, remaining_deferred = ?, remaining_undo_send = ?,
		        remaining_migrations = ?, remaining_tasks = ?, remaining_dag_active = ?,
		        last_step = ?, error_message = ?, finished_at = ?, resumed_at = ?
		  WHERE id = ?`,
		truncateDrainField(run.Status, 16), run.DAGSwitched, run.MailboxesEvacuated,
		run.RemainingRelay, run.RemainingDeferred, run.RemainingUndoSend,
		run.RemainingMigrations, run.RemainingTasks, run.RemainingDAGActive,
		truncateDrainField(run.LastStep, 64), truncateDrainField(run.ErrorMessage, 512),
		run.FinishedAt, run.ResumedAt, run.ID,
	)
	return err
}

// GetPodDrainRun fetches one drain run by ID.
func (d *SQLDirectory) GetPodDrainRun(id int64) (PodDrainRun, bool, error) {
	if id <= 0 {
		return PodDrainRun{}, false, nil
	}
	r, err := scanPodDrainRun(d.db.QueryRow(`SELECT `+podDrainSelectCols+` FROM cluster_pod_drains WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return PodDrainRun{}, false, nil
	}
	if err != nil {
		return PodDrainRun{}, false, err
	}
	return r, true, nil
}

// ListPodDrainRuns returns recent drain executions, optionally filtered by nodeID.
func (d *SQLDirectory) ListPodDrainRuns(nodeID *int, limit int) (out []PodDrainRun, err error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows *sql.Rows
	if nodeID != nil {
		rows, err = d.db.Query(
			`SELECT `+podDrainSelectCols+` FROM cluster_pod_drains WHERE node_id = ? ORDER BY id DESC LIMIT ?`,
			*nodeID, limit,
		)
	} else {
		rows, err = d.db.Query(
			`SELECT `+podDrainSelectCols+` FROM cluster_pod_drains ORDER BY id DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		r, sErr := scanPodDrainRun(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkPodDrainRunsResumed stamps resumed_at on open draining/completed runs for nodeID.
func (d *SQLDirectory) MarkPodDrainRunsResumed(nodeID int, resumedAt int64) error {
	if resumedAt <= 0 {
		resumedAt = time.Now().Unix()
	}
	_, err := d.db.Exec(
		`UPDATE cluster_pod_drains
		    SET status = ?, resumed_at = ?
		  WHERE node_id = ? AND status IN (?, ?)`,
		PodDrainStatusResumed, resumedAt, nodeID, PodDrainStatusDraining, PodDrainStatusCompleted,
	)
	return err
}
