package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type sqliteMaintRunReq struct {
	TargetEmail       string `json:"target_email"`
	WALCheckpointMode string `json:"wal_checkpoint_mode"`
	AutoRepair        *bool  `json:"auto_repair"`
	AutoRebuildFTS    *bool  `json:"auto_rebuild_fts"`
	FTSOptimize       *bool  `json:"fts_optimize"`
	CheckContentFiles *bool  `json:"check_content_files"`
}

type sqliteMaintRunView struct {
	directory.SQLiteMaintenanceRun
	FinishedLabel string
}

func (s *Server) handleGetSQLiteMaintSettings(w http.ResponseWriter, _ *http.Request) {
	cfg, _, err := s.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		s.fail(w, "could not read sqlite maintenance settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetSQLiteMaintSettings(w http.ResponseWriter, r *http.Request) {
	var in directory.SQLiteMaintenanceSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	norm, err := directory.NormalizeAndValidateSQLiteMaintenanceSettings(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetSQLiteMaintenanceSettings(norm); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, _, err := s.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		s.fail(w, "could not reload sqlite maintenance settings", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "sqlite_maintenance_settings_updated", logging.Fields{
		"enabled": saved.Enabled, "interval_minutes": saved.IntervalMinutes, "wal_mode": saved.WALCheckpointMode,
	})
	writeJSON(w, saved)
}

func (s *Server) handleRunSQLiteMaintenance(w http.ResponseWriter, r *http.Request) {
	var in sqliteMaintRunReq
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	opts, err := s.effectiveSQLiteMaintOpts(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	runs, err := s.RunSQLiteMaintenance(r.Context(), directory.SQLiteMaintTriggerManual, claimsOf(r).Login, in.TargetEmail, opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "sqlite_maintenance_run", logging.Fields{
		"target": strings.ToLower(strings.TrimSpace(in.TargetEmail)), "pods": len(runs),
	})
	writeJSON(w, map[string]any{"runs": runs})
}

func (s *Server) handleListSQLiteMaintRuns(w http.ResponseWriter, r *http.Request) {
	flt, err := parseSQLiteMaintRunFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	runs, err := s.dir.ListSQLiteMaintenanceRuns(flt)
	if err != nil {
		s.fail(w, "could not list sqlite maintenance runs", err, http.StatusInternalServerError)
		return
	}
	if runs == nil {
		runs = []directory.SQLiteMaintenanceRun{}
	}
	writeJSON(w, map[string]any{"runs": runs})
}

func parseSQLiteMaintRunFilter(r *http.Request) (directory.SQLiteMaintenanceRunFilter, error) {
	var flt directory.SQLiteMaintenanceRunFilter
	q := r.URL.Query()
	nodeID, err := parseOptionalNodeID(q.Get("node_id"))
	if err != nil {
		return flt, err
	}
	flt.NodeID = nodeID
	st, err := parseOptionalMaintStatus(q.Get("status"))
	if err != nil {
		return flt, err
	}
	flt.Status = st
	lim, err := parseOptionalMaintLimit(q.Get("limit"))
	if err != nil {
		return flt, err
	}
	flt.Limit = lim
	return flt, nil
}

func parseOptionalNodeID(raw string) (*int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	nid, err := strconv.Atoi(s)
	if err != nil || nid < 0 {
		return nil, errors.New("invalid node_id")
	}
	return &nid, nil
}

func parseOptionalMaintStatus(raw string) (string, error) {
	st := strings.ToLower(strings.TrimSpace(raw))
	if st == "" {
		return "", nil
	}
	if st != directory.SQLiteMaintStatusOK && st != directory.SQLiteMaintStatusFindings && st != directory.SQLiteMaintStatusError {
		return "", errors.New("invalid status")
	}
	return st, nil
}

func parseOptionalMaintLimit(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	lim, err := strconv.Atoi(s)
	if err != nil || lim <= 0 || lim > 500 {
		return 0, errors.New("invalid limit")
	}
	return lim, nil
}

func (s *Server) handleGetSQLiteMaintRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	run, found, err := s.dir.GetSQLiteMaintenanceRun(id)
	if err != nil {
		s.fail(w, "could not read sqlite maintenance run", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleDeleteSQLiteMaintRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid run id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteSQLiteMaintenanceRun(id)
	if err != nil {
		s.fail(w, "could not delete sqlite maintenance run", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "sqlite_maintenance_run_deleted", logging.Fields{"run_id": id})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) effectiveSQLiteMaintOpts(in sqliteMaintRunReq) (objectstore.SQLiteMaintenanceOptions, error) {
	base, _, err := s.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		return objectstore.SQLiteMaintenanceOptions{}, err
	}
	opts := SQLiteMaintOptsFromSettings(base)
	if mode := strings.ToLower(strings.TrimSpace(in.WALCheckpointMode)); mode != "" {
		if !directory.ValidSQLiteWALMode(mode) {
			return objectstore.SQLiteMaintenanceOptions{}, fmt.Errorf("%w: wal_checkpoint_mode must be off, passive, or truncate", directory.ErrInvalidSQLiteMaintenanceSettings)
		}
		opts.WALCheckpointMode = mode
	}
	applyOptBool(&opts.AutoRepair, in.AutoRepair)
	applyOptBool(&opts.AutoRebuildFTS, in.AutoRebuildFTS)
	applyOptBool(&opts.FTSOptimize, in.FTSOptimize)
	applyOptBool(&opts.CheckContent, in.CheckContentFiles)
	return opts, nil
}

func applyOptBool(dst *bool, src *bool) {
	if src != nil {
		*dst = *src
	}
}

// SQLiteMaintOptsFromSettings converts stored directory settings into objectstore maintenance options.
func SQLiteMaintOptsFromSettings(s directory.SQLiteMaintenanceSettings) objectstore.SQLiteMaintenanceOptions {
	mode := strings.ToLower(strings.TrimSpace(s.WALCheckpointMode))
	if !directory.ValidSQLiteWALMode(mode) {
		mode = objectstore.WALCheckpointPassive
	}
	return objectstore.SQLiteMaintenanceOptions{
		CheckFTS:          true,
		CheckContent:      s.CheckContentFiles,
		WALCheckpointMode: mode,
		AutoRepair:        s.AutoRepair,
		AutoRebuildFTS:    s.AutoRebuildFTS,
		FTSOptimize:       s.FTSOptimize,
	}
}

// RunLocalSQLiteMaintenance runs maintenance on this pod's local-node mailboxes and records one run row.
func (s *Server) RunLocalSQLiteMaintenance(ctx context.Context, trigger, actor string, opts objectstore.SQLiteMaintenanceOptions) (directory.SQLiteMaintenanceRun, error) {
	startedAt := time.Now().UnixMilli()
	dirs, err := s.localSQLiteMaintMaildirs()
	if err != nil {
		return s.persistSQLiteMaintError(s.nodeID, trigger, actor, "", err, startedAt)
	}
	sum := podbridge.RunSQLiteMaintenanceDirs(ctx, s.nodeID, dirs, opts)
	return s.persistSQLiteMaintSummary(sum, trigger, actor, "", startedAt)
}

// RunSQLiteMaintenance executes a manual maintenance pass against one mailbox or all enabled cluster pods.
func (s *Server) RunSQLiteMaintenance(ctx context.Context, trigger, actor, targetEmail string, opts objectstore.SQLiteMaintenanceOptions) ([]directory.SQLiteMaintenanceRun, error) {
	target := strings.ToLower(strings.TrimSpace(targetEmail))
	if target != "" {
		run, err := s.runSQLiteMaintForUser(ctx, trigger, actor, target, opts)
		if err != nil {
			return nil, err
		}
		return []directory.SQLiteMaintenanceRun{run}, nil
	}
	if s.bridge == nil || s.bridge.Router() == nil {
		run, err := s.RunLocalSQLiteMaintenance(ctx, trigger, actor, opts)
		if err != nil {
			return nil, err
		}
		return []directory.SQLiteMaintenanceRun{run}, nil
	}
	return s.runSQLiteMaintAllPods(ctx, trigger, actor, opts)
}

func (s *Server) runSQLiteMaintForUser(ctx context.Context, trigger, actor, email string, opts objectstore.SQLiteMaintenanceOptions) (directory.SQLiteMaintenanceRun, error) {
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		return directory.SQLiteMaintenanceRun{}, err
	}
	if !found {
		return directory.SQLiteMaintenanceRun{}, fmt.Errorf("mailbox %q not found", email)
	}
	startedAt := time.Now().UnixMilli()
	if nodeID, remote := s.remoteUserNode(email); remote {
		return s.runSQLiteMaintRemote(ctx, nodeID, u.Maildir, trigger, actor, email, opts, startedAt)
	}
	sum := podbridge.RunSQLiteMaintenanceDirs(ctx, s.nodeID, []string{u.Maildir}, opts)
	return s.persistSQLiteMaintSummary(sum, trigger, actor, email, startedAt)
}

func (s *Server) runSQLiteMaintAllPods(ctx context.Context, trigger, actor string, opts objectstore.SQLiteMaintenanceOptions) ([]directory.SQLiteMaintenanceRun, error) {
	runs := []directory.SQLiteMaintenanceRun{}
	for _, srv := range s.bridge.Router().EnabledServers() {
		startedAt := time.Now().UnixMilli()
		var run directory.SQLiteMaintenanceRun
		var err error
		if s.bridge.IsLocalNode(srv.ID) {
			run, err = s.RunLocalSQLiteMaintenance(ctx, trigger, actor, opts)
		} else {
			run, err = s.runSQLiteMaintRemote(ctx, srv.ID, "", trigger, actor, "", opts, startedAt)
		}
		if err != nil {
			return runs, err
		}
		runs = append(runs, run)
	}
	return runs, nil
}

func (s *Server) runSQLiteMaintRemote(ctx context.Context, nodeID int, maildir, trigger, actor, target string, opts objectstore.SQLiteMaintenanceOptions, startedAt int64) (directory.SQLiteMaintenanceRun, error) {
	req := podbridge.AdminOpsReq{
		Op:      "sqlite_maintenance",
		Maildir: maildir,
		SQLiteMaint: &podbridge.SQLiteMaintParams{
			CheckFTS:          opts.CheckFTS,
			CheckContent:      opts.CheckContent,
			WALCheckpointMode: opts.WALCheckpointMode,
			AutoRepair:        opts.AutoRepair,
			AutoRebuildFTS:    opts.AutoRebuildFTS,
			FTSOptimize:       opts.FTSOptimize,
		},
	}
	resp, err := s.bridge.AdminOps(ctx, nodeID, req)
	if err != nil {
		return s.persistSQLiteMaintError(nodeID, trigger, actor, target, err, startedAt)
	}
	if resp.SQLiteMaint == nil {
		return s.persistSQLiteMaintError(nodeID, trigger, actor, target, errors.New("remote pod returned empty sqlite maintenance summary"), startedAt)
	}
	sum := *resp.SQLiteMaint
	sum.NodeID = nodeID
	return s.persistSQLiteMaintSummary(sum, trigger, actor, target, startedAt)
}

func (s *Server) localSQLiteMaintMaildirs() ([]string, error) {
	if scoped, ok := s.dir.(nodeMaildirLister); ok {
		return scoped.MaildirsByHomeserver(s.nodeID)
	}
	return s.dir.Maildirs()
}

func (s *Server) persistSQLiteMaintSummary(sum podbridge.SQLiteMaintSummary, trigger, actor, target string, startedAt int64) (directory.SQLiteMaintenanceRun, error) {
	findings := sum.Findings
	if findings == nil {
		findings = []podbridge.SQLiteMaintFinding{}
	}
	raw, err := json.Marshal(findings)
	if err != nil {
		raw = []byte("[]")
	}
	status := directory.SQLiteMaintStatusOK
	if len(sum.Errors) > 0 {
		status = directory.SQLiteMaintStatusError
	} else if sum.MailboxesWithIssues > 0 {
		status = directory.SQLiteMaintStatusFindings
	}
	run := directory.SQLiteMaintenanceRun{
		NodeID:              sum.NodeID,
		TriggerKind:         trigger,
		Status:              status,
		TargetEmail:         target,
		MailboxesChecked:    sum.MailboxesChecked,
		MailboxesHealthy:    sum.MailboxesHealthy,
		MailboxesWithIssues: sum.MailboxesWithIssues,
		MailboxesBusy:       sum.MailboxesBusy,
		MailboxesRepaired:   sum.MailboxesRepaired,
		FTSChecked:          sum.FTSChecked,
		FTSCorrupt:          sum.FTSCorrupt,
		FTSRebuilt:          sum.FTSRebuilt,
		WALCheckpoints:      sum.WALCheckpoints,
		WALBytesBefore:      sum.WALBytesBefore,
		WALBytesAfter:       sum.WALBytesAfter,
		FindingsJSON:        string(raw),
		ErrorMessage:        strings.Join(sum.Errors, "; "),
		Actor:               actor,
		StartedAt:           startedAt,
		FinishedAt:          time.Now().UnixMilli(),
	}
	id, cErr := s.dir.CreateSQLiteMaintenanceRun(run)
	if cErr != nil {
		return run, cErr
	}
	run.ID = id
	return run, nil
}

func (s *Server) persistSQLiteMaintError(nodeID int, trigger, actor, target string, cause error, startedAt int64) (directory.SQLiteMaintenanceRun, error) {
	run := directory.SQLiteMaintenanceRun{
		NodeID:       nodeID,
		TriggerKind:  trigger,
		Status:       directory.SQLiteMaintStatusError,
		TargetEmail:  target,
		FindingsJSON: "[]",
		ErrorMessage: cause.Error(),
		Actor:        actor,
		StartedAt:    startedAt,
		FinishedAt:   time.Now().UnixMilli(),
	}
	id, cErr := s.dir.CreateSQLiteMaintenanceRun(run)
	if cErr != nil {
		return run, errors.Join(cause, cErr)
	}
	run.ID = id
	return run, nil
}

func (s *Server) handleUISaveSQLiteMaintSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	cfg, err := parseSQLiteMaintSettingsForm(r)
	if err != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, errorNotice("sqliteMaint.invalidSettings")))
		return
	}
	if err := s.dir.SetSQLiteMaintenanceSettings(cfg); err != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, s.failNotice("sqliteMaint.saveFailed", err)))
		return
	}
	s.auditAction(r, "sqlite_maintenance_settings_updated", logging.Fields{
		"enabled": cfg.Enabled, "interval_minutes": cfg.IntervalMinutes, "wal_mode": cfg.WALCheckpointMode,
	})
	s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, okNotice("sqliteMaint.saved")))
}

func parseSQLiteMaintSettingsForm(r *http.Request) (directory.SQLiteMaintenanceSettings, error) {
	if err := r.ParseForm(); err != nil {
		return directory.SQLiteMaintenanceSettings{}, err
	}
	interval, err := strconv.Atoi(strings.TrimSpace(r.FormValue("interval_minutes")))
	if err != nil {
		return directory.SQLiteMaintenanceSettings{}, err
	}
	retention, err := strconv.Atoi(strings.TrimSpace(r.FormValue("retention_days")))
	if err != nil {
		return directory.SQLiteMaintenanceSettings{}, err
	}
	return directory.NormalizeAndValidateSQLiteMaintenanceSettings(directory.SQLiteMaintenanceSettings{
		Enabled:           r.FormValue("enabled") == "1",
		IntervalMinutes:   interval,
		WALCheckpointMode: r.FormValue("wal_checkpoint_mode"),
		AutoRepair:        r.FormValue("auto_repair") == "1",
		AutoRebuildFTS:    r.FormValue("auto_rebuild_fts") == "1",
		FTSOptimize:       r.FormValue("fts_optimize") == "1",
		CheckContentFiles: r.FormValue("check_content_files") == "1",
		RetentionDays:     retention,
	})
}

func (s *Server) handleUIRunSQLiteMaintenance(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, errorNotice("sqliteMaint.runFailed")))
		return
	}
	target := strings.TrimSpace(r.FormValue("target_email"))
	opts, err := s.effectiveSQLiteMaintOpts(sqliteMaintRunReq{TargetEmail: target})
	if err != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, s.failNotice("sqliteMaint.runFailed", err)))
		return
	}
	runs, rErr := s.RunSQLiteMaintenance(r.Context(), directory.SQLiteMaintTriggerManual, cl.Login, target, opts)
	if rErr != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, s.failNotice("sqliteMaint.runFailed", rErr)))
		return
	}
	issues := countSQLiteMaintIssues(runs)
	notice := okNotice(msg("sqliteMaint.runOK", strconv.Itoa(len(runs))))
	if issues > 0 {
		notice = errorNotice(msg("sqliteMaint.runFindings", strconv.Itoa(issues)))
	}
	s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, notice))
}

func countSQLiteMaintIssues(runs []directory.SQLiteMaintenanceRun) int {
	total := 0
	for _, r := range runs {
		if r.Status == directory.SQLiteMaintStatusError && r.MailboxesWithIssues == 0 {
			total++
		}
		total += r.MailboxesWithIssues
	}
	return total
}

func (s *Server) handleUIDeleteSQLiteMaintRun(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, errorNotice("sqliteMaint.runNotFound")))
		return
	}
	deleted, dErr := s.dir.DeleteSQLiteMaintenanceRun(id)
	if dErr != nil {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, s.failNotice("sqliteMaint.runDeleteFailed", dErr)))
		return
	}
	if !deleted {
		s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, errorNotice("sqliteMaint.runNotFound")))
		return
	}
	s.render(w, r, "sqlite-maint-panel", s.sqliteMaintenancePanelData(r, cl.UserID, okNotice("sqliteMaint.runDeleted")))
}

func (s *Server) sqliteMaintenancePanelData(r *http.Request, userID int64, notice panelNotice) map[string]any {
	cfg, _, err := s.dir.GetSQLiteMaintenanceSettings()
	if err != nil {
		cfg = directory.DefaultSQLiteMaintenanceSettings()
	}
	data := map[string]any{
		"CSRF":          csrfCookieValue(r),
		"IsSystemAdmin": s.isSystemAdmin(userID),
		"MaintSettings": cfg,
		"Notice":        notice,
		"MaintRuns":     []sqliteMaintRunView{},
	}
	runs, rErr := s.dir.ListSQLiteMaintenanceRuns(directory.SQLiteMaintenanceRunFilter{Limit: 25})
	if rErr != nil {
		data["MaintErr"] = "sqliteMaint.runFailed"
		return data
	}
	views := make([]sqliteMaintRunView, 0, len(runs))
	for _, run := range runs {
		views = append(views, sqliteMaintRunView{
			SQLiteMaintenanceRun: run,
			FinishedLabel:        time.UnixMilli(run.FinishedAt).UTC().Format("2006-01-02 15:04:05 UTC"),
		})
	}
	data["MaintRuns"] = views
	return data
}
