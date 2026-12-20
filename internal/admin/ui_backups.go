package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/backup"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type backupRunRow struct {
	directory.BackupRun
	StartedWhen stamp
}

type backupPolicyRow struct {
	directory.BackupPolicy
	TargetName    string
	NextWhen      stamp
	DrillLastWhen stamp
}

type backupDrillRow struct {
	directory.BackupRestoreDrill
	StartedWhen stamp
}

type backupItemRestoreRow struct {
	directory.BackupItemRestore
	CreatedWhen stamp
}

type backupExploreView struct {
	RunID        int64
	Mailbox      string
	FolderID     int64
	Kind         string
	Query        string
	Mailboxes    []backup.BackupMailboxEntry
	Folders      []objectstore.BackupFolderEntry
	Items        []objectstore.BackupItemSummary
	ExploreError string
}

func (s *Server) registerBackupUIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/ui/backups", s.handleUIBackups)
	mux.HandleFunc("GET /admin/ui/backups/panel", s.handleUIBackupsPanel)
	mux.HandleFunc("POST /admin/ui/backups/targets", s.handleUICreateBackupTarget)
	mux.HandleFunc("POST /admin/ui/backups/targets/test", s.handleUITestBackupTarget)
	mux.HandleFunc("POST /admin/ui/backups/targets/delete", s.handleUIDeleteBackupTarget)
	mux.HandleFunc("POST /admin/ui/backups/policies", s.handleUICreateBackupPolicy)
	mux.HandleFunc("POST /admin/ui/backups/policies/toggle", s.handleUIToggleBackupPolicy)
	mux.HandleFunc("POST /admin/ui/backups/policies/run", s.handleUIRunBackupPolicy)
	mux.HandleFunc("POST /admin/ui/backups/policies/delete", s.handleUIDeleteBackupPolicy)
	mux.HandleFunc("POST /admin/ui/backups/runs/verify", s.handleUIVerifyBackupRun)
	mux.HandleFunc("POST /admin/ui/backups/runs/drill", s.handleUIRunBackupDrill)
	mux.HandleFunc("GET /admin/ui/backups/explore", s.handleUIExploreBackup)
	mux.HandleFunc("POST /admin/ui/backups/restore-items", s.handleUIRestoreBackupItems)
}

func (s *Server) handleUIBackups(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadBackups, w, r)
	if !ok {
		return
	}
	s.render(w, r, "backups.html", s.backupsPageData(r, cl, panelNotice{}, ""))
}

func (s *Server) handleUIBackupsPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadBackups, w, r)
	if !ok {
		return
	}
	s.render(w, r, "backups-panel", s.backupsPageData(r, cl, panelNotice{}, ""))
}

func (s *Server) backupsPageData(r *http.Request, cl claims, notice panelNotice, errDetail string) map[string]any {
	clk := requestClock(r)
	data := map[string]any{
		"Nav":            "backups",
		"CSRF":           csrfCookieValue(r),
		"Clock":          clk,
		"CanWrite":       s.canOperateBackups(cl.UserID),
		"Notice":         notice,
		"ErrorDetail":    errDetail,
		"TargetKinds":    []string{"s3", "sftp", "local"},
		"SSEModes":       []string{"", "AES256", "aws:kms"},
		"Scopes":         []string{"full", "db", "mail"},
		"Compressions":   []string{"zstd", "gzip"},
		"Presets":        []string{"daily", "hourly", "weekly", "custom"},
		"RetentionModes": []string{"count_days", "gfs"},
		"DrillModes":     []string{"disabled", "after_backup", "weekly", "monthly"},
		"DestModes":      []string{"recovery_folder", "original_folder"},
		"ItemKinds":      []string{"", "mail", "calendar", "contacts", "tasks", "notes"},
		"Targets":        []directory.BackupTarget{},
		"Policies":       []backupPolicyRow{},
		"Runs":           []backupRunRow{},
		"Drills":         []backupDrillRow{},
		"ItemRestores":   []backupItemRestoreRow{},
		"Explore":        backupExploreView{},
	}
	s.fillBackupsPageData(clk, data)
	return data
}

func (s *Server) fillBackupsPageData(clk clock, data map[string]any) {
	targets, tErr := s.dir.ListBackupTargets()
	data["TargetsError"] = s.listFailure("what.backupTargets", tErr)
	targetNames := map[int64]string{}
	if tErr == nil {
		for i := range targets {
			targets[i] = redactBackupTarget(targets[i])
			targetNames[targets[i].ID] = targets[i].Name
		}
		data["Targets"] = targets
	}
	policies, pErr := s.dir.ListBackupPolicies()
	data["PoliciesError"] = s.listFailure("what.backupPolicies", pErr)
	if pErr == nil {
		data["Policies"] = wrapBackupPolicyRows(policies, targetNames, clk)
	}
	runs, rErr := s.dir.ListBackupRuns(directory.BackupRunFilter{Limit: 50})
	data["RunsError"] = s.listFailure("what.backupRuns", rErr)
	if rErr == nil {
		data["Runs"] = wrapBackupRunRows(runs, clk)
	}
	s.fillDrillsAndRestoresData(clk, data)
}

func (s *Server) fillDrillsAndRestoresData(clk clock, data map[string]any) {
	drills, dErr := s.dir.ListBackupRestoreDrills(directory.BackupDrillFilter{Limit: 30})
	data["DrillsError"] = s.listFailure("what.backupDrills", dErr)
	if dErr == nil {
		data["Drills"] = wrapBackupDrillRows(drills, clk)
	}
	restores, irErr := s.dir.ListBackupItemRestores(directory.BackupItemRestoreFilter{Limit: 30})
	data["RestoresError"] = s.listFailure("what.backupRestores", irErr)
	if irErr == nil {
		data["ItemRestores"] = wrapBackupItemRestoreRows(restores, clk)
	}
}

func wrapBackupPolicyRows(policies []directory.BackupPolicy, names map[int64]string, clk clock) []backupPolicyRow {
	rows := make([]backupPolicyRow, 0, len(policies))
	for _, p := range policies {
		rows = append(rows, backupPolicyRow{
			BackupPolicy:  p,
			TargetName:    names[p.TargetID],
			NextWhen:      clk.unix(p.NextRunAt),
			DrillLastWhen: clk.unix(p.DrillLastRunAt),
		})
	}
	return rows
}

func wrapBackupDrillRows(drills []directory.BackupRestoreDrill, clk clock) []backupDrillRow {
	rows := make([]backupDrillRow, 0, len(drills))
	for _, dr := range drills {
		rows = append(rows, backupDrillRow{
			BackupRestoreDrill: dr,
			StartedWhen:        clk.unix(dr.StartedAt),
		})
	}
	return rows
}

func wrapBackupItemRestoreRows(restores []directory.BackupItemRestore, clk clock) []backupItemRestoreRow {
	rows := make([]backupItemRestoreRow, 0, len(restores))
	for _, rec := range restores {
		rows = append(rows, backupItemRestoreRow{
			BackupItemRestore: rec,
			CreatedWhen:       clk.unix(rec.CreatedAt),
		})
	}
	return rows
}

func wrapBackupRunRows(runs []directory.BackupRun, clk clock) []backupRunRow {
	rows := make([]backupRunRow, 0, len(runs))
	for _, run := range runs {
		rows = append(rows, backupRunRow{
			BackupRun:   run,
			StartedWhen: clk.unix(run.StartedAt),
		})
	}
	return rows
}

func (s *Server) renderBackupsNotice(w http.ResponseWriter, r *http.Request, cl claims, notice panelNotice, errDetail string) {
	s.render(w, r, "backups-panel", s.backupsPageData(r, cl, notice, errDetail))
}

func (s *Server) handleUICreateBackupTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	t := buildBackupTargetFromForm(r)
	if err := validateBackupTarget(t); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.invalidTarget"), err.Error())
		return
	}
	if _, err := s.dir.CreateBackupTarget(t); err != nil {
		s.renderBackupsNotice(w, r, cl, s.failNotice("backups.targetSaveFailed", err), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.targetSaved"), "")
}

func buildBackupTargetFromForm(r *http.Request) directory.BackupTarget {
	port, pErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("sftp_port")))
	if pErr != nil || port <= 0 {
		port = 22
	}
	return directory.BackupTarget{
		Name:              strings.TrimSpace(r.PostFormValue("name")),
		Kind:              strings.ToLower(strings.TrimSpace(r.PostFormValue("kind"))),
		Enabled:           r.PostFormValue("enabled") != "",
		S3Endpoint:        strings.TrimSpace(r.PostFormValue("s3_endpoint")),
		S3Region:          strings.TrimSpace(r.PostFormValue("s3_region")),
		S3Bucket:          strings.TrimSpace(r.PostFormValue("s3_bucket")),
		S3Prefix:          strings.TrimSpace(r.PostFormValue("s3_prefix")),
		S3AccessKey:       r.PostFormValue("s3_access_key"),
		S3SecretKey:       r.PostFormValue("s3_secret_key"),
		S3PathStyle:       r.PostFormValue("s3_path_style") != "",
		S3SSE:             strings.TrimSpace(r.PostFormValue("s3_sse")),
		S3KMSKeyID:        strings.TrimSpace(r.PostFormValue("s3_kms_key_id")),
		SFTPHost:          strings.TrimSpace(r.PostFormValue("sftp_host")),
		SFTPPort:          port,
		SFTPUser:          strings.TrimSpace(r.PostFormValue("sftp_user")),
		SFTPPath:          strings.TrimSpace(r.PostFormValue("sftp_path")),
		SFTPHostKey:       strings.TrimSpace(r.PostFormValue("sftp_host_key")),
		SFTPPrivateKey:    r.PostFormValue("sftp_private_key"),
		SFTPPassword:      r.PostFormValue("sftp_password"),
		LocalPath:         strings.TrimSpace(r.PostFormValue("local_path")),
		AllowInternal:     r.PostFormValue("allow_internal") != "",
		EncryptEnabled:    r.PostFormValue("encrypt_enabled") != "",
		EncryptPassphrase: r.PostFormValue("encrypt_passphrase"),
	}
}

func (s *Server) handleUITestBackupTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.targetNotFound"), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).TestTarget(ctx, id, time.Now().UTC()); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.targetTestFailed"), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.targetTestOK"), "")
}

func (s *Server) handleUIDeleteBackupTarget(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.targetNotFound"), "")
		return
	}
	deleted, err := s.dir.DeleteBackupTarget(id)
	if err != nil || !deleted {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.deleteFailed"), msg)
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.targetDeleted"), "")
}

func (s *Server) handleUICreateBackupPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	pol := buildBackupPolicyFromForm(r)
	if err := validateBackupPolicy(&pol); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.invalidPolicy"), err.Error())
		return
	}
	if _, err := s.dir.CreateBackupPolicy(pol); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policySaveFailed"), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.policySaved"), "")
}

func buildBackupPolicyFromForm(r *http.Request) directory.BackupPolicy {
	pol := defaultBackupPolicy()
	pol.Name = strings.TrimSpace(r.PostFormValue("name"))
	if tid, err := parsePositiveID(r.PostFormValue("target_id")); err == nil {
		pol.TargetID = tid
	}
	if v := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope"))); v != "" {
		pol.Scope = v
	}
	pol.IncludeLogs = r.PostFormValue("include_logs") != ""
	if v := strings.ToLower(strings.TrimSpace(r.PostFormValue("compression"))); v != "" {
		pol.Compression = v
	}
	if v := strings.ToLower(strings.TrimSpace(r.PostFormValue("schedule_preset"))); v != "" {
		pol.SchedulePreset = v
	}
	pol.CronExpr = strings.TrimSpace(r.PostFormValue("cron_expr"))
	if v := strings.TrimSpace(r.PostFormValue("timezone")); v != "" {
		pol.Timezone = v
	}
	if v := strings.ToLower(strings.TrimSpace(r.PostFormValue("retention_mode"))); v != "" {
		pol.RetentionMode = v
	}
	if v := strings.ToLower(strings.TrimSpace(r.PostFormValue("drill_mode"))); v != "" {
		pol.DrillMode = v
	}
	parsePolicyIntFields(r, &pol)
	pol.Enabled = r.PostFormValue("enabled") != ""
	return pol
}

func parsePolicyIntFields(r *http.Request, pol *directory.BackupPolicy) {
	setInt := func(key string, dst *int) {
		if v, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(key))); err == nil && v >= 0 {
			*dst = v
		}
	}
	setInt("retain_count", &pol.RetainCount)
	setInt("retain_days", &pol.RetainDays)
	setInt("gfs_daily", &pol.GFSDaily)
	setInt("gfs_weekly", &pol.GFSWeekly)
	setInt("gfs_monthly", &pol.GFSMonthly)
}

func (s *Server) handleUIToggleBackupPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policyNotFound"), "")
		return
	}
	pol, found, err := s.dir.GetBackupPolicy(id)
	if err != nil || !found {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policyNotFound"), "")
		return
	}
	pol.Enabled = !pol.Enabled
	if _, err := s.dir.UpdateBackupPolicy(pol); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policySaveFailed"), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.policySaved"), "")
}

func (s *Server) handleUIRunBackupPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policyNotFound"), "")
		return
	}
	if s.backupExec == nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.runFailed"), "backup executor unavailable")
		return
	}
	if _, err := s.backupExec.RunPolicy(r.Context(), id, "manual"); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.runFailed"), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.runSucceeded"), "")
}

func (s *Server) handleUIDeleteBackupPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.policyNotFound"), "")
		return
	}
	deleted, err := s.dir.DeleteBackupPolicy(id)
	if err != nil || !deleted {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.deleteFailed"), "")
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.policyDeleted"), "")
}

func (s *Server) handleUIVerifyBackupRun(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.runNotFound"), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var (
		verOK bool
		msg   string
		vErr  error
	)
	if s.backupExec != nil {
		verOK, msg, vErr = s.backupExec.VerifyRun(ctx, id)
	} else {
		verOK, msg, vErr = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).VerifyRun(ctx, id, time.Now().UTC())
	}
	if vErr != nil || !verOK {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.verifyFailed"), msg)
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.verifyOK"), "")
}

func (s *Server) handleUIRunBackupDrill(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PostFormValue("id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.runNotFound"), "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var (
		dr   directory.BackupRestoreDrill
		dErr error
	)
	if s.backupExec != nil {
		dr, dErr = s.backupExec.RunRestoreDrill(ctx, id, "manual")
	} else {
		dr, dErr = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).RunRestoreDrill(ctx, id, "manual", time.Now().UTC())
	}
	if dErr != nil || dr.Status != "passed" {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.drillFailed"), dr.ErrorMessage)
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.drillPassed"), "")
}

func (s *Server) handleUIExploreBackup(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadBackups, w, r)
	if !ok {
		return
	}
	data := s.backupsPageData(r, cl, panelNotice{}, "")
	explore := s.buildBackupExploreView(r)
	data["Explore"] = explore
	s.render(w, r, "backups-panel", data)
}

func (s *Server) buildBackupExploreView(r *http.Request) backupExploreView {
	q := r.URL.Query()
	view := backupExploreView{
		Mailbox: strings.TrimSpace(q.Get("mailbox")),
		Kind:    strings.TrimSpace(q.Get("kind")),
		Query:   strings.TrimSpace(q.Get("q")),
	}
	runID, err := parsePositiveID(q.Get("run_id"))
	if err != nil {
		view.ExploreError = "invalid run_id"
		return view
	}
	view.RunID = runID
	folderID, limit, fErr := parseBrowseParams(q.Get("folder_id"), q.Get("limit"))
	if fErr != nil {
		view.ExploreError = fErr.Error()
		return view
	}
	view.FolderID = folderID
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	s.populateExploreResults(ctx, &view, limit)
	return view
}

func (s *Server) populateExploreResults(ctx context.Context, view *backupExploreView, limit int) {
	var mbs []backup.BackupMailboxEntry
	var err error
	if s.backupExec != nil {
		mbs, err = s.backupExec.InspectRunMailboxes(ctx, view.RunID)
	} else {
		mbs, err = backup.NewRunner(backup.RunnerDeps{Dir: s.dir}).InspectRunMailboxes(ctx, view.RunID)
	}
	if err != nil {
		view.ExploreError = err.Error()
		return
	}
	view.Mailboxes = mbs
	if view.Mailbox == "" {
		return
	}
	res, bErr := s.browseBackupRun(ctx, view.RunID, view.Mailbox, view.FolderID, view.Kind, view.Query, limit)
	if bErr != nil {
		view.ExploreError = bErr.Error()
		return
	}
	view.Folders = res.Folders
	view.Items = res.Items
}

func (s *Server) handleUIRestoreBackupItems(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateBackups, w, r)
	if !ok {
		return
	}
	runID, err := parsePositiveID(r.PostFormValue("run_id"))
	if err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.runNotFound"), "")
		return
	}
	req := buildItemRestoreRequestFromForm(r)
	if err := validateItemRestoreRequest(&req); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.invalidRestore"), err.Error())
		return
	}
	if s.backupExec == nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.restoreFailed"), "backup executor unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if _, err := s.backupExec.RestoreRunItems(ctx, runID, s.backupActor(r), req); err != nil {
		s.renderBackupsNotice(w, r, cl, errorNotice("backups.restoreFailed"), err.Error())
		return
	}
	s.renderBackupsNotice(w, r, cl, okNotice("backups.restoreSucceeded"), "")
}

func buildItemRestoreRequestFromForm(r *http.Request) BackupItemRestoreRequest {
	skipDup := r.PostFormValue("skip_duplicates") != ""
	req := BackupItemRestoreRequest{
		SourceMailbox:     strings.TrimSpace(r.PostFormValue("source_mailbox")),
		TargetMailbox:     strings.TrimSpace(r.PostFormValue("target_mailbox")),
		Mode:              strings.TrimSpace(r.PostFormValue("mode")),
		IncludeSubfolders: r.PostFormValue("include_subfolders") != "",
		DestinationMode:   strings.TrimSpace(r.PostFormValue("destination_mode")),
		DestinationFolder: strings.TrimSpace(r.PostFormValue("destination_folder")),
		SkipDuplicates:    &skipDup,
	}
	if fid, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("folder_id")), 10, 64); err == nil && fid > 0 {
		req.FolderID = fid
	}
	for _, rawID := range r.PostForm["message_ids"] {
		if mid, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64); err == nil && mid > 0 {
			req.MessageIDs = append(req.MessageIDs, mid)
		}
	}
	return req
}
