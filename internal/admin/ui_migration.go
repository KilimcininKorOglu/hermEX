package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/migrateops"
)

type migrationJobView struct {
	ID                  int64
	Kind                string
	Status              string
	Phase               string
	AuthMode            string
	SyncIntervalMinutes int
	TargetEmail         string
	SourceHost          string
	CopiedItems         int64
	TotalItems          int64
	SkippedItems        int64
	FailedItems         int64
	FoldersDone         int
	FoldersTotal        int
	CurrentFolder       string
	ErrorSummary        string
	CanCancel           bool
	CanResume           bool
	CanDelta            bool
	CanCutover          bool
	Created             stamp
}

type migrationEndpointView struct {
	ID          int64
	Name        string
	Provider    string
	DomainID    int64
	Host        string
	EndpointURL string
	AuthMode    string
	SecretReady bool
	Enabled     bool
}

type migrationBatchView struct {
	ID                  int64
	Name                string
	Status              string
	SyncIntervalMinutes int
	CanDelta            bool
	CanCutover          bool
	CanPause            bool
	CanResume           bool
	CanCancel           bool
	Created             stamp
}

func (s *Server) uiScopedWriteAuth(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	perms := s.adminPerms(cl.UserID)
	if !hasPerm(perms, directory.PermSystemAdmin, "") && !hasPerm(perms, directory.PermDomainAdmin, "*") && !hasSpecificDomainWrite(perms) {
		http.Error(w, "forbidden: requires domain or system write administrator", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func hasSpecificDomainWrite(perms []directory.Permission) bool {
	for _, p := range perms {
		if p.Name == directory.PermDomainAdmin {
			return true
		}
	}
	return false
}

func (s *Server) migrationPageData(r *http.Request, userID int64, notice panelNotice) map[string]any {
	all, ids := s.scopedReadDomains(userID)
	return s.migrationPageDataForScope(r, userID, all, ids, notice)
}

type migrationVerificationView struct {
	ID              int64
	SourceKind      string
	SourceRef       string
	TargetEmail     string
	Status          string
	Passed          bool
	DeepMode        bool
	FoldersMatched  int
	FoldersMissing  int
	FoldersExtra    int
	MessagesMatched int
	MessagesMissing int
	MessagesExtra   int
	HashMismatches  int
	SizeMismatches  int
	ErrorMessage    string
	Created         stamp
}

func toMigrationVerificationViews(in []directory.MigrationVerification, c clock) []migrationVerificationView {
	out := make([]migrationVerificationView, 0, len(in))
	for i := range in {
		v := in[i]
		out = append(out, migrationVerificationView{
			ID: v.ID, SourceKind: v.SourceKind, SourceRef: v.SourceRef, TargetEmail: v.TargetEmail,
			Status: v.Status, Passed: v.Passed, DeepMode: v.DeepMode,
			FoldersMatched: v.FoldersMatched, FoldersMissing: v.FoldersMissing, FoldersExtra: v.FoldersExtra,
			MessagesMatched: v.MessagesMatched, MessagesMissing: v.MessagesMissing, MessagesExtra: v.MessagesExtra,
			HashMismatches: v.HashMismatches, SizeMismatches: v.SizeMismatches, ErrorMessage: v.ErrorMessage,
			Created: c.unix(v.FinishedAt / 1000),
		})
	}
	return out
}

func (s *Server) migrationPageDataForScope(r *http.Request, userID int64, all bool, ids map[int64]bool, notice panelNotice) map[string]any {
	users := s.scopedUserList(all, ids)
	servers := enabledServerList(s.dir)
	domains := s.scopedDomainList(all, ids)
	endpoints, epErr := s.dir.ListMigrationEndpoints(domainIDList(ids), all)
	batches, bErr := s.dir.ListMigrationBatches(domainIDList(ids), all)
	jobs, err := s.dir.ListMigrationJobs(domainIDList(ids), all, 100)
	vers, vErr := s.dir.ListMigrationVerifications(directory.MigrationVerificationFilter{
		DomainIDs: domainIDList(ids), AllDomains: all, Limit: 50,
	})
	c := requestClock(r)
	views := make([]migrationJobView, 0, len(jobs))
	for i := range jobs {
		views = append(views, toMigrationJobView(jobs[i], c))
	}
	epViews := toMigrationEndpointViews(endpoints)
	batchViews := toMigrationBatchViews(batches, c)
	return map[string]any{
		"Nav":              "migration",
		"CSRF":             csrfCookieValue(r),
		"Notice":           notice,
		"IsSystemAdmin":    isSystemAdminPerms(s.adminPerms(userID)),
		"Domains":          domains,
		"Users":            users,
		"Servers":          servers,
		"Endpoints":        epViews,
		"EndpointsErr":     s.listFailure("what.migrations", epErr),
		"Batches":          batchViews,
		"BatchesErr":       s.listFailure("what.migrations", bErr),
		"Jobs":             views,
		"JobsError":        s.listFailure("what.migrations", err),
		"Verifications":    toMigrationVerificationViews(vers, c),
		"VerificationsErr": s.listFailure("what.migrations", vErr),
		"MaxUploadMB":      s.effectiveMigrationSettings().MaxUploadBytes >> 20,
	}
}

func (s *Server) scopedDomainList(all bool, ids map[int64]bool) []directory.DomainInfo {
	doms, err := s.dir.ListDomains()
	if err != nil {
		return nil
	}
	if all {
		return doms
	}
	var out []directory.DomainInfo
	for _, d := range doms {
		if ids[d.ID] {
			out = append(out, d)
		}
	}
	return out
}

func toMigrationEndpointViews(in []directory.MigrationEndpoint) []migrationEndpointView {
	out := make([]migrationEndpointView, 0, len(in))
	for i := range in {
		ep := in[i]
		out = append(out, migrationEndpointView{
			ID:          ep.ID,
			Name:        ep.Name,
			Provider:    ep.Provider,
			DomainID:    ep.DomainID,
			Host:        ep.Host,
			EndpointURL: ep.EndpointURL,
			AuthMode:    ep.AuthMode,
			SecretReady: ep.ClientSecretSet || ep.ServiceAccountSet || ep.PasswordSet,
			Enabled:     ep.Enabled,
		})
	}
	return out
}

func toMigrationBatchViews(in []directory.MigrationBatch, c clock) []migrationBatchView {
	out := make([]migrationBatchView, 0, len(in))
	for i := range in {
		out = append(out, newMigrationBatchView(in[i], c))
	}
	return out
}

func newMigrationBatchView(b directory.MigrationBatch, c clock) migrationBatchView {
	terminal := isTerminalMigrationStatus(b.Status)
	return migrationBatchView{
		ID:                  b.ID,
		Name:                b.Name,
		Status:              b.Status,
		SyncIntervalMinutes: b.SyncIntervalMinutes,
		CanDelta:            b.Status == directory.MigrationStatusSynced || b.Status == directory.MigrationStatusPaused || b.Status == directory.MigrationStatusFailed,
		CanCutover:          !terminal,
		CanPause:            b.Status == directory.MigrationStatusPending || b.Status == directory.MigrationStatusSynced || b.Status == directory.MigrationStatusCutoverPending,
		CanResume:           b.Status == directory.MigrationStatusPaused || b.Status == directory.MigrationStatusFailed,
		CanCancel:           !terminal,
		Created:             c.unix(b.CreatedAt),
	}
}

func isTerminalMigrationStatus(s string) bool {
	return s == directory.MigrationStatusCompleted || s == directory.MigrationStatusCancelled || s == directory.MigrationStatusDone
}

func enabledServerList(dir Directory) []directory.Server {
	all, err := dir.ListServers()
	if err != nil {
		return nil
	}
	var out []directory.Server
	for i := range all {
		if all[i].Enabled {
			out = append(out, all[i])
		}
	}
	return out
}

func toMigrationJobView(j directory.MigrationJob, c clock) migrationJobView {
	phase := j.Phase
	if phase == "" {
		phase = directory.MigrationPhaseInitial
	}
	return migrationJobView{
		ID:                  j.ID,
		Kind:                j.Kind,
		Status:              j.Status,
		Phase:               phase,
		AuthMode:            j.AuthMode,
		SyncIntervalMinutes: j.SyncIntervalMinutes,
		TargetEmail:         j.TargetEmail,
		SourceHost:          j.SourceHost,
		CopiedItems:         j.Progress.CopiedItems,
		TotalItems:          j.Progress.TotalItems,
		SkippedItems:        j.Progress.SkippedItems,
		FailedItems:         j.Progress.FailedItems,
		FoldersDone:         j.Progress.FoldersDone,
		FoldersTotal:        j.Progress.FoldersTotal,
		CurrentFolder:       j.Progress.CurrentFolder,
		ErrorSummary:        j.ErrorSummary,
		CanCancel:           canCancelJobStatus(j.Status),
		CanResume:           j.Status == directory.MigrationStatusPaused || j.Status == directory.MigrationStatusFailed || j.Status == directory.MigrationStatusCancelled,
		CanDelta:            j.Status == directory.MigrationStatusSynced || j.Status == directory.MigrationStatusPaused || j.Status == directory.MigrationStatusFailed,
		CanCutover:          j.Status == directory.MigrationStatusSynced || j.Status == directory.MigrationStatusCutoverPending || j.Status == directory.MigrationStatusPaused,
		Created:             c.unix(j.CreatedAt),
	}
}

func canCancelJobStatus(s string) bool {
	switch s {
	case directory.MigrationStatusPending, directory.MigrationStatusRunning, directory.MigrationStatusPaused,
		directory.MigrationStatusSynced, directory.MigrationStatusCutoverPending:
		return true
	default:
		return false
	}
}

func (s *Server) scopedUserList(all bool, ids map[int64]bool) []directory.UserInfo {
	users, err := s.dir.ListUsers()
	if err != nil {
		return nil
	}
	if all {
		return users
	}
	var out []directory.UserInfo
	for _, u := range users {
		if ids[u.DomainID] {
			out = append(out, u)
		}
	}
	return out
}

func (s *Server) handleUIMigration(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	cl, authed := s.uiClaims(r)
	if !authed {
		return
	}
	s.render(w, r, "migration.html", s.migrationPageDataForScope(r, cl.UserID, all, ids, panelNotice{}))
}

func (s *Server) handleUIMigrationPanel(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	cl, authed := s.uiClaims(r)
	if !authed {
		return
	}
	s.render(w, r, "migration-jobs-panel", s.migrationPageDataForScope(r, cl.UserID, all, ids, panelNotice{}))
}

func (s *Server) uiWriteScopedTargetUser(userID int64, email string) (directory.UserDetail, string) {
	u, found, err := s.dir.GetUser(strings.TrimSpace(strings.ToLower(email)))
	if err != nil {
		return directory.UserDetail{}, "migration.userReadFailed"
	}
	if !found {
		return directory.UserDetail{}, "migration.userNotFound"
	}
	if !domainWriteAllowed(s.adminPerms(userID), u.DomainID) {
		return directory.UserDetail{}, "migration.forbidden"
	}
	return u, ""
}

func (s *Server) handleUIStartIMAPMigration(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	u, errKey := s.uiWriteScopedTargetUser(cl.UserID, r.PostFormValue("email"))
	if errKey != "" {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice(errKey)))
		return
	}
	in := imapMigrationReq{
		Email:               u.Username,
		EndpointID:          int64(max(0, formIntNonNeg(r, "endpoint_id"))),
		Host:                r.PostFormValue("host"),
		Port:                formIntNonNeg(r, "port"),
		TLS:                 r.PostFormValue("tls"),
		Username:            r.PostFormValue("username"),
		Password:            r.PostFormValue("password"),
		AuthMode:            r.PostFormValue("auth_mode"),
		AccessToken:         r.PostFormValue("access_token"),
		SyncIntervalMinutes: max(0, formIntNonNeg(r, "sync_interval_minutes")),
		FolderPrefix:        r.PostFormValue("folder_prefix"),
		DryRun:              r.PostFormValue("dry_run") != "",
		SkipDedup:           r.PostFormValue("skip_dedup") != "",
	}
	job, err := buildIMAPMigrationJob(u, in, cl.Login)
	if err != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.imapInvalid")))
		return
	}
	if _, err := s.dir.CreateMigrationJob(job); err != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.startFailed", err)))
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.imapStarted")))
}

func (s *Server) handleUIStartPodMove(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	email := r.PostFormValue("email")
	targetNode := formIntNonNeg(r, "target_node")
	if strings.TrimSpace(r.PostFormValue("target_node")) == "" {
		targetNode = -1
	}
	keepSource := r.PostFormValue("keep_source") != ""
	returnTo := r.PostFormValue("return_to")
	errKey := s.runUIPodMove(cl, email, targetNode, keepSource)
	s.renderUIPodMoveResult(w, r, cl.UserID, returnTo, errKey)
}

func (s *Server) runUIPodMove(cl claims, email string, targetNode int, keepSource bool) string {
	plan, prob, err := s.validatePodMove(email, targetNode)
	if err != nil {
		s.logger.Warn(logging.Admin, "ui.pod_move_validate", logging.Fields{"email": email, "err": err.Error()})
		return "migration.startFailed"
	}
	if prob != nil {
		return prob.Key
	}
	if _, _, qErr := s.queuePodMoveJob(plan, keepSource, cl.Login); qErr != nil {
		s.logger.Warn(logging.Admin, "ui.pod_move_queue", logging.Fields{"email": email, "err": qErr.Error()})
		return "migration.startFailed"
	}
	return ""
}

func (s *Server) renderUIPodMoveResult(w http.ResponseWriter, r *http.Request, userID int64, returnTo, errKey string) {
	if returnTo == "user" {
		if errKey != "" {
			s.render(w, r, "user-status", map[string]any{"Error": errKey})
			return
		}
		s.render(w, r, "user-status", map[string]any{"SavedKey": "migration.podMoveStarted"})
		return
	}
	notice := okNotice("migration.podMoveStarted")
	if errKey != "" {
		notice = errorNotice(errKey)
	}
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, userID, notice))
}

func formIntNonNeg(r *http.Request, name string) int {
	raw := strings.TrimSpace(r.PostFormValue(name))
	if raw == "" {
		return 0
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return -1
	}
	return v
}

func (s *Server) handleUICancelMigration(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.jobNotFound")))
		return
	}
	job, found, err := s.dir.GetMigrationJob(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), job.DomainID) {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if _, _, cErr := s.dir.CancelMigrationJob(id); cErr != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.cancelFailed", cErr)))
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Cancel(id)
	}
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.cancelled")))
}

func (s *Server) handleUIResumeMigration(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.jobNotFound")))
		return
	}
	job, found, err := s.dir.GetMigrationJob(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), job.DomainID) {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if _, rErr := s.dir.ResumeMigrationJob(id, r.PostFormValue("password")); rErr != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.resumeNeedsPass")))
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.resumed")))
}

func (s *Server) handleUIMigrationExport(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	email := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("email")))
	u, found, err := s.dir.GetUser(email)
	if err != nil || !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if !all && !ids[u.DomainID] {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "pst" {
		format = "mbox"
	}
	data, ct, expOK := s.exportMailboxBytes(w, u.Username, format, r.URL.Query().Get("folder"))
	if !expOK {
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(u.Username, format)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- mailbox archive download with attachment disposition and nosniff
	if _, wErr := w.Write(data); wErr != nil {
		s.logger.Warn(logging.Admin, "ui.export_write", logging.Fields{"email": u.Username, "err": wErr.Error()})
	}
}

func (s *Server) handleUIArchiveImport(w http.ResponseWriter, r *http.Request, format string) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	f, upOK := s.openUploadedFile(w, r)
	if !upOK {
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "ui.import_close", logging.Fields{"err": cErr.Error()})
		}
	}()
	email, folder, dryRun, skipDedup := parseMultipartFlags(r)
	u, errKey := s.uiWriteScopedTargetUser(cl.UserID, email)
	if errKey != "" {
		s.render(w, r, "migration-archive-result", map[string]any{"Notice": errorNotice(errKey)})
		return
	}
	if _, err := s.runArchiveImport(u, f, format, folder, dryRun, skipDedup); err != nil {
		s.render(w, r, "migration-archive-result", map[string]any{"Notice": errorNotice(msg("migration.importFailed", err.Error()))})
		return
	}
	s.render(w, r, "migration-archive-result", map[string]any{"Notice": okNotice("migration.importDone")})
}

func (s *Server) handleUIImportMBOX(w http.ResponseWriter, r *http.Request) {
	s.handleUIArchiveImport(w, r, "mbox")
}

func (s *Server) handleUIImportPST(w http.ResponseWriter, r *http.Request) {
	s.handleUIArchiveImport(w, r, "pst")
}

func (s *Server) handleUIImportMSG(w http.ResponseWriter, r *http.Request) {
	s.handleUIArchiveImport(w, r, "msg")
}

func (s *Server) handleUIBulkCSV(w http.ResponseWriter, r *http.Request, aliases bool) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	f, upOK := s.openUploadedFile(w, r)
	if !upOK {
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "ui.bulk_close", logging.Fields{"err": cErr.Error()})
		}
	}()
	opts := s.csvBulkOpts(cl.UserID, formFlag(r, "dry_run"))
	var sum migrateops.BulkSummary
	var err error
	bulk := adminBulkDir{dir: s.dir, bridge: s.bridge, store: s.store}
	if aliases {
		sum, err = migrateops.ImportAliasesCSV(bulk, f, opts)
	} else {
		sum, err = migrateops.ImportUsersCSV(bulk, f, opts)
	}
	if err != nil {
		s.render(w, r, "migration-bulk-result", map[string]any{"Notice": errorNotice(msg("migration.bulkFailed", err.Error()))})
		return
	}
	notice := okNotice(msg("migration.bulkDone", fmt.Sprintf("%d", sum.Created), fmt.Sprintf("%d", sum.Failed)))
	s.render(w, r, "migration-bulk-result", map[string]any{"Notice": notice, "Summary": sum})
}

func (s *Server) handleUIBulkUsers(w http.ResponseWriter, r *http.Request) {
	s.handleUIBulkCSV(w, r, false)
}

func (s *Server) handleUIBulkAliases(w http.ResponseWriter, r *http.Request) {
	s.handleUIBulkCSV(w, r, true)
}

func (s *Server) handleUIMigrationExportContacts(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	email := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("email")))
	u, found, err := s.dir.GetUser(email)
	if err != nil || !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if !all && !ids[u.DomainID] {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	res, expOK := s.exportContactsBytes(w, u.Username, q.Get("format"), q.Get("version"))
	if !expOK {
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(u.Username, res.Ext)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	// #nosec G705 -- attachment download with explicit text/vcard or text/csv Content-Type
	if _, wErr := w.Write(res.Data); wErr != nil {
		s.logger.Warn(logging.Admin, "ui.export_contacts_write", logging.Fields{"email": u.Username, "err": wErr.Error()})
	}
}

func (s *Server) handleUIImportContacts(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	f, hdr, upOK := s.openUploadedFileWithHeader(w, r)
	if !upOK {
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "ui.import_contacts_close", logging.Fields{"err": cErr.Error()})
		}
	}()
	email, dryRun := parseContactsMultipartFlags(r)
	u, errKey := s.uiWriteScopedTargetUser(cl.UserID, email)
	if errKey != "" {
		s.render(w, r, "migration-contacts-result", map[string]any{"Notice": errorNotice(errKey)})
		return
	}
	sum, err := s.runContactsImport(u, f, hdr.Filename, r.FormValue("format"), r.FormValue("duplicate_policy"), dryRun)
	if err != nil {
		s.render(w, r, "migration-contacts-result", map[string]any{"Notice": errorNotice(msg("migration.importFailed", err.Error()))})
		return
	}
	notice := okNotice(msg("migration.contactsImportDone",
		fmt.Sprintf("%d", sum.Created), fmt.Sprintf("%d", sum.Updated),
		fmt.Sprintf("%d", sum.Skipped), fmt.Sprintf("%d", sum.Failed)))
	s.render(w, r, "migration-contacts-result", map[string]any{"Notice": notice})
}
