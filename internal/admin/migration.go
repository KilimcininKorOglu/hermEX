package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/contactio"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mbox"
	"hermex/internal/migrateops"
	"hermex/internal/objectstore"
	"hermex/internal/oxmsg"
	"hermex/internal/podbridge"
	"hermex/internal/pst"
)

type imapMigrationReq struct {
	Email               string   `json:"email"`
	EndpointID          int64    `json:"endpoint_id"`
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	TLS                 string   `json:"tls"`
	Verify              *bool    `json:"verify"`
	Username            string   `json:"username"`
	Password            string   `json:"password"`
	AuthMode            string   `json:"auth_mode"`
	AccessToken         string   `json:"access_token"`
	RefreshToken        string   `json:"refresh_token"`
	TokenURL            string   `json:"token_url"`
	ClientID            string   `json:"client_id"`
	ClientSecret        string   `json:"client_secret"`
	Scopes              string   `json:"scopes"`
	SyncIntervalMinutes int      `json:"sync_interval_minutes"`
	CutoverAt           int64    `json:"cutover_at"`
	FolderPrefix        string   `json:"folder_prefix"`
	DryRun              bool     `json:"dry_run"`
	SkipDedup           bool     `json:"skip_dedup"`
	Exclude             []string `json:"exclude"`
}

type podMoveReq struct {
	Email      string `json:"email"`
	TargetNode int    `json:"target_node"`
	KeepSource bool   `json:"keep_source"`
}

type podMovePlan struct {
	User   directory.UserDetail
	Target directory.Server
}

type podMoveProblem struct {
	Status int
	Msg    string
	Key    string
}

func (s *Server) applyMigrationUploadLimit(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		capBytes := s.effectiveMigrationSettings().MaxUploadBytes
		r.Body = http.MaxBytesReader(w, r.Body, capBytes)
	}
}

func isMaxBytesErr(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func (s *Server) writeUploadParseErr(w http.ResponseWriter, err error) {
	if isMaxBytesErr(err) {
		http.Error(w, "upload exceeds migration size limit", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid upload payload", http.StatusBadRequest)
}

func (s *Server) requireDomainWriteUser(w http.ResponseWriter, r *http.Request, email string) (directory.UserDetail, bool) {
	target := strings.TrimSpace(strings.ToLower(email))
	if target == "" {
		http.Error(w, "email is required", http.StatusBadRequest)
		return directory.UserDetail{}, false
	}
	u, found, err := s.dir.GetUser(target)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return directory.UserDetail{}, false
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), u.DomainID) {
		http.Error(w, "forbidden: requires an administrator of this user's domain", http.StatusForbidden)
		return directory.UserDetail{}, false
	}
	return u, true
}

func (s *Server) handleListMigrations(w http.ResponseWriter, r *http.Request) {
	all, ids := s.scopedReadDomains(claimsOf(r).UserID)
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	jobs, err := s.dir.ListMigrationJobs(domainIDList(ids), all, limit)
	if err != nil {
		s.fail(w, "could not list migrations", err, http.StatusInternalServerError)
		return
	}
	if jobs == nil {
		jobs = []directory.MigrationJob{}
	}
	writeJSON(w, jobs)
}

func buildIMAPMigrationJob(u directory.UserDetail, in imapMigrationReq, createdBy string) (directory.MigrationJob, error) {
	host := strings.TrimSpace(in.Host)
	user := strings.TrimSpace(in.Username)
	authMode := normalizeIMAPAuthMode(in.AuthMode, in.AccessToken, in.RefreshToken)
	if authMode == "" {
		return directory.MigrationJob{}, errors.New("auth_mode must be password, xoauth2, or oauthbearer")
	}
	if in.EndpointID <= 0 && (host == "" || user == "") {
		return directory.MigrationJob{}, errors.New("host and username (or endpoint_id) are required")
	}
	if err := validateIMAPCreds(authMode, in); err != nil {
		return directory.MigrationJob{}, err
	}
	tlsMode, port, err := normalizeIMAPEndpoint(in.TLS, in.Port)
	if err != nil {
		return directory.MigrationJob{}, err
	}
	if (authMode == directory.MigrationAuthXOAUTH2 || authMode == directory.MigrationAuthOAuthBearer) && tlsMode == "none" {
		return directory.MigrationJob{}, errors.New("XOAUTH2 and OAUTHBEARER require TLS (ssl or starttls)")
	}
	return assembleIMAPMigrationJob(u, in, host, user, authMode, tlsMode, port, createdBy)
}

func normalizeIMAPAuthMode(raw, accessTok, refreshTok string) string {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		if strings.TrimSpace(accessTok) != "" || strings.TrimSpace(refreshTok) != "" {
			return directory.MigrationAuthXOAUTH2
		}
		return directory.MigrationAuthPassword
	}
	switch mode {
	case directory.MigrationAuthPassword, directory.MigrationAuthXOAUTH2, directory.MigrationAuthOAuthBearer:
		return mode
	default:
		return ""
	}
}

func validateIMAPCreds(authMode string, in imapMigrationReq) error {
	if authMode == directory.MigrationAuthPassword {
		if in.Password == "" && in.EndpointID <= 0 {
			return errors.New("password or endpoint_id is required")
		}
		return nil
	}
	if in.EndpointID <= 0 && strings.TrimSpace(in.AccessToken) == "" && strings.TrimSpace(in.RefreshToken) == "" {
		return errors.New("access_token, refresh_token, or endpoint_id is required for OAuth authentication")
	}
	return nil
}

func assembleIMAPMigrationJob(u directory.UserDetail, in imapMigrationReq, host, user, authMode, tlsMode string, port int, createdBy string) (directory.MigrationJob, error) {
	verify := true
	if in.Verify != nil {
		verify = *in.Verify
	}
	tokenIsRefresh := strings.TrimSpace(in.AccessToken) == "" && strings.TrimSpace(in.RefreshToken) != ""
	opts, err := json.Marshal(struct {
		FolderPrefix        string   `json:"folder_prefix,omitempty"`
		DryRun              bool     `json:"dry_run,omitempty"`
		SkipDedup           bool     `json:"skip_dedup,omitempty"`
		Exclude             []string `json:"exclude,omitempty"`
		ClientID            string   `json:"client_id,omitempty"`
		TokenURL            string   `json:"token_url,omitempty"`
		Scopes              string   `json:"scopes,omitempty"`
		OAuthTokenIsRefresh bool     `json:"oauth_token_is_refresh,omitempty"`
	}{
		FolderPrefix:        strings.TrimSpace(in.FolderPrefix),
		DryRun:              in.DryRun,
		SkipDedup:           in.SkipDedup,
		Exclude:             in.Exclude,
		ClientID:            strings.TrimSpace(in.ClientID),
		TokenURL:            strings.TrimSpace(in.TokenURL),
		Scopes:              strings.TrimSpace(in.Scopes),
		OAuthTokenIsRefresh: tokenIsRefresh,
	})
	if err != nil {
		return directory.MigrationJob{}, err
	}
	sourcePass := in.Password
	if authMode != directory.MigrationAuthPassword && strings.TrimSpace(in.ClientSecret) != "" {
		sourcePass = strings.TrimSpace(in.ClientSecret)
	}
	oauthTok := strings.TrimSpace(in.AccessToken)
	if oauthTok == "" {
		oauthTok = strings.TrimSpace(in.RefreshToken)
	}
	phase := directory.MigrationPhaseInitial
	var nextSync int64
	if in.SyncIntervalMinutes > 0 {
		nextSync = time.Now().Unix()
	}
	return directory.MigrationJob{
		Kind:                directory.MigrationKindIMAPSync,
		Phase:               phase,
		DomainID:            u.DomainID,
		EndpointID:          in.EndpointID,
		TargetEmail:         u.Username,
		SourceHost:          host,
		SourcePort:          port,
		SourceTLS:           tlsMode,
		SourceVerify:        verify,
		SourceUser:          user,
		SourcePass:          sourcePass,
		AuthMode:            authMode,
		OAuthToken:          oauthTok,
		SyncIntervalMinutes: max(0, in.SyncIntervalMinutes),
		NextSyncAt:          nextSync,
		CutoverAt:           max(0, in.CutoverAt),
		OptionsJSON:         string(opts),
		CreatedBy:           createdBy,
	}, nil
}

func normalizeIMAPEndpoint(rawTLS string, port int) (string, int, error) {
	tlsMode := strings.ToLower(strings.TrimSpace(rawTLS))
	if tlsMode == "" {
		tlsMode = "ssl"
	}
	switch tlsMode {
	case "ssl", "tls":
		tlsMode = "ssl"
		if port == 0 {
			port = 993
		}
	case "starttls", "none":
		if port == 0 {
			port = 143
		}
	default:
		return "", 0, errors.New("tls must be ssl, starttls, or none")
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("port must be between 1 and 65535")
	}
	return tlsMode, port, nil
}

func (s *Server) handleStartIMAPMigration(w http.ResponseWriter, r *http.Request) {
	var in imapMigrationReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainWriteUser(w, r, in.Email)
	if !ok {
		return
	}
	job, err := buildIMAPMigrationJob(u, in, claimsOf(r).Login)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateMigrationJob(job)
	if err != nil {
		s.fail(w, "could not queue migration", err, http.StatusInternalServerError)
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
	created, found, err := s.dir.GetMigrationJob(id)
	if err != nil || !found {
		writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) validatePodMove(email string, targetNode int) (podMovePlan, *podMoveProblem, error) {
	target := strings.TrimSpace(strings.ToLower(email))
	if target == "" {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusBadRequest, Msg: "email is required", Key: "migration.userNotFound"}, nil
	}
	u, found, err := s.dir.GetUser(target)
	if err != nil {
		return podMovePlan{}, nil, err
	}
	if !found {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusNotFound, Msg: "no such user", Key: "migration.userNotFound"}, nil
	}
	return s.validatePodMoveNode(u, targetNode)
}

func (s *Server) validatePodMoveNode(u directory.UserDetail, targetNode int) (podMovePlan, *podMoveProblem, error) {
	if targetNode < 0 {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusBadRequest, Msg: "invalid target_node", Key: "migration.podMoveInvalidTarget"}, nil
	}
	if u.Homeserver == targetNode {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusBadRequest, Msg: "mailbox is already on target node", Key: "migration.podMoveSameNode"}, nil
	}
	dst, found, err := s.dir.GetServer(targetNode)
	if err != nil {
		return podMovePlan{}, nil, err
	}
	if !found || !dst.Enabled {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusBadRequest, Msg: "target node does not exist or is disabled", Key: "migration.podMoveInvalidTarget"}, nil
	}
	active, aErr := s.dir.HasActivePodMove(u.Username)
	if aErr != nil {
		return podMovePlan{}, nil, aErr
	}
	if active {
		return podMovePlan{}, &podMoveProblem{Status: http.StatusConflict, Msg: "an active pod move already exists for this mailbox", Key: "migration.podMoveConflict"}, nil
	}
	return podMovePlan{User: u, Target: dst}, nil, nil
}

func (s *Server) queuePodMoveJob(plan podMovePlan, keepSource bool, createdBy string) (directory.MigrationJob, int64, error) {
	opts, err := json.Marshal(migrateops.PodMoveOptions{
		SourceNode: plan.User.Homeserver,
		TargetNode: plan.Target.ID,
		KeepSource: keepSource,
	})
	if err != nil {
		return directory.MigrationJob{}, 0, err
	}
	job := directory.MigrationJob{
		Kind:        directory.MigrationKindPodMove,
		DomainID:    plan.User.DomainID,
		TargetEmail: plan.User.Username,
		SourceHost:  fmt.Sprintf("node-%d -> node-%d (%s)", plan.User.Homeserver, plan.Target.ID, plan.Target.Name),
		OptionsJSON: string(opts),
		CreatedBy:   createdBy,
	}
	id, err := s.dir.CreateMigrationJob(job)
	if err != nil {
		return directory.MigrationJob{}, 0, err
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
	if created, found, gErr := s.dir.GetMigrationJob(id); gErr == nil && found {
		return created, id, nil
	}
	job.ID = id
	return job, id, nil
}

func (s *Server) handleStartPodMove(w http.ResponseWriter, r *http.Request) {
	var in podMoveReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	plan, prob, err := s.validatePodMove(in.Email, in.TargetNode)
	if err != nil {
		s.fail(w, "could not validate pod move", err, http.StatusInternalServerError)
		return
	}
	if prob != nil {
		http.Error(w, prob.Msg, prob.Status)
		return
	}
	created, id, err := s.queuePodMoveJob(plan, in.KeepSource, claimsOf(r).Login)
	if err != nil {
		s.fail(w, "could not queue pod move", err, http.StatusInternalServerError)
		return
	}
	if created.ID == 0 {
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusAccepted, created)
}

func (s *Server) loadScopedJob(w http.ResponseWriter, r *http.Request, write bool) (directory.MigrationJob, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid migration id", http.StatusBadRequest)
		return directory.MigrationJob{}, false
	}
	job, found, err := s.dir.GetMigrationJob(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.MigrationJob{}, false
	}
	if !found {
		http.Error(w, "migration job not found", http.StatusNotFound)
		return directory.MigrationJob{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, job.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, job.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: migration job is outside your administrative domains", http.StatusForbidden)
		return directory.MigrationJob{}, false
	}
	return job, true
}

func (s *Server) handleGetMigration(w http.ResponseWriter, r *http.Request) {
	job, ok := s.loadScopedJob(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, job)
}

func (s *Server) handleCancelMigration(w http.ResponseWriter, r *http.Request) {
	job, ok := s.loadScopedJob(w, r, true)
	if !ok {
		return
	}
	wasRunning, found, err := s.dir.CancelMigrationJob(job.ID)
	if err != nil {
		s.fail(w, "could not cancel migration", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "migration job not found", http.StatusNotFound)
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Cancel(job.ID)
	}
	updated, okGet, errGet := s.dir.GetMigrationJob(job.ID)
	if errGet == nil && okGet {
		writeJSON(w, map[string]any{"job": updated, "was_running": wasRunning})
		return
	}
	writeJSON(w, map[string]any{"id": job.ID, "was_running": wasRunning})
}

func decodeOptionalPassword(r *http.Request) (string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return "", nil
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return in.Password, nil
}

func (s *Server) handleResumeMigration(w http.ResponseWriter, r *http.Request) {
	job, ok := s.loadScopedJob(w, r, true)
	if !ok {
		return
	}
	password, err := decodeOptionalPassword(r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	resumed, err := s.dir.ResumeMigrationJob(job.ID, password)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !resumed {
		http.Error(w, "migration job not found", http.StatusNotFound)
		return
	}
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
	updated, okGet, errGet := s.dir.GetMigrationJob(job.ID)
	if errGet == nil && okGet {
		writeJSON(w, updated)
		return
	}
	writeJSON(w, map[string]any{"id": job.ID, "status": directory.MigrationStatusPending})
}

func safeDownloadRune(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return r
	case strings.ContainsRune("@.-_", r):
		return r
	default:
		return '_'
	}
}

func sanitizeDownloadName(email, ext string) string {
	safe := strings.Map(safeDownloadRune, filepath.Base(email))
	if safe == "" {
		safe = "mailbox"
	}
	return safe + "." + ext
}

func (s *Server) exportMailboxBytes(w http.ResponseWriter, email, format, folder string) ([]byte, string, bool) {
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, "", false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return nil, "", false
	}
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.exportRemoteMailboxBytes(w, nodeID, u, format, folder)
	}
	st, ok := s.openExistingUserStore(w, u.Maildir)
	if !ok {
		return nil, "", false
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "export.store_close", logging.Fields{"email": email, "err": cErr.Error()})
		}
	}()
	var buf bytes.Buffer
	if format == "pst" {
		if _, err := pst.ExportMailbox(st, &buf); err != nil {
			s.fail(w, "could not export pst", err, http.StatusInternalServerError)
			return nil, "", false
		}
		return buf.Bytes(), "application/vnd.ms-outlook", true
	}
	if err := exportMBOXStream(st, folder, &buf); err != nil {
		s.fail(w, "could not export mbox", err, http.StatusInternalServerError)
		return nil, "", false
	}
	return buf.Bytes(), "application/mbox; charset=utf-8", true
}

func (s *Server) openExistingUserStore(w http.ResponseWriter, maildir string) (*objectstore.Store, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		http.Error(w, "mailbox not provisioned", http.StatusNotFound)
		return nil, false
	}
	if err != nil {
		s.fail(w, "could not open mailbox", err, http.StatusInternalServerError)
		return nil, false
	}
	return st, true
}

func (s *Server) exportRemoteMailboxBytes(w http.ResponseWriter, nodeID int, u directory.UserDetail, format, folder string) ([]byte, string, bool) {
	var buf bytes.Buffer
	err := s.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
		Email: u.Username, Maildir: u.Maildir, Format: format, Folder: folder,
	}, &buf)
	if err != nil {
		if strings.Contains(err.Error(), objectstore.ErrNotProvisioned.Error()) {
			http.Error(w, "mailbox not provisioned", http.StatusNotFound)
			return nil, "", false
		}
		s.fail(w, "could not export "+format, err, http.StatusInternalServerError)
		return nil, "", false
	}
	if format == "pst" {
		return buf.Bytes(), "application/vnd.ms-outlook", true
	}
	return buf.Bytes(), "application/mbox; charset=utf-8", true
}

func exportMBOXStream(st *objectstore.Store, folder string, w io.Writer) error {
	trimmed := strings.TrimSpace(folder)
	if trimmed == "" {
		_, err := mbox.ExportMailbox(st, w)
		return err
	}
	folders, err := st.ListFolders()
	if err != nil {
		return err
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			_, err := mbox.ExportFolder(st, f.ID, w)
			return err
		}
	}
	return fmt.Errorf("folder %q not found", trimmed)
}

func (s *Server) handleExportUserMBOX(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	data, ct, ok := s.exportMailboxBytes(w, email, "mbox", r.URL.Query().Get("folder"))
	if !ok {
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(email, "mbox")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- mbox export download with attachment disposition and nosniff
	if _, err := w.Write(data); err != nil {
		s.logger.Warn(logging.Admin, "export.mbox_write", logging.Fields{"email": email, "err": err.Error()})
	}
}

func (s *Server) handleExportUserPST(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	data, ct, ok := s.exportMailboxBytes(w, email, "pst", "")
	if !ok {
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(email, "pst")+`"`)
	if _, err := w.Write(data); err != nil {
		s.logger.Warn(logging.Admin, "export.pst_write", logging.Fields{"email": email, "err": err.Error()})
	}
}

func (s *Server) handleExportUserMSG(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	folder := strings.TrimSpace(r.URL.Query().Get("folder"))
	rawUID := strings.TrimSpace(r.URL.Query().Get("uid"))
	uid64, err := strconv.ParseUint(rawUID, 10, 32)
	if err != nil || uid64 == 0 {
		http.Error(w, "positive uid query parameter is required", http.StatusBadRequest)
		return
	}
	data, ok := s.exportMessageMSGBytes(w, email, folder, uint32(uid64))
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/vnd.ms-outlook")
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(email, "msg")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- Outlook .msg export download with attachment disposition and nosniff
	if _, wErr := w.Write(data); wErr != nil {
		s.logger.Warn(logging.Admin, "export.msg_write", logging.Fields{"email": email, "err": wErr.Error()})
	}
}

func (s *Server) exportMessageMSGBytes(w http.ResponseWriter, email, folder string, uid uint32) ([]byte, bool) {
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return nil, false
	}
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.exportRemoteMessageMSGBytes(w, nodeID, u, folder, uid)
	}
	st, ok := s.openExistingUserStore(w, u.Maildir)
	if !ok {
		return nil, false
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "export.msg_store_close", logging.Fields{"email": email, "err": cErr.Error()})
		}
	}()
	fid, fErr := resolveMSGFolderID(st, folder)
	if fErr != nil {
		http.Error(w, fErr.Error(), http.StatusNotFound)
		return nil, false
	}
	data, eErr := oxmsg.ExportStoreMessage(st, fid, uid)
	if eErr != nil {
		http.Error(w, "message not found", http.StatusNotFound)
		return nil, false
	}
	return data, true
}

func (s *Server) exportRemoteMessageMSGBytes(w http.ResponseWriter, nodeID int, u directory.UserDetail, folder string, uid uint32) ([]byte, bool) {
	var buf bytes.Buffer
	err := s.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
		Email: u.Username, Maildir: u.Maildir, Format: "msg", Folder: folder, UID: uid,
	}, &buf)
	if err != nil {
		if strings.Contains(err.Error(), objectstore.ErrNotProvisioned.Error()) || strings.Contains(err.Error(), "not found") {
			http.Error(w, "message not found", http.StatusNotFound)
			return nil, false
		}
		s.fail(w, "could not export msg", err, http.StatusInternalServerError)
		return nil, false
	}
	return buf.Bytes(), true
}

func resolveMSGFolderID(st *objectstore.Store, folder string) (int64, error) {
	trimmed := strings.TrimSpace(folder)
	if trimmed == "" {
		return int64(mapi.PrivateFIDInbox), nil
	}
	folders, err := st.ListFolders()
	if err != nil {
		return 0, err
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			return f.ID, nil
		}
	}
	return 0, fmt.Errorf("folder %q not found", trimmed)
}

func parseMultipartFlags(r *http.Request) (email, folder string, dryRun, skipDedup bool) {
	email = strings.TrimSpace(r.FormValue("email"))
	if email == "" {
		email = strings.TrimSpace(r.URL.Query().Get("email"))
	}
	folder = strings.TrimSpace(r.FormValue("default_folder"))
	dryRun = formFlag(r, "dry_run")
	skipDedup = formFlag(r, "skip_dedup")
	return email, folder, dryRun, skipDedup
}

func parseContactsMultipartFlags(r *http.Request) (email string, dryRun bool) {
	email = strings.TrimSpace(nonEmptyAdminStr(r.FormValue("email"), r.URL.Query().Get("email")))
	dryRun = formFlag(r, "dry_run")
	return email, dryRun
}

func formFlag(r *http.Request, name string) bool {
	v := strings.ToLower(strings.TrimSpace(r.FormValue(name)))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(r.URL.Query().Get(name)))
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func (s *Server) openUploadedFile(w http.ResponseWriter, r *http.Request) (multipart.File, bool) {
	f, hdr, ok := s.openUploadedFileWithHeader(w, r)
	if !ok || hdr == nil {
		return nil, false
	}
	return f, true
}

func (s *Server) openUploadedFileWithHeader(w http.ResponseWriter, r *http.Request) (multipart.File, *multipart.FileHeader, bool) {
	s.applyMigrationUploadLimit(w, r)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.writeUploadParseErr(w, err)
		return nil, nil, false
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing uploaded file field 'file'", http.StatusBadRequest)
		return nil, nil, false
	}
	return f, hdr, true
}

func readerAtWithSize(f multipart.File) (io.ReaderAt, int64, func(), error) {
	if ra, ok := f.(io.ReaderAt); ok {
		size, err := f.Seek(0, io.SeekEnd)
		if err == nil {
			if _, sErr := f.Seek(0, io.SeekStart); sErr == nil {
				return ra, size, func() {}, nil
			}
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, func() {}, err
	}
	return bytes.NewReader(raw), int64(len(raw)), func() {}, nil
}

func resolveDefaultImportFolder(st *objectstore.Store, name string) int64 {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return 0
	}
	folders, err := st.ListFolders()
	if err != nil {
		return 0
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			return f.ID
		}
	}
	return 0
}

func (s *Server) runRemoteArchiveImport(nodeID int, u directory.UserDetail, f multipart.File, format, folder string, dryRun, skipDedup bool) (any, error) {
	defFID := s.resolveRemoteDefaultFolderID(u.Maildir, folder)
	return s.bridge.AdminImportStream(context.Background(), nodeID, podbridge.ImportParams{
		Email:         u.Username,
		Maildir:       u.Maildir,
		Format:        format,
		DefaultFolder: defFID,
		DryRun:        dryRun,
		SkipDedup:     skipDedup,
	}, f)
}

func (s *Server) resolveRemoteDefaultFolderID(maildir, folder string) int64 {
	trimmed := strings.TrimSpace(folder)
	if trimmed == "" || s.store == nil {
		return 0
	}
	folders, err := s.store.ListFolders(maildir)
	if err != nil {
		return 0
	}
	for _, fld := range folders {
		if strings.EqualFold(fld.DisplayName, trimmed) {
			return fld.ID
		}
	}
	return 0
}

func (s *Server) runArchiveImport(u directory.UserDetail, f multipart.File, format, folder string, dryRun, skipDedup bool) (any, error) {
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.runRemoteArchiveImport(nodeID, u, f, format, folder, dryRun, skipDedup)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "import.store_close", logging.Fields{"email": u.Username, "err": cErr.Error()})
		}
	}()
	if format == "pst" {
		ra, size, cleanup, rErr := readerAtWithSize(f)
		if rErr != nil {
			return nil, rErr
		}
		defer cleanup()
		return pst.ImportMailbox(st, ra, size, pst.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
	}
	if format == "msg" {
		return importMSGFromReader(st, f, folder, dryRun, skipDedup)
	}
	defFID := resolveDefaultImportFolder(st, folder)
	return mbox.Import(st, defFID, f, mbox.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
}

func importMSGFromReader(st *objectstore.Store, f multipart.File, folder string, dryRun, skipDedup bool) (oxmsg.ImportStats, error) {
	raw, err := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if err != nil {
		return oxmsg.ImportStats{}, err
	}
	if len(raw) > 32<<20 {
		return oxmsg.ImportStats{}, errors.New("msg upload exceeds 32 MiB limit")
	}
	defFID := resolveDefaultImportFolder(st, folder)
	return oxmsg.ImportStoreMessage(st, defFID, raw, oxmsg.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
}

func (s *Server) handleArchiveImport(w http.ResponseWriter, r *http.Request, format string) {
	f, ok := s.openUploadedFile(w, r)
	if !ok {
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "import.file_close", logging.Fields{"err": cErr.Error()})
		}
	}()
	email, folder, dryRun, skipDedup := parseMultipartFlags(r)
	u, ok := s.requireDomainWriteUser(w, r, email)
	if !ok {
		return
	}
	stats, err := s.runArchiveImport(u, f, format, folder, dryRun, skipDedup)
	if err != nil {
		http.Error(w, "import failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"email": u.Username, "format": format, "dry_run": dryRun, "stats": stats})
}

func (s *Server) handleImportMBOX(w http.ResponseWriter, r *http.Request) {
	s.handleArchiveImport(w, r, "mbox")
}

func (s *Server) handleImportPST(w http.ResponseWriter, r *http.Request) {
	s.handleArchiveImport(w, r, "pst")
}

func (s *Server) handleImportMSG(w http.ResponseWriter, r *http.Request) {
	s.handleArchiveImport(w, r, "msg")
}

func (s *Server) exportContactsBytes(w http.ResponseWriter, email, format, version string) (contactio.ExportResult, bool) {
	normFmt, err := contactio.NormalizeExportFormat(format)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return contactio.ExportResult{}, false
	}
	v3, err := contactio.NormalizeVCardVersion(version)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return contactio.ExportResult{}, false
	}
	normVer := "4.0"
	if v3 {
		normVer = "3.0"
	}
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return contactio.ExportResult{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return contactio.ExportResult{}, false
	}
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.exportRemoteContactsBytes(w, nodeID, u, normFmt, normVer)
	}
	st, ok := s.openExistingUserStore(w, u.Maildir)
	if !ok {
		return contactio.ExportResult{}, false
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "export_contacts.store_close", logging.Fields{"email": email, "err": cErr.Error()})
		}
	}()
	res, err := contactio.Export(st, normFmt, normVer)
	if err != nil {
		s.fail(w, "could not export contacts", err, http.StatusInternalServerError)
		return contactio.ExportResult{}, false
	}
	return res, true
}

func (s *Server) exportRemoteContactsBytes(w http.ResponseWriter, nodeID int, u directory.UserDetail, format, version string) (contactio.ExportResult, bool) {
	var buf bytes.Buffer
	err := s.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
		Email: u.Username, Maildir: u.Maildir, Format: format, Version: version,
	}, &buf)
	if err != nil {
		if strings.Contains(err.Error(), objectstore.ErrNotProvisioned.Error()) {
			http.Error(w, "mailbox not provisioned", http.StatusNotFound)
			return contactio.ExportResult{}, false
		}
		s.fail(w, "could not export contacts", err, http.StatusInternalServerError)
		return contactio.ExportResult{}, false
	}
	ct := "text/vcard; charset=utf-8"
	if format == contactio.FormatCSV {
		ct = "text/csv; charset=utf-8; header=present"
	}
	return contactio.ExportResult{Data: buf.Bytes(), ContentType: ct, Ext: format}, true
}

func (s *Server) handleExportUserContacts(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	q := r.URL.Query()
	res, ok := s.exportContactsBytes(w, email, q.Get("format"), q.Get("version"))
	if !ok {
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+sanitizeDownloadName(email, res.Ext)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	// #nosec G705 -- attachment download with explicit text/vcard or text/csv Content-Type
	if _, err := w.Write(res.Data); err != nil {
		s.logger.Warn(logging.Admin, "export.contacts_write", logging.Fields{"email": email, "err": err.Error()})
	}
}

func (s *Server) runContactsImport(u directory.UserDetail, f multipart.File, filename, format, policy string, dryRun bool) (contactio.ImportSummary, error) {
	raw, err := io.ReadAll(f)
	if err != nil {
		return contactio.ImportSummary{}, err
	}
	detFmt, err := contactio.DetectFormat(format, filename, raw)
	if err != nil {
		return contactio.ImportSummary{}, err
	}
	if _, pErr := contactio.NormalizePolicy(policy); pErr != nil {
		return contactio.ImportSummary{}, pErr
	}
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.bridge.AdminImportContactsStream(context.Background(), nodeID, podbridge.ImportParams{
			Email: u.Username, Maildir: u.Maildir, Format: detFmt,
			Filename: filename, DuplicatePolicy: policy, DryRun: dryRun,
		}, bytes.NewReader(raw))
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return contactio.ImportSummary{}, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "import_contacts.store_close", logging.Fields{"email": u.Username, "err": cErr.Error()})
		}
	}()
	return contactio.Import(st, raw, contactio.ImportOptions{
		Format:          detFmt,
		Filename:        filename,
		DuplicatePolicy: policy,
		DryRun:          dryRun,
	})
}

func (s *Server) handleImportContacts(w http.ResponseWriter, r *http.Request) {
	f, hdr, ok := s.openUploadedFileWithHeader(w, r)
	if !ok {
		return
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "import_contacts.file_close", logging.Fields{"err": cErr.Error()})
		}
	}()
	email, dryRun := parseContactsMultipartFlags(r)
	u, ok := s.requireDomainWriteUser(w, r, email)
	if !ok {
		return
	}
	format := nonEmptyAdminStr(r.FormValue("format"), r.URL.Query().Get("format"))
	policy := nonEmptyAdminStr(r.FormValue("duplicate_policy"), r.URL.Query().Get("duplicate_policy"))
	sum, err := s.runContactsImport(u, f, hdr.Filename, format, policy, dryRun)
	if err != nil {
		http.Error(w, "contacts import failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"email": u.Username, "summary": sum})
}

func nonEmptyAdminStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

type adminBulkDir struct {
	dir    Directory
	bridge *podbridge.Client
	store  MailboxStore
}

func (a adminBulkDir) CreateUser(username, password, maildir string) (int64, error) {
	return a.dir.CreateUser(username, password, maildir)
}

func (a adminBulkDir) SetUserProperties(username string, props map[uint32]string) (bool, error) {
	return a.dir.SetUserProperties(username, props)
}

func (a adminBulkDir) RequirePasswordChange(username string, required bool) (bool, error) {
	return a.dir.RequirePasswordChange(username, required)
}

func (a adminBulkDir) CreateAlias(alias, main string) error {
	return a.dir.CreateAlias(alias, main)
}

func (a adminBulkDir) EnsureMailbox(maildir string) error {
	if nodeID, remote := resolveRemoteMaildirNode(a.dir, a.bridge, maildir); remote {
		return a.bridge.ProvisionRemoteMailbox(nodeID, maildir)
	}
	if err := os.MkdirAll(maildir, 0o700); err != nil {
		return err
	}
	st, err := objectstore.Open(maildir)
	if err != nil {
		return err
	}
	return st.Close()
}

func (a adminBulkDir) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	if err := a.dir.SetUserAllocatedQuotaKBByMaildir(maildir, int64(q.StorageKB)); err != nil {
		return err
	}
	if a.store != nil {
		return a.store.SetQuota(maildir, q)
	}
	return withExistingStore(maildir, func(st *objectstore.Store) error {
		return st.SetQuota(q)
	})
}

func (s *Server) domainWriteChecker(userID int64) func(string) bool {
	perms := s.adminPerms(userID)
	if hasPerm(perms, directory.PermSystemAdmin, "") {
		return func(dom string) bool { return s.resolveServedDomainID(dom) > 0 }
	}
	return func(dom string) bool {
		id := s.resolveServedDomainID(dom)
		return id > 0 && domainWriteAllowed(perms, id)
	}
}

func (s *Server) resolveServedDomainID(name string) int64 {
	domains, err := s.dir.ListDomains()
	if err != nil {
		return 0
	}
	for _, d := range domains {
		if strings.EqualFold(d.Name, strings.TrimSpace(name)) {
			return d.ID
		}
	}
	return 0
}

func (s *Server) readCSVUploadOrJSON(w http.ResponseWriter, r *http.Request) (io.Reader, bool, func(), bool) {
	s.applyMigrationUploadLimit(w, r)
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			s.writeUploadParseErr(w, err)
			return nil, false, func() {}, false
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "missing CSV file field 'file'", http.StatusBadRequest)
			return nil, false, func() {}, false
		}
		return f, formFlag(r, "dry_run"), func() {
			if cErr := f.Close(); cErr != nil {
				s.logger.Warn(logging.Admin, "bulk.csv_close", logging.Fields{"err": cErr.Error()})
			}
		}, true
	}
	return s.readJSONOrRawCSV(w, r, ct)
}

func (s *Server) readJSONOrRawCSV(w http.ResponseWriter, r *http.Request, ct string) (io.Reader, bool, func(), bool) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		s.writeUploadParseErr(w, err)
		return nil, false, func() {}, false
	}
	if strings.Contains(ct, "json") {
		var in struct {
			CSV    string `json:"csv"`
			DryRun bool   `json:"dry_run"`
		}
		if jErr := json.Unmarshal(raw, &in); jErr != nil || strings.TrimSpace(in.CSV) == "" {
			http.Error(w, "csv is required", http.StatusBadRequest)
			return nil, false, func() {}, false
		}
		return strings.NewReader(in.CSV), in.DryRun, func() {}, true
	}
	return bytes.NewReader(raw), formFlag(r, "dry_run"), func() {}, true
}

func (s *Server) csvBulkOpts(userID int64, dryRun bool) migrateops.CSVBulkOptions {
	minLen, _, err := s.dir.GetMinPasswordLength()
	if err != nil || minLen < 1 {
		minLen = directory.DefaultMinPasswordLength
	}
	return migrateops.CSVBulkOptions{
		DryRun:            dryRun,
		MinPasswordLength: minLen,
		MaildirFor:        s.paths.MaildirFor,
		AllowedDomain:     s.domainWriteChecker(userID),
	}
}

func (s *Server) requireAnyDomainWrite(w http.ResponseWriter, r *http.Request) bool {
	perms := s.adminPerms(claimsOf(r).UserID)
	if hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermDomainAdmin, "*") {
		return true
	}
	for _, p := range perms {
		if p.Name == directory.PermDomainAdmin {
			return true
		}
	}
	http.Error(w, "forbidden: requires domain or system write administrator", http.StatusForbidden)
	return false
}

func (s *Server) handleBulkCreateUsers(w http.ResponseWriter, r *http.Request) {
	if !s.requireAnyDomainWrite(w, r) {
		return
	}
	rd, dryRun, cleanup, ok := s.readCSVUploadOrJSON(w, r)
	if !ok {
		return
	}
	defer cleanup()
	sum, err := migrateops.ImportUsersCSV(adminBulkDir{dir: s.dir, bridge: s.bridge, store: s.store}, rd, s.csvBulkOpts(claimsOf(r).UserID, dryRun))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, sum)
}

func (s *Server) handleBulkCreateAliases(w http.ResponseWriter, r *http.Request) {
	if !s.requireAnyDomainWrite(w, r) {
		return
	}
	rd, dryRun, cleanup, ok := s.readCSVUploadOrJSON(w, r)
	if !ok {
		return
	}
	defer cleanup()
	sum, err := migrateops.ImportAliasesCSV(adminBulkDir{dir: s.dir, bridge: s.bridge, store: s.store}, rd, s.csvBulkOpts(claimsOf(r).UserID, dryRun))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, sum)
}
