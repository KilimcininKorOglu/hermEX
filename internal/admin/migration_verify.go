package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/migrateops"
	"hermex/internal/objectstore"
)

type migrationVerifyReq struct {
	TargetEmail        string   `json:"target_email"`
	SourceKind         string   `json:"source_kind"`
	EndpointID         int64    `json:"endpoint_id"`
	JobID              int64    `json:"job_id"`
	SourceUser         string   `json:"source_user"`
	Host               string   `json:"host"`
	Port               int      `json:"port"`
	TLSMode            string   `json:"tls_mode"`
	VerifyTLS          *bool    `json:"verify_tls"`
	Password           string   `json:"password"`
	AuthMode           string   `json:"auth_mode"`
	AccessToken        string   `json:"access_token"`
	RefreshToken       string   `json:"refresh_token"`
	TokenURL           string   `json:"token_url"`
	ClientID           string   `json:"client_id"`
	ClientSecret       string   `json:"client_secret"`
	Scopes             string   `json:"scopes"`
	BaseURL            string   `json:"base_url"`
	PSTPath            string   `json:"pst_path"`
	FolderPrefix       string   `json:"folder_prefix"`
	Exclude            []string `json:"exclude"`
	Deep               bool     `json:"deep"`
	SizeToleranceBytes int64    `json:"size_tolerance_bytes"`
	SizeTolerancePct   float64  `json:"size_tolerance_pct"`
}

func (s *Server) handleVerifyMigration(w http.ResponseWriter, r *http.Request) {
	in, pstBytes, status, err := decodeMigrationVerifyRequest(w, r, s.effectiveMigrationSettings().MaxUploadBytes)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	u, status, err := s.loadScopedTargetUser(claimsOf(r).UserID, in.TargetEmail)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	ver, rep, status, err := s.executeMigrationVerification(r.Context(), claimsOf(r).UserID, claimsOf(r).Login, u, in, pstBytes)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	s.auditAction(r, "migration_verify", logging.Fields{
		"verification_id": ver.ID, "target": u.Username, "source_kind": ver.SourceKind, "status": ver.Status,
	})
	writeJSON(w, map[string]any{"verification": ver, "report": rep})
}

func decodeMigrationVerifyRequest(w http.ResponseWriter, r *http.Request, maxUpload int64) (migrationVerifyReq, []byte, int, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		return decodeVerifyMultipart(w, r, maxUpload)
	}
	var in migrationVerifyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		return migrationVerifyReq{}, nil, http.StatusBadRequest, errors.New("invalid request")
	}
	if strings.TrimSpace(in.PSTPath) != "" {
		return migrationVerifyReq{}, nil, http.StatusBadRequest, errors.New("server-side pst_path is not allowed over HTTP; upload a PST file via multipart/form-data")
	}
	return in, nil, http.StatusOK, nil
}

func decodeVerifyMultipart(w http.ResponseWriter, r *http.Request, maxUpload int64) (migrationVerifyReq, []byte, int, error) {
	if maxUpload <= 0 {
		maxUpload = directory.DefaultMigrationMaxUploadBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+(1<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		if isMaxBytesErr(err) {
			return migrationVerifyReq{}, nil, http.StatusRequestEntityTooLarge, errors.New("uploaded PST exceeds max upload limit")
		}
		return migrationVerifyReq{}, nil, http.StatusBadRequest, errors.New("invalid multipart request")
	}
	in := verifyReqFromForm(r)
	file, _, err := r.FormFile("file")
	if errors.Is(err, http.ErrMissingFile) {
		return in, nil, http.StatusOK, nil
	}
	if err != nil {
		return migrationVerifyReq{}, nil, http.StatusBadRequest, errors.New("could not read uploaded PST file")
	}
	defer func() {
		if cErr := file.Close(); cErr != nil {
			return
		}
	}()
	data, rErr := io.ReadAll(io.LimitReader(file, maxUpload+1))
	if rErr != nil {
		return migrationVerifyReq{}, nil, http.StatusBadRequest, errors.New("failed to read uploaded file")
	}
	if int64(len(data)) > maxUpload {
		return migrationVerifyReq{}, nil, http.StatusRequestEntityTooLarge, errors.New("uploaded PST exceeds max upload limit")
	}
	return in, data, http.StatusOK, nil
}

func verifyReqFromForm(r *http.Request) migrationVerifyReq {
	tolBytes, bErr := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("size_tolerance_bytes")), 10, 64)
	if bErr != nil || tolBytes < 0 {
		tolBytes = 0
	}
	tolPct, pErr := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("size_tolerance_pct")), 64)
	if pErr != nil || tolPct < 0 {
		tolPct = 0
	}
	return migrationVerifyReq{
		TargetEmail:        r.PostFormValue("target_email"),
		SourceKind:         r.PostFormValue("source_kind"),
		EndpointID:         int64(max(0, formIntNonNeg(r, "endpoint_id"))),
		JobID:              int64(max(0, formIntNonNeg(r, "job_id"))),
		SourceUser:         r.PostFormValue("source_user"),
		Host:               r.PostFormValue("host"),
		Port:               formIntNonNeg(r, "port"),
		TLSMode:            r.PostFormValue("tls_mode"),
		Password:           r.PostFormValue("password"),
		AuthMode:           r.PostFormValue("auth_mode"),
		AccessToken:        r.PostFormValue("access_token"),
		FolderPrefix:       r.PostFormValue("folder_prefix"),
		Deep:               r.PostFormValue("deep") == "1" || strings.EqualFold(r.PostFormValue("deep"), "true"),
		SizeToleranceBytes: tolBytes,
		SizeTolerancePct:   tolPct,
	}
}

func (s *Server) executeMigrationVerification(parent context.Context, actorID int64, actor string, u directory.UserDetail, in migrationVerifyReq, pstBytes []byte) (directory.MigrationVerification, migrateops.ParityReport, int, error) {
	startedAt := time.Now().UnixMilli()
	opts, status, err := s.resolveVerifyOptions(actorID, u, in, pstBytes)
	if err != nil {
		return directory.MigrationVerification{}, migrateops.ParityReport{}, status, err
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	rep, vErr := s.runVerificationAgainstTarget(ctx, u, opts)
	finishedAt := time.Now().UnixMilli()
	if vErr != nil {
		ver := buildErrorVerification(u, in, opts, vErr.Error(), actor, startedAt, finishedAt)
		if id, cErr := s.dir.CreateMigrationVerification(ver); cErr == nil {
			ver.ID = id
		}
		return ver, migrateops.ParityReport{}, http.StatusBadGateway, vErr
	}
	ver := buildCompletedVerification(u, in, rep, actor, startedAt, finishedAt)
	id, cErr := s.dir.CreateMigrationVerification(ver)
	if cErr != nil {
		return directory.MigrationVerification{}, migrateops.ParityReport{}, http.StatusInternalServerError, cErr
	}
	ver.ID = id
	return ver, rep, http.StatusOK, nil
}

func (s *Server) resolveVerifyOptions(actorID int64, u directory.UserDetail, in migrationVerifyReq, pstBytes []byte) (migrateops.VerifyOptions, int, error) {
	base := migrateops.VerifyOptions{
		TargetEmail:        u.Username,
		Deep:               in.Deep,
		SizeToleranceBytes: in.SizeToleranceBytes,
		SizeTolerancePct:   in.SizeTolerancePct,
		FolderPrefix:       strings.TrimSpace(in.FolderPrefix),
		Exclude:            in.Exclude,
	}
	if in.EndpointID > 0 {
		return s.verifyOptsFromEndpoint(actorID, u, in, base)
	}
	kind := strings.ToLower(strings.TrimSpace(in.SourceKind))
	if kind == "" && len(pstBytes) > 0 {
		kind = directory.MigrationVerifySourcePST
	}
	if !directory.ValidMigrationVerifySource(kind) {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("unsupported source_kind (allowed: imap, m365_graph, google_workspace, pst)")
	}
	return s.verifyOptsInline(kind, in, pstBytes, base)
}

func (s *Server) verifyOptsFromEndpoint(actorID int64, u directory.UserDetail, in migrationVerifyReq, base migrateops.VerifyOptions) (migrateops.VerifyOptions, int, error) {
	ep, found, err := s.dir.GetMigrationEndpointWithSecrets(in.EndpointID)
	if err != nil {
		return migrateops.VerifyOptions{}, http.StatusInternalServerError, err
	}
	if !found {
		return migrateops.VerifyOptions{}, http.StatusNotFound, errors.New("migration endpoint not found")
	}
	if !endpointReadAllowed(s.adminPerms(actorID), ep.DomainID) || (ep.DomainID > 0 && ep.DomainID != u.DomainID) {
		return migrateops.VerifyOptions{}, http.StatusForbidden, errors.New("forbidden: endpoint outside administrative scope")
	}
	opts, oErr := migrateops.BuildVerifyOptionsFromEndpoint(ep, in.SourceUser, in.AccessToken, s.allowInternalSources(), base)
	if oErr != nil {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, oErr
	}
	return opts, http.StatusOK, nil
}

func (s *Server) verifyOptsInline(kind string, in migrationVerifyReq, pstBytes []byte, base migrateops.VerifyOptions) (migrateops.VerifyOptions, int, error) {
	base.SourceKind = kind
	allowInternal := s.allowInternalSources()
	switch kind {
	case directory.MigrationVerifySourcePST:
		if len(pstBytes) == 0 {
			return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("PST upload file is required for source_kind=pst")
		}
		base.SourceRef = "uploaded.pst"
		base.PSTReader = bytes.NewReader(pstBytes)
		base.PSTSize = int64(len(pstBytes))
		return base, http.StatusOK, nil
	case directory.MigrationVerifySourceIMAP:
		return buildInlineIMAPVerifyOpts(in, allowInternal, base)
	case directory.MigrationVerifySourceGraph:
		return buildInlineGraphVerifyOpts(in, allowInternal, base)
	case directory.MigrationVerifySourceGoogle:
		return buildInlineGoogleVerifyOpts(in, allowInternal, base)
	default:
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("unsupported source_kind")
	}
}

func buildInlineIMAPVerifyOpts(in migrationVerifyReq, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, int, error) {
	if strings.TrimSpace(in.Host) == "" || strings.TrimSpace(in.SourceUser) == "" {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("host and source_user are required for IMAP verification")
	}
	port := in.Port
	if port <= 0 {
		port = 993
	}
	tlsMode := firstNonEmpty(in.TLSMode, "ssl")
	tp, err := buildInlineTokenProvider(in, allowInternal)
	if err != nil {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, err
	}
	base.SourceRef = strings.TrimSpace(in.Host)
	base.IMAP = migrateops.IMAPSyncConfig{
		Host:          strings.TrimSpace(in.Host),
		Port:          port,
		TLSMode:       tlsMode,
		VerifyTLS:     boolPtrOr(in.VerifyTLS, true),
		User:          strings.TrimSpace(in.SourceUser),
		Pass:          in.Password,
		AuthMode:      firstNonEmpty(in.AuthMode, directory.MigrationAuthPassword),
		AccessToken:   in.AccessToken,
		TokenSource:   tp,
		AllowInternal: allowInternal,
	}
	return base, http.StatusOK, nil
}

func buildInlineGraphVerifyOpts(in migrationVerifyReq, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, int, error) {
	if strings.TrimSpace(in.SourceUser) == "" {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("source_user is required for Graph verification")
	}
	tp, err := buildInlineTokenProvider(in, allowInternal)
	if err != nil || tp == nil {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("valid OAuth credentials are required for Graph verification")
	}
	base.SourceRef = firstNonEmpty(in.BaseURL, "m365_graph")
	base.Graph = migrateops.GraphConfig{
		BaseURL:       strings.TrimSpace(in.BaseURL),
		SourceUser:    strings.TrimSpace(in.SourceUser),
		TokenSource:   tp,
		VerifyTLS:     boolPtrOr(in.VerifyTLS, true),
		AllowInternal: allowInternal,
	}
	return base, http.StatusOK, nil
}

func buildInlineGoogleVerifyOpts(in migrationVerifyReq, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, int, error) {
	if strings.TrimSpace(in.SourceUser) == "" {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("source_user is required for Google verification")
	}
	tp, err := buildInlineTokenProvider(in, allowInternal)
	if err != nil || tp == nil {
		return migrateops.VerifyOptions{}, http.StatusBadRequest, errors.New("valid OAuth credentials are required for Google verification")
	}
	base.SourceRef = firstNonEmpty(in.BaseURL, "google_workspace")
	base.Google = migrateops.GoogleConfig{
		GmailBaseURL:  strings.TrimSpace(in.BaseURL),
		SourceUser:    strings.TrimSpace(in.SourceUser),
		TokenSource:   tp,
		VerifyTLS:     boolPtrOr(in.VerifyTLS, true),
		AllowInternal: allowInternal,
	}
	return base, http.StatusOK, nil
}

func buildInlineTokenProvider(in migrationVerifyReq, allowInternal bool) (*migrateops.TokenProvider, error) {
	if strings.TrimSpace(in.AccessToken) == "" && strings.TrimSpace(in.RefreshToken) == "" && strings.TrimSpace(in.ClientSecret) == "" {
		return nil, nil
	}
	return migrateops.NewTokenProvider(migrateops.OAuthConfig{
		Mode:          in.AuthMode,
		TokenURL:      in.TokenURL,
		ClientID:      in.ClientID,
		ClientSecret:  in.ClientSecret,
		RefreshToken:  in.RefreshToken,
		AccessToken:   in.AccessToken,
		Scopes:        in.Scopes,
		VerifyTLS:     boolPtrOr(in.VerifyTLS, true),
		AllowInternal: allowInternal,
	})
}

func (s *Server) runVerificationAgainstTarget(ctx context.Context, u directory.UserDetail, opts migrateops.VerifyOptions) (migrateops.ParityReport, error) {
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		opts.TargetSnapshotFunc = func(c context.Context, deep bool, mode string) (objectstore.ParitySnapshot, error) {
			return s.bridge.AdminMigrationSnapshot(c, nodeID, u.Maildir, deep, mode)
		}
		return migrateops.VerifyMigration(ctx, nil, opts)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return migrateops.ParityReport{}, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "verify.store_close", logging.Fields{"email": u.Username, "err": cErr.Error()})
		}
	}()
	return migrateops.VerifyMigration(ctx, st, opts)
}

func buildCompletedVerification(u directory.UserDetail, in migrationVerifyReq, rep migrateops.ParityReport, actor string, startedAt, finishedAt int64) directory.MigrationVerification {
	raw, err := json.Marshal(rep)
	if err != nil {
		raw = []byte("{}")
	}
	return directory.MigrationVerification{
		DomainID:           u.DomainID,
		JobID:              in.JobID,
		EndpointID:         in.EndpointID,
		SourceKind:         rep.SourceKind,
		SourceRef:          rep.SourceRef,
		TargetEmail:        u.Username,
		Status:             rep.Status,
		Passed:             rep.Passed,
		DeepMode:           rep.DeepMode,
		SizeToleranceBytes: rep.SizeToleranceBytes,
		SizeTolerancePct:   rep.SizeTolerancePct,
		FoldersMatched:     rep.FoldersMatched,
		FoldersMissing:     rep.FoldersMissing,
		FoldersExtra:       rep.FoldersExtra,
		MessagesMatched:    rep.MessagesMatched,
		MessagesMissing:    rep.MessagesMissing,
		MessagesExtra:      rep.MessagesExtra,
		HashMismatches:     rep.HashMismatches,
		SizeMismatches:     rep.SizeMismatches,
		SourceBytes:        rep.SourceBytes,
		TargetBytes:        rep.TargetBytes,
		ReportJSON:         string(raw),
		Actor:              actor,
		StartedAt:          startedAt,
		FinishedAt:         finishedAt,
	}
}

func buildErrorVerification(u directory.UserDetail, in migrationVerifyReq, opts migrateops.VerifyOptions, errMsg, actor string, startedAt, finishedAt int64) directory.MigrationVerification {
	return directory.MigrationVerification{
		DomainID:           u.DomainID,
		JobID:              in.JobID,
		EndpointID:         in.EndpointID,
		SourceKind:         opts.SourceKind,
		SourceRef:          opts.SourceRef,
		TargetEmail:        u.Username,
		Status:             directory.MigrationVerifyStatusError,
		Passed:             false,
		DeepMode:           opts.Deep,
		SizeToleranceBytes: opts.SizeToleranceBytes,
		SizeTolerancePct:   opts.SizeTolerancePct,
		ReportJSON:         "{}",
		ErrorMessage:       errMsg,
		Actor:              actor,
		StartedAt:          startedAt,
		FinishedAt:         finishedAt,
	}
}

func (s *Server) handleListMigrationVerifications(w http.ResponseWriter, r *http.Request) {
	all, ids := s.scopedReadDomains(claimsOf(r).UserID)
	lim, lErr := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if lErr != nil || lim <= 0 {
		lim = 100
	}
	var jobID int64
	if rawJob := strings.TrimSpace(r.URL.Query().Get("job_id")); rawJob != "" {
		parsed, err := strconv.ParseInt(rawJob, 10, 64)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid job_id", http.StatusBadRequest)
			return
		}
		jobID = parsed
	}
	rows, err := s.dir.ListMigrationVerifications(directory.MigrationVerificationFilter{
		DomainIDs:   domainIDList(ids),
		AllDomains:  all,
		TargetEmail: r.URL.Query().Get("target_email"),
		JobID:       jobID,
		Limit:       lim,
	})
	if err != nil {
		s.fail(w, "could not list migration verifications", err, http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []directory.MigrationVerification{}
	}
	writeJSON(w, rows)
}

func (s *Server) loadScopedVerification(w http.ResponseWriter, r *http.Request, write bool) (directory.MigrationVerification, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid verification id", http.StatusBadRequest)
		return directory.MigrationVerification{}, false
	}
	ver, found, err := s.dir.GetMigrationVerification(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.MigrationVerification{}, false
	}
	if !found {
		http.Error(w, "verification not found", http.StatusNotFound)
		return directory.MigrationVerification{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, ver.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, ver.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: verification outside administrative scope", http.StatusForbidden)
		return directory.MigrationVerification{}, false
	}
	return ver, true
}

func (s *Server) handleGetMigrationVerification(w http.ResponseWriter, r *http.Request) {
	ver, ok := s.loadScopedVerification(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, ver)
}

func (s *Server) handleDeleteMigrationVerification(w http.ResponseWriter, r *http.Request) {
	ver, ok := s.loadScopedVerification(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteMigrationVerification(ver.ID)
	if err != nil {
		s.fail(w, "could not delete verification", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "verification not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"deleted": true, "id": ver.ID})
}

func (s *Server) handleUIVerifyMigration(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	in, pstBytes, _, err := decodeMigrationVerifyRequest(w, r, s.effectiveMigrationSettings().MaxUploadBytes)
	if err != nil {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.verifyFailed", err)))
		return
	}
	u, errKey := s.uiWriteScopedTargetUser(cl.UserID, in.TargetEmail)
	if errKey != "" {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, errorNotice(errKey)))
		return
	}
	ver, _, _, vErr := s.executeMigrationVerification(r.Context(), cl.UserID, cl.Login, u, in, pstBytes)
	if vErr != nil {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.verifyFailed", vErr)))
		return
	}
	notice := okNotice("migration.verifyPass")
	if !ver.Passed {
		notice = errorNotice(msg("migration.verifyDrift", fmt.Sprintf("%d", ver.MessagesMissing+ver.MessagesExtra+ver.HashMismatches+ver.SizeMismatches)))
	}
	s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, notice))
}

func (s *Server) handleUIDeleteMigrationVerification(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.verifyNotFound")))
		return
	}
	ver, found, err := s.dir.GetMigrationVerification(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), ver.DomainID) {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if _, dErr := s.dir.DeleteMigrationVerification(id); dErr != nil {
		s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.verifyDeleteFailed", dErr)))
		return
	}
	s.render(w, r, "migration-verify-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.verifyDeleted")))
}
