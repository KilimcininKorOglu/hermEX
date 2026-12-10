package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/migrateops"
)

type migrationEndpointReq struct {
	Name                string `json:"name"`
	Provider            string `json:"provider"`
	DomainID            int64  `json:"domain_id"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	TLSMode             string `json:"tls_mode"`
	VerifyTLS           *bool  `json:"verify_tls"`
	EndpointURL         string `json:"endpoint_url"`
	TenantID            string `json:"tenant_id"`
	ClientID            string `json:"client_id"`
	ClientSecret        string `json:"client_secret"`
	TokenURL            string `json:"token_url"`
	Scopes              string `json:"scopes"`
	AuthMode            string `json:"auth_mode"`
	ServiceAccountJSON  string `json:"service_account_json"`
	ServiceAccountEmail string `json:"service_account_email"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	OptionsJSON         string `json:"options_json"`
	Enabled             *bool  `json:"enabled"`
}

type migrationBatchReq struct {
	Name                string                            `json:"name"`
	EndpointID          int64                             `json:"endpoint_id"`
	DomainID            int64                             `json:"domain_id"`
	SyncIntervalMinutes int                               `json:"sync_interval_minutes"`
	CutoverAt           int64                             `json:"cutover_at"`
	AutoCutover         bool                              `json:"auto_cutover"`
	SyncMail            *bool                             `json:"sync_mail"`
	SyncCalendar        *bool                             `json:"sync_calendar"`
	SyncContacts        *bool                             `json:"sync_contacts"`
	SyncTasks           *bool                             `json:"sync_tasks"`
	SyncRules           *bool                             `json:"sync_rules"`
	SyncPermissions     *bool                             `json:"sync_permissions"`
	SyncPublicFolders   *bool                             `json:"sync_public_folders"`
	MirrorDeletes       bool                              `json:"mirror_deletes"`
	UpdateExisting      *bool                             `json:"update_existing"`
	DryRun              bool                              `json:"dry_run"`
	Mappings            []directory.MigrationBatchMapping `json:"mappings"`
}

type cloudMigrationReq struct {
	EndpointID          int64    `json:"endpoint_id"`
	SourceUser          string   `json:"source_user"`
	TargetEmail         string   `json:"target_email"`
	SyncIntervalMinutes int      `json:"sync_interval_minutes"`
	CutoverAt           int64    `json:"cutover_at"`
	SharedMailboxes     []string `json:"shared_mailboxes"`
	SyncMail            *bool    `json:"sync_mail"`
	SyncCalendar        *bool    `json:"sync_calendar"`
	SyncContacts        *bool    `json:"sync_contacts"`
	SyncTasks           *bool    `json:"sync_tasks"`
	SyncRules           *bool    `json:"sync_rules"`
	SyncPermissions     *bool    `json:"sync_permissions"`
	SyncPublicFolders   *bool    `json:"sync_public_folders"`
	MirrorDeletes       bool     `json:"mirror_deletes"`
	UpdateExisting      *bool    `json:"update_existing"`
	DryRun              bool     `json:"dry_run"`
}

func boolPtrOr(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

func (s *Server) allowInternalSources() bool {
	st, ok, err := s.dir.GetFetchSettings()
	return err == nil && ok && st.AllowInternalSources
}

func (s *Server) wakeMigrationWorker() {
	if s.migrationMgr != nil {
		s.migrationMgr.Wake()
	}
}

func endpointReadAllowed(perms []directory.Permission, domainID int64) bool {
	if domainID <= 0 {
		return isSystemAdminPerms(perms) || hasPerm(perms, directory.PermSystemAdminRO, "")
	}
	return domainReadAllowed(perms, domainID)
}

func endpointWriteAllowed(perms []directory.Permission, domainID int64) bool {
	if domainID <= 0 {
		return isSystemAdminPerms(perms)
	}
	return domainWriteAllowed(perms, domainID)
}

func isSystemAdminPerms(perms []directory.Permission) bool {
	return hasPerm(perms, directory.PermSystemAdmin, "")
}

func buildEndpointFromReq(in migrationEndpointReq, createdBy string) directory.MigrationEndpoint {
	return directory.MigrationEndpoint{
		Name:                strings.TrimSpace(in.Name),
		Provider:            strings.TrimSpace(in.Provider),
		DomainID:            in.DomainID,
		Host:                strings.TrimSpace(in.Host),
		Port:                in.Port,
		TLSMode:             strings.TrimSpace(in.TLSMode),
		VerifyTLS:           boolPtrOr(in.VerifyTLS, true),
		EndpointURL:         strings.TrimSpace(in.EndpointURL),
		TenantID:            strings.TrimSpace(in.TenantID),
		ClientID:            strings.TrimSpace(in.ClientID),
		ClientSecret:        in.ClientSecret,
		TokenURL:            strings.TrimSpace(in.TokenURL),
		Scopes:              strings.TrimSpace(in.Scopes),
		AuthMode:            strings.TrimSpace(in.AuthMode),
		ServiceAccountJSON:  in.ServiceAccountJSON,
		ServiceAccountEmail: strings.TrimSpace(in.ServiceAccountEmail),
		Username:            strings.TrimSpace(in.Username),
		Password:            in.Password,
		OptionsJSON:         strings.TrimSpace(in.OptionsJSON),
		Enabled:             boolPtrOr(in.Enabled, true),
		CreatedBy:           createdBy,
	}
}

func (s *Server) handleListMigrationEndpoints(w http.ResponseWriter, r *http.Request) {
	all, ids := s.scopedReadDomains(claimsOf(r).UserID)
	eps, err := s.dir.ListMigrationEndpoints(domainIDList(ids), all)
	if err != nil {
		s.fail(w, "could not list migration endpoints", err, http.StatusInternalServerError)
		return
	}
	if eps == nil {
		eps = []directory.MigrationEndpoint{}
	}
	writeJSON(w, eps)
}

func (s *Server) handleCreateMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	var in migrationEndpointReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	if !endpointWriteAllowed(perms, in.DomainID) {
		http.Error(w, "forbidden: endpoint domain outside administrative scope", http.StatusForbidden)
		return
	}
	if in.DomainID > 0 {
		if _, found, err := s.dir.GetDomain(in.DomainID); err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		} else if !found {
			http.Error(w, "domain not found", http.StatusNotFound)
			return
		}
	}
	ep := buildEndpointFromReq(in, claimsOf(r).Login)
	id, err := s.dir.CreateMigrationEndpoint(ep)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, found, gErr := s.dir.GetMigrationEndpoint(id)
	if gErr != nil || !found {
		writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) loadScopedEndpoint(w http.ResponseWriter, r *http.Request, write bool) (directory.MigrationEndpoint, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid endpoint id", http.StatusBadRequest)
		return directory.MigrationEndpoint{}, false
	}
	ep, found, err := s.dir.GetMigrationEndpoint(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.MigrationEndpoint{}, false
	}
	if !found {
		http.Error(w, "migration endpoint not found", http.StatusNotFound)
		return directory.MigrationEndpoint{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := endpointReadAllowed(perms, ep.DomainID)
	if write {
		allowed = endpointWriteAllowed(perms, ep.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: endpoint outside administrative scope", http.StatusForbidden)
		return directory.MigrationEndpoint{}, false
	}
	return ep, true
}

func (s *Server) handleGetMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.loadScopedEndpoint(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, ep)
}

func (s *Server) handleUpdateMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadScopedEndpoint(w, r, true)
	if !ok {
		return
	}
	var in migrationEndpointReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ep, code, err := s.prepareEndpointUpdate(claimsOf(r).UserID, cur, in)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	updated, err := s.dir.UpdateMigrationEndpoint(ep)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "migration endpoint not found", http.StatusNotFound)
		return
	}
	out, found, gErr := s.dir.GetMigrationEndpoint(cur.ID)
	if gErr != nil || !found {
		writeJSON(w, map[string]any{"id": cur.ID})
		return
	}
	writeJSON(w, out)
}

func (s *Server) prepareEndpointUpdate(actorID int64, cur directory.MigrationEndpoint, in migrationEndpointReq) (directory.MigrationEndpoint, int, error) {
	perms := s.adminPerms(actorID)
	if in.DomainID != cur.DomainID && !endpointWriteAllowed(perms, in.DomainID) {
		return directory.MigrationEndpoint{}, http.StatusForbidden, errors.New("forbidden: target domain outside administrative scope")
	}
	ep := buildEndpointFromReq(in, cur.CreatedBy)
	ep.ID = cur.ID
	if in.VerifyTLS == nil {
		ep.VerifyTLS = cur.VerifyTLS
	}
	if in.Enabled == nil {
		ep.Enabled = cur.Enabled
	}
	return ep, http.StatusOK, nil
}

func (s *Server) handleDeleteMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	ep, ok := s.loadScopedEndpoint(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteMigrationEndpoint(ep.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !deleted {
		http.Error(w, "migration endpoint not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"deleted": true, "id": ep.ID})
}

func (s *Server) handleTestMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	epMeta, ok := s.loadScopedEndpoint(w, r, true)
	if !ok {
		return
	}
	epFull, found, err := s.dir.GetMigrationEndpointWithSecrets(epMeta.ID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "migration endpoint not found", http.StatusNotFound)
		return
	}
	info, testErr := migrateops.TestEndpointConnectivity(r.Context(), epFull, s.allowInternalSources())
	if testErr != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"ok": false, "error": testErr.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "details": info})
}

func (s *Server) handleListMigrationBatches(w http.ResponseWriter, r *http.Request) {
	all, ids := s.scopedReadDomains(claimsOf(r).UserID)
	batches, err := s.dir.ListMigrationBatches(domainIDList(ids), all)
	if err != nil {
		s.fail(w, "could not list migration batches", err, http.StatusInternalServerError)
		return
	}
	if batches == nil {
		batches = []directory.MigrationBatch{}
	}
	writeJSON(w, batches)
}

func (s *Server) handleCreateMigrationBatch(w http.ResponseWriter, r *http.Request) {
	var in migrationBatchReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	batch, mappings, status, err := s.validateBatchRequest(claimsOf(r).UserID, claimsOf(r).Login, in)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	id, err := s.dir.CreateMigrationBatch(batch, mappings)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.wakeMigrationWorker()
	detail, found, gErr := s.dir.GetMigrationBatch(id)
	if gErr != nil || !found {
		writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, detail)
}

func (s *Server) validateBatchRequest(actorID int64, login string, in migrationBatchReq) (directory.MigrationBatch, []directory.MigrationBatchMapping, int, error) {
	if strings.TrimSpace(in.Name) == "" || in.EndpointID <= 0 || len(in.Mappings) == 0 {
		return directory.MigrationBatch{}, nil, http.StatusBadRequest, errors.New("name, endpoint_id, and at least one mapping are required")
	}
	ep, status, err := s.loadEnabledEndpoint(in.EndpointID)
	if err != nil {
		return directory.MigrationBatch{}, nil, status, err
	}
	domainID, mappings, status, err := s.validateBatchMappingsAndDomain(actorID, in.DomainID, ep, in.Mappings)
	if err != nil {
		return directory.MigrationBatch{}, nil, status, err
	}
	return buildBatchModel(domainID, login, in), mappings, http.StatusOK, nil
}

func (s *Server) loadEnabledEndpoint(id int64) (directory.MigrationEndpoint, int, error) {
	ep, found, err := s.dir.GetMigrationEndpoint(id)
	if err != nil {
		return directory.MigrationEndpoint{}, http.StatusInternalServerError, err
	}
	if !found {
		return directory.MigrationEndpoint{}, http.StatusNotFound, errors.New("migration endpoint not found")
	}
	if !ep.Enabled {
		return directory.MigrationEndpoint{}, http.StatusBadRequest, errors.New("migration endpoint is disabled")
	}
	return ep, http.StatusOK, nil
}

func (s *Server) validateBatchMappingsAndDomain(actorID, reqDomainID int64, ep directory.MigrationEndpoint, raw []directory.MigrationBatchMapping) (int64, []directory.MigrationBatchMapping, int, error) {
	domainID := reqDomainID
	clean := make([]directory.MigrationBatchMapping, 0, len(raw))
	for _, m := range raw {
		cleanMap, nextDom, status, err := s.resolveSingleBatchMapping(domainID, m)
		if err != nil {
			return 0, nil, status, err
		}
		domainID = nextDom
		clean = append(clean, cleanMap)
	}
	if !domainWriteAllowed(s.adminPerms(actorID), domainID) {
		return 0, nil, http.StatusForbidden, errors.New("forbidden: batch domain outside administrative scope")
	}
	if ep.DomainID > 0 && ep.DomainID != domainID {
		return 0, nil, http.StatusForbidden, errors.New("forbidden: endpoint belongs to another domain")
	}
	return domainID, clean, http.StatusOK, nil
}

func (s *Server) resolveSingleBatchMapping(domainID int64, m directory.MigrationBatchMapping) (directory.MigrationBatchMapping, int64, int, error) {
	src := strings.TrimSpace(m.SourceUser)
	dst := strings.TrimSpace(strings.ToLower(m.TargetEmail))
	if src == "" || dst == "" {
		return directory.MigrationBatchMapping{}, 0, http.StatusBadRequest, errors.New("each mapping requires source_user and target_email")
	}
	u, found, err := s.dir.GetUser(dst)
	if err != nil {
		return directory.MigrationBatchMapping{}, 0, http.StatusInternalServerError, err
	}
	if !found {
		return directory.MigrationBatchMapping{}, 0, http.StatusNotFound, fmt.Errorf("target user %q not found", dst)
	}
	if domainID == 0 {
		domainID = u.DomainID
	} else if u.DomainID != domainID {
		return directory.MigrationBatchMapping{}, 0, http.StatusBadRequest, fmt.Errorf("target user %q belongs to a different domain", dst)
	}
	return directory.MigrationBatchMapping{SourceUser: src, TargetEmail: u.Username}, domainID, http.StatusOK, nil
}

func buildBatchModel(domainID int64, login string, in migrationBatchReq) directory.MigrationBatch {
	return directory.MigrationBatch{
		Name:                strings.TrimSpace(in.Name),
		EndpointID:          in.EndpointID,
		DomainID:            domainID,
		SyncIntervalMinutes: max(0, in.SyncIntervalMinutes),
		CutoverAt:           max(0, in.CutoverAt),
		AutoCutover:         in.AutoCutover || in.CutoverAt > 0,
		SyncMail:            boolPtrOr(in.SyncMail, true),
		SyncCalendar:        boolPtrOr(in.SyncCalendar, true),
		SyncContacts:        boolPtrOr(in.SyncContacts, true),
		SyncTasks:           boolPtrOr(in.SyncTasks, true),
		SyncRules:           boolPtrOr(in.SyncRules, true),
		SyncPermissions:     boolPtrOr(in.SyncPermissions, true),
		SyncPublicFolders:   boolPtrOr(in.SyncPublicFolders, true),
		MirrorDeletes:       in.MirrorDeletes,
		UpdateExisting:      boolPtrOr(in.UpdateExisting, true),
		DryRun:              in.DryRun,
		CreatedBy:           login,
	}
}

func (s *Server) loadScopedBatch(w http.ResponseWriter, r *http.Request, write bool) (directory.MigrationBatchDetail, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid batch id", http.StatusBadRequest)
		return directory.MigrationBatchDetail{}, false
	}
	detail, found, err := s.dir.GetMigrationBatch(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.MigrationBatchDetail{}, false
	}
	if !found {
		http.Error(w, "migration batch not found", http.StatusNotFound)
		return directory.MigrationBatchDetail{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, detail.Batch.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, detail.Batch.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: batch outside administrative scope", http.StatusForbidden)
		return directory.MigrationBatchDetail{}, false
	}
	return detail, true
}

func (s *Server) handleGetMigrationBatch(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, detail)
}

func (s *Server) handleTriggerMigrationBatchDelta(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	queued, err := s.dir.TriggerMigrationBatchDelta(detail.Batch.ID)
	if err != nil {
		s.fail(w, "could not trigger batch delta", err, http.StatusInternalServerError)
		return
	}
	s.wakeMigrationWorker()
	updated, found, gErr := s.dir.GetMigrationBatch(detail.Batch.ID)
	if gErr == nil && found {
		writeJSON(w, map[string]any{"queued": queued, "detail": updated})
		return
	}
	writeJSON(w, map[string]any{"queued": queued, "id": detail.Batch.ID})
}

func decodeOptionalCutoverAt(r *http.Request) (int64, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return 0, nil
	}
	var in struct {
		CutoverAt int64 `json:"cutover_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	return max(0, in.CutoverAt), nil
}

func (s *Server) handleTriggerMigrationBatchCutover(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	cutoverAt, err := decodeOptionalCutoverAt(r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	queued, err := s.dir.TriggerMigrationBatchCutover(detail.Batch.ID, cutoverAt)
	if err != nil {
		s.fail(w, "could not trigger batch cutover", err, http.StatusInternalServerError)
		return
	}
	s.wakeMigrationWorker()
	updated, found, gErr := s.dir.GetMigrationBatch(detail.Batch.ID)
	if gErr == nil && found {
		writeJSON(w, map[string]any{"queued": queued, "detail": updated})
		return
	}
	writeJSON(w, map[string]any{"queued": queued, "id": detail.Batch.ID})
}

func (s *Server) handlePauseMigrationBatch(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	changed, err := s.dir.PauseMigrationBatch(detail.Batch.ID)
	if err != nil {
		s.fail(w, "could not pause batch", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"paused": changed, "id": detail.Batch.ID})
}

func (s *Server) handleResumeMigrationBatch(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	changed, err := s.dir.ResumeMigrationBatch(detail.Batch.ID)
	if err != nil {
		s.fail(w, "could not resume batch", err, http.StatusInternalServerError)
		return
	}
	s.wakeMigrationWorker()
	writeJSON(w, map[string]any{"resumed": changed, "id": detail.Batch.ID})
}

func (s *Server) handleCancelMigrationBatch(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	changed, err := s.dir.CancelMigrationBatch(detail.Batch.ID)
	if err != nil {
		s.fail(w, "could not cancel batch", err, http.StatusInternalServerError)
		return
	}
	if s.migrationMgr != nil {
		for _, j := range detail.Jobs {
			s.migrationMgr.Cancel(j.ID)
		}
	}
	writeJSON(w, map[string]any{"cancelled": changed, "id": detail.Batch.ID})
}

func (s *Server) handleDeleteMigrationBatch(w http.ResponseWriter, r *http.Request) {
	detail, ok := s.loadScopedBatch(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteMigrationBatch(detail.Batch.ID)
	if err != nil {
		s.fail(w, "could not delete batch", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "migration batch not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"deleted": true, "id": detail.Batch.ID})
}

func (s *Server) handleStartCloudMigration(w http.ResponseWriter, r *http.Request) {
	var in cloudMigrationReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	job, status, err := s.buildCloudMigrationJob(claimsOf(r).UserID, claimsOf(r).Login, in)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	id, err := s.dir.CreateMigrationJob(job)
	if err != nil {
		s.fail(w, "could not queue cloud migration", err, http.StatusInternalServerError)
		return
	}
	s.wakeMigrationWorker()
	created, found, gErr := s.dir.GetMigrationJob(id)
	if gErr != nil || !found {
		writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id})
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) buildCloudMigrationJob(actorID int64, login string, in cloudMigrationReq) (directory.MigrationJob, int, error) {
	if in.EndpointID <= 0 || strings.TrimSpace(in.SourceUser) == "" || strings.TrimSpace(in.TargetEmail) == "" {
		return directory.MigrationJob{}, http.StatusBadRequest, errors.New("endpoint_id, source_user, and target_email are required")
	}
	u, status, err := s.loadScopedTargetUser(actorID, in.TargetEmail)
	if err != nil {
		return directory.MigrationJob{}, status, err
	}
	ep, status, err := s.loadEnabledEndpoint(in.EndpointID)
	if err != nil {
		return directory.MigrationJob{}, status, err
	}
	if ep.DomainID > 0 && ep.DomainID != u.DomainID {
		return directory.MigrationJob{}, http.StatusForbidden, errors.New("forbidden: endpoint belongs to another domain")
	}
	return assembleCloudJob(u, ep, in, login)
}

func (s *Server) loadScopedTargetUser(actorID int64, targetEmail string) (directory.UserDetail, int, error) {
	u, found, err := s.dir.GetUser(strings.TrimSpace(strings.ToLower(targetEmail)))
	if err != nil {
		return directory.UserDetail{}, http.StatusInternalServerError, err
	}
	if !found {
		return directory.UserDetail{}, http.StatusNotFound, errors.New("target user not found")
	}
	if !domainWriteAllowed(s.adminPerms(actorID), u.DomainID) {
		return directory.UserDetail{}, http.StatusForbidden, errors.New("forbidden: user domain outside administrative scope")
	}
	return u, http.StatusOK, nil
}

func assembleCloudJob(u directory.UserDetail, ep directory.MigrationEndpoint, in cloudMigrationReq, login string) (directory.MigrationJob, int, error) {
	kind := directory.MigrationProviderJobKind(ep.Provider)
	if kind == "" {
		return directory.MigrationJob{}, http.StatusBadRequest, errors.New("unsupported endpoint provider")
	}
	opts, err := marshalCloudJobOptions(in)
	if err != nil {
		return directory.MigrationJob{}, http.StatusInternalServerError, err
	}
	return directory.MigrationJob{
		Kind:                kind,
		Phase:               directory.MigrationPhaseInitial,
		DomainID:            u.DomainID,
		EndpointID:          ep.ID,
		TargetEmail:         u.Username,
		SourceHost:          firstNonEmpty(ep.EndpointURL, ep.Host),
		SourcePort:          ep.Port,
		SourceTLS:           ep.TLSMode,
		SourceVerify:        ep.VerifyTLS,
		SourceUser:          strings.TrimSpace(in.SourceUser),
		AuthMode:            ep.AuthMode,
		SyncIntervalMinutes: max(0, in.SyncIntervalMinutes),
		CutoverAt:           max(0, in.CutoverAt),
		NextSyncAt:          time.Now().Unix(),
		OptionsJSON:         opts,
		CreatedBy:           login,
	}, http.StatusOK, nil
}

func marshalCloudJobOptions(in cloudMigrationReq) (string, error) {
	b, err := json.Marshal(struct {
		DryRun            bool     `json:"dry_run,omitempty"`
		SharedMailboxes   []string `json:"shared_mailboxes,omitempty"`
		SyncMail          bool     `json:"sync_mail"`
		SyncCalendar      bool     `json:"sync_calendar"`
		SyncContacts      bool     `json:"sync_contacts"`
		SyncTasks         bool     `json:"sync_tasks"`
		SyncRules         bool     `json:"sync_rules"`
		SyncPermissions   bool     `json:"sync_permissions"`
		SyncPublicFolders bool     `json:"sync_public_folders"`
		MirrorDeletes     bool     `json:"mirror_deletes"`
		UpdateExisting    bool     `json:"update_existing"`
	}{
		DryRun:            in.DryRun,
		SharedMailboxes:   in.SharedMailboxes,
		SyncMail:          boolPtrOr(in.SyncMail, true),
		SyncCalendar:      boolPtrOr(in.SyncCalendar, true),
		SyncContacts:      boolPtrOr(in.SyncContacts, true),
		SyncTasks:         boolPtrOr(in.SyncTasks, true),
		SyncRules:         boolPtrOr(in.SyncRules, true),
		SyncPermissions:   boolPtrOr(in.SyncPermissions, true),
		SyncPublicFolders: boolPtrOr(in.SyncPublicFolders, true),
		MirrorDeletes:     in.MirrorDeletes,
		UpdateExisting:    boolPtrOr(in.UpdateExisting, true),
	})
	return string(b), err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func (s *Server) handleTriggerMigrationDelta(w http.ResponseWriter, r *http.Request) {
	job, ok := s.loadScopedJob(w, r, true)
	if !ok {
		return
	}
	okTrig, err := s.dir.TriggerMigrationDelta(job.ID)
	if err != nil {
		s.fail(w, "could not trigger migration delta", err, http.StatusInternalServerError)
		return
	}
	if !okTrig {
		http.Error(w, "migration job is not eligible for delta sync", http.StatusConflict)
		return
	}
	s.wakeMigrationWorker()
	updated, found, gErr := s.dir.GetMigrationJob(job.ID)
	if gErr == nil && found {
		writeJSON(w, updated)
		return
	}
	writeJSON(w, map[string]any{"triggered": true, "id": job.ID})
}

func (s *Server) handleTriggerMigrationCutover(w http.ResponseWriter, r *http.Request) {
	job, ok := s.loadScopedJob(w, r, true)
	if !ok {
		return
	}
	cutoverAt, err := decodeOptionalCutoverAt(r)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	okCut, err := s.dir.TriggerMigrationCutover(job.ID, cutoverAt)
	if err != nil {
		s.fail(w, "could not trigger migration cutover", err, http.StatusInternalServerError)
		return
	}
	if !okCut {
		http.Error(w, "migration job is already terminal", http.StatusConflict)
		return
	}
	s.wakeMigrationWorker()
	updated, found, gErr := s.dir.GetMigrationJob(job.ID)
	if gErr == nil && found {
		writeJSON(w, updated)
		return
	}
	writeJSON(w, map[string]any{"cutover": true, "id": job.ID})
}

func (s *Server) handleUICreateMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	domID := int64(max(0, formIntNonNeg(r, "domain_id")))
	if !endpointWriteAllowed(s.adminPerms(cl.UserID), domID) {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	in := migrationEndpointReq{
		Name:               r.PostFormValue("name"),
		Provider:           r.PostFormValue("provider"),
		DomainID:           domID,
		Host:               r.PostFormValue("host"),
		Port:               formIntNonNeg(r, "port"),
		TLSMode:            r.PostFormValue("tls_mode"),
		EndpointURL:        r.PostFormValue("endpoint_url"),
		TenantID:           r.PostFormValue("tenant_id"),
		ClientID:           r.PostFormValue("client_id"),
		ClientSecret:       r.PostFormValue("client_secret"),
		TokenURL:           r.PostFormValue("token_url"),
		Scopes:             r.PostFormValue("scopes"),
		AuthMode:           r.PostFormValue("auth_mode"),
		ServiceAccountJSON: r.PostFormValue("service_account_json"),
		Username:           r.PostFormValue("username"),
		Password:           r.PostFormValue("password"),
	}
	if _, err := s.dir.CreateMigrationEndpoint(buildEndpointFromReq(in, cl.Login)); err != nil {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.endpointSaveFailed", err)))
		return
	}
	s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.endpointSaved")))
}

func (s *Server) handleUITestMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.endpointNotFound")))
		return
	}
	ep, found, err := s.dir.GetMigrationEndpointWithSecrets(id)
	if err != nil || !found || !endpointWriteAllowed(s.adminPerms(cl.UserID), ep.DomainID) {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if _, tErr := migrateops.TestEndpointConnectivity(r.Context(), ep, s.allowInternalSources()); tErr != nil {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.endpointTestFailed", tErr)))
		return
	}
	s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.endpointTestOK")))
}

func (s *Server) handleUIDeleteMigrationEndpoint(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.endpointNotFound")))
		return
	}
	ep, found, err := s.dir.GetMigrationEndpoint(id)
	if err != nil || !found || !endpointWriteAllowed(s.adminPerms(cl.UserID), ep.DomainID) {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if _, dErr := s.dir.DeleteMigrationEndpoint(id); dErr != nil {
		s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.endpointDeleteFailed", dErr)))
		return
	}
	s.render(w, r, "migration-endpoints-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.endpointDeleted")))
}

func (s *Server) handleUICreateMigrationBatch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	epID := int64(max(0, formIntNonNeg(r, "endpoint_id")))
	mappings := parseBatchMappingsLines(r.PostFormValue("mappings"))
	mailOn := r.PostFormValue("sync_mail") != ""
	calOn := r.PostFormValue("sync_calendar") != ""
	contOn := r.PostFormValue("sync_contacts") != ""
	taskOn := r.PostFormValue("sync_tasks") != ""
	ruleOn := r.PostFormValue("sync_rules") != ""
	permOn := r.PostFormValue("sync_permissions") != ""
	pubOn := r.PostFormValue("sync_public_folders") != ""
	updOn := r.PostFormValue("update_existing") != ""
	in := migrationBatchReq{
		Name:                r.PostFormValue("name"),
		EndpointID:          epID,
		SyncIntervalMinutes: max(0, formIntNonNeg(r, "sync_interval_minutes")),
		SyncMail:            &mailOn,
		SyncCalendar:        &calOn,
		SyncContacts:        &contOn,
		SyncTasks:           &taskOn,
		SyncRules:           &ruleOn,
		SyncPermissions:     &permOn,
		SyncPublicFolders:   &pubOn,
		MirrorDeletes:       r.PostFormValue("mirror_deletes") != "",
		UpdateExisting:      &updOn,
		DryRun:              r.PostFormValue("dry_run") != "",
		Mappings:            mappings,
	}
	batch, cleanMap, httpStatus, err := s.validateBatchRequest(cl.UserID, cl.Login, in)
	if err != nil {
		errKey := "migration.batchFailed"
		if httpStatus == http.StatusForbidden {
			errKey = "migration.forbidden"
		}
		s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, s.failNotice(errKey, err)))
		return
	}
	if _, cErr := s.dir.CreateMigrationBatch(batch, cleanMap); cErr != nil {
		s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.batchFailed", cErr)))
		return
	}
	s.wakeMigrationWorker()
	s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.batchStarted")))
}

func parseBatchMappingsLines(raw string) []directory.MigrationBatchMapping {
	var out []directory.MigrationBatchMapping
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		src, dst, ok := strings.Cut(trimmed, ",")
		if !ok {
			out = append(out, directory.MigrationBatchMapping{SourceUser: trimmed, TargetEmail: trimmed})
			continue
		}
		out = append(out, directory.MigrationBatchMapping{SourceUser: strings.TrimSpace(src), TargetEmail: strings.TrimSpace(dst)})
	}
	return out
}

func (s *Server) uiBatchAction(w http.ResponseWriter, r *http.Request, action func(int64) error, noticeKey string) {
	cl, ok := s.uiScopedWriteAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.batchNotFound")))
		return
	}
	det, found, err := s.dir.GetMigrationBatch(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), det.Batch.DomainID) {
		s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, errorNotice("migration.forbidden")))
		return
	}
	if aErr := action(id); aErr != nil {
		s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.batchFailed", aErr)))
		return
	}
	s.render(w, r, "migration-batches-panel", s.migrationPageData(r, cl.UserID, okNotice(noticeKey)))
}

func (s *Server) handleUITriggerMigrationBatchDelta(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		if _, err := s.dir.TriggerMigrationBatchDelta(id); err != nil {
			return err
		}
		s.wakeMigrationWorker()
		return nil
	}, "migration.batchDeltaQueued")
}

func (s *Server) handleUITriggerMigrationBatchCutover(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		if _, err := s.dir.TriggerMigrationBatchCutover(id, 0); err != nil {
			return err
		}
		s.wakeMigrationWorker()
		return nil
	}, "migration.batchCutoverQueued")
}

func (s *Server) handleUIPauseMigrationBatch(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		_, err := s.dir.PauseMigrationBatch(id)
		return err
	}, "migration.batchPaused")
}

func (s *Server) handleUIResumeMigrationBatch(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		if _, err := s.dir.ResumeMigrationBatch(id); err != nil {
			return err
		}
		s.wakeMigrationWorker()
		return nil
	}, "migration.batchResumed")
}

func (s *Server) handleUICancelMigrationBatch(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		if det, found, gErr := s.dir.GetMigrationBatch(id); gErr == nil && found && s.migrationMgr != nil {
			for _, j := range det.Jobs {
				s.migrationMgr.Cancel(j.ID)
			}
		}
		_, err := s.dir.CancelMigrationBatch(id)
		return err
	}, "migration.batchCancelled")
}

func (s *Server) handleUIDeleteMigrationBatch(w http.ResponseWriter, r *http.Request) {
	s.uiBatchAction(w, r, func(id int64) error {
		_, err := s.dir.DeleteMigrationBatch(id)
		return err
	}, "migration.batchDeleted")
}

func (s *Server) handleUITriggerMigrationDelta(w http.ResponseWriter, r *http.Request) {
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
	if _, dErr := s.dir.TriggerMigrationDelta(id); dErr != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.startFailed", dErr)))
		return
	}
	s.wakeMigrationWorker()
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.deltaQueued")))
}

func (s *Server) handleUITriggerMigrationCutover(w http.ResponseWriter, r *http.Request) {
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
	if _, cErr := s.dir.TriggerMigrationCutover(id, 0); cErr != nil {
		s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, s.failNotice("migration.startFailed", cErr)))
		return
	}
	s.wakeMigrationWorker()
	s.render(w, r, "migration-jobs-panel", s.migrationPageData(r, cl.UserID, okNotice("migration.cutoverQueued")))
}
