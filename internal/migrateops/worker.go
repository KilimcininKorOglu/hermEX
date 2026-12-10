package migrateops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

const workerPollInterval = 2 * time.Second

// JobStore abstracts directory persistence for background IMAP migration jobs.
type JobStore interface {
	GetMigrationSettings() (directory.MigrationSettings, bool, error)
	GetFetchSettings() (directory.FetchSettings, bool, error)
	GetUser(email string) (directory.UserDetail, bool, error)
	ClaimNextMigrationJob() (directory.MigrationJob, bool, error)
	UpdateMigrationProgress(id int64, p directory.MigrationProgress) error
	FinishMigrationJob(id int64, status string, p directory.MigrationProgress, errSummary string) error
}

type nodeJobStore interface {
	ClaimNextMigrationJobForHomeserver(nodeID int) (directory.MigrationJob, bool, error)
}

type nodeStaleResetStore interface {
	ResetStaleRunningMigrationsForHomeserver(nodeID int) (int64, error)
}

type cloudJobStore interface {
	GetMigrationEndpointWithSecrets(id int64) (directory.MigrationEndpoint, bool, error)
	FinishMigrationCycle(id int64, status, phase string, p directory.MigrationProgress, watermarkJSON, reportJSON string, nextSyncAt int64, errSummary string) error
	RecomputeMigrationBatchStatus(batchID int64) error
	LookupMigrationItem(jobID int64, kind, sourceID string) (folderID, destObjectID int64, found bool, err error)
	UpsertMigrationItem(jobID int64, kind, sourceID string, folderID, destObjectID int64) error
	DeleteMigrationItem(jobID int64, kind, sourceID string) error
	GetDomain(id int64) (directory.DomainDetail, bool, error)
}

// Manager executes queued migration jobs concurrently up to the live
// DB-configured MaxConcurrentJobs limit and supports instant cancellation.
type Manager struct {
	store      JobStore
	wakeCh     chan struct{}
	nodeID     int
	nodeScoped bool
	podMove    PodMoveDeps
	pubFolders *publicfolder.Service
	mu         sync.Mutex
	active     map[int64]context.CancelFunc
}

// SetPodMoveDeps installs bridge and directory lock dependencies for pod_move jobs.
func (m *Manager) SetPodMoveDeps(bridge PodMoveBridge, moveStore PodMoveStore) {
	m.mu.Lock()
	m.podMove = PodMoveDeps{
		Users:     m.store,
		MoveStore: moveStore,
		Bridge:    bridge,
	}
	m.mu.Unlock()
}

// SetPublicFolderService installs public folder service dependencies for Exchange/M365 migration jobs.
func (m *Manager) SetPublicFolderService(svc *publicfolder.Service) {
	m.mu.Lock()
	m.pubFolders = svc
	m.mu.Unlock()
}

// SetNodeID restricts job claiming and startup stale recovery to the given backend pod ID.
func (m *Manager) SetNodeID(id int) {
	m.mu.Lock()
	m.nodeID = id
	m.nodeScoped = true
	m.mu.Unlock()
}

func (m *Manager) nodeScope() (int, bool) {
	m.mu.Lock()
	id, scoped := m.nodeID, m.nodeScoped
	m.mu.Unlock()
	return id, scoped
}

// NewManager constructs a migration worker manager backed by store.
func NewManager(store JobStore) *Manager {
	return &Manager{
		store:  store,
		wakeCh: make(chan struct{}, 1),
		active: map[int64]context.CancelFunc{},
	}
}

// Wake nudges the worker loop to inspect the queue immediately.
func (m *Manager) Wake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Cancel stops an actively running migration job if present on this worker.
func (m *Manager) Cancel(jobID int64) {
	m.mu.Lock()
	cancel, ok := m.active[jobID]
	m.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

// Run polls the migration job queue and runs claimed jobs until ctx expires.
func (m *Manager) Run(ctx context.Context) {
	if nodeID, scoped := m.nodeScope(); scoped {
		if resetter, ok := m.store.(nodeStaleResetStore); ok {
			if _, rErr := resetter.ResetStaleRunningMigrationsForHomeserver(nodeID); rErr != nil {
				log.Printf("migrateops: reset stale jobs for node %d: %v", nodeID, rErr)
			}
		}
	}
	ticker := time.NewTicker(workerPollInterval)
	defer ticker.Stop()
	for {
		m.fillSlots(ctx)
		select {
		case <-ctx.Done():
			return
		case <-m.wakeCh:
		case <-ticker.C:
		}
	}
}

func (m *Manager) currentLimits() directory.MigrationSettings {
	st, found, err := m.store.GetMigrationSettings()
	if err != nil || !found {
		return directory.MigrationSettings{
			MaxUploadBytes:    directory.DefaultMigrationMaxUploadBytes,
			MaxConcurrentJobs: directory.DefaultMigrationMaxConcurrent,
			IMAPBatchSize:     directory.DefaultMigrationIMAPBatchSize,
		}
	}
	return st
}

func (m *Manager) fillSlots(ctx context.Context) {
	cfg := m.currentLimits()
	for m.activeCount() < cfg.MaxConcurrentJobs {
		if ctx.Err() != nil {
			return
		}
		job, ok, err := m.claimNext()
		if err != nil || !ok {
			return
		}
		m.launchJob(ctx, job, cfg.IMAPBatchSize)
	}
}

func (m *Manager) claimNext() (directory.MigrationJob, bool, error) {
	if nodeID, scoped := m.nodeScope(); scoped {
		if njs, ok := m.store.(nodeJobStore); ok {
			return njs.ClaimNextMigrationJobForHomeserver(nodeID)
		}
	}
	return m.store.ClaimNextMigrationJob()
}

func (m *Manager) activeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

func (m *Manager) launchJob(parent context.Context, job directory.MigrationJob, batchSize int) {
	jobCtx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	m.active[job.ID] = cancel
	m.mu.Unlock()
	go func() {
		defer m.cleanupActive(job.ID, cancel)
		if pErr := lifecycle.Contain(func() error {
			m.executeJob(jobCtx, job, batchSize)
			return nil
		}); pErr != nil {
			if fErr := m.store.FinishMigrationJob(job.ID, directory.MigrationStatusFailed, job.Progress, pErr.Error()); fErr != nil {
				return
			}
		}
	}()
}

func (m *Manager) cleanupActive(jobID int64, cancel context.CancelFunc) {
	cancel()
	m.mu.Lock()
	delete(m.active, jobID)
	m.mu.Unlock()
}

type jobOptsPayload struct {
	DryRun              bool     `json:"dry_run"`
	SkipDedup           bool     `json:"skip_dedup"`
	FolderPrefix        string   `json:"folder_prefix"`
	Exclude             []string `json:"exclude"`
	ClientID            string   `json:"client_id"`
	ClientSecret        string   `json:"client_secret"`
	TokenURL            string   `json:"token_url"`
	RefreshToken        string   `json:"refresh_token"`
	OAuthTokenIsRefresh bool     `json:"oauth_token_is_refresh"`
	Scopes              string   `json:"scopes"`
	SharedMailboxes     []string `json:"shared_mailboxes"`
	EndpointURL         string   `json:"endpoint_url"`
	GmailBaseURL        string   `json:"gmail_base_url"`
	CalendarBaseURL     string   `json:"calendar_base_url"`
	PeopleBaseURL       string   `json:"people_base_url"`
	TasksBaseURL        string   `json:"tasks_base_url"`
	SyncMail            *bool    `json:"sync_mail"`
	SyncCalendar        *bool    `json:"sync_calendar"`
	SyncContacts        *bool    `json:"sync_contacts"`
	SyncTasks           *bool    `json:"sync_tasks"`
	SyncRules           *bool    `json:"sync_rules"`
	SyncPermissions     *bool    `json:"sync_permissions"`
	SyncPublicFolders   *bool    `json:"sync_public_folders"`
	MirrorDeletes       *bool    `json:"mirror_deletes"`
	UpdateExisting      *bool    `json:"update_existing"`
}

func (o jobOptsPayload) toSyncScope() SyncScope {
	return SyncScope{
		Mail:           boolOrDefault(o.SyncMail, true),
		Calendar:       boolOrDefault(o.SyncCalendar, true),
		Contacts:       boolOrDefault(o.SyncContacts, true),
		Tasks:          boolOrDefault(o.SyncTasks, true),
		Rules:          boolOrDefault(o.SyncRules, true),
		Permissions:    boolOrDefault(o.SyncPermissions, true),
		PublicFolders:  boolOrDefault(o.SyncPublicFolders, true),
		MirrorDeletes:  boolOrDefault(o.MirrorDeletes, false),
		UpdateExisting: boolOrDefault(o.UpdateExisting, true),
		DryRun:         o.DryRun,
	}
}

func boolOrDefault(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

func decodeJobOpts(raw string) (jobOptsPayload, error) {
	var opts jobOptsPayload
	if strings.TrimSpace(raw) == "" {
		return opts, nil
	}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, fmt.Errorf("invalid job options: %w", err)
	}
	return opts, nil
}

func (m *Manager) executeJob(ctx context.Context, job directory.MigrationJob, batchSize int) {
	if job.Kind == directory.MigrationKindPodMove {
		m.executePodMoveJob(ctx, job)
		return
	}
	var prog directory.MigrationProgress
	var nextWM, repJSON string
	var err error
	switch job.Kind {
	case directory.MigrationKindM365Graph, directory.MigrationKindExchangeEWS, directory.MigrationKindGoogleWorkspace:
		prog, nextWM, repJSON, err = m.runCloudJob(ctx, job, batchSize)
	default:
		prog, nextWM, repJSON, err = m.runIMAPSyncJob(ctx, job, batchSize)
	}
	m.settleJobResult(ctx, job, prog, nextWM, repJSON, err)
}

func (m *Manager) executePodMoveJob(ctx context.Context, job directory.MigrationJob) {
	m.mu.Lock()
	deps := m.podMove
	m.mu.Unlock()
	prog, err := RunPodMove(ctx, deps, job, func(p directory.MigrationProgress) {
		if uErr := m.store.UpdateMigrationProgress(job.ID, p); uErr != nil {
			return
		}
	})
	status, errMsg := legacyTerminalOutcome(ctx, err)
	if fErr := m.store.FinishMigrationJob(job.ID, status, prog, errMsg); fErr != nil {
		return
	}
}

func legacyTerminalOutcome(ctx context.Context, err error) (string, string) {
	if ctx.Err() != nil {
		return directory.MigrationStatusCancelled, ctx.Err().Error()
	}
	if err != nil {
		return directory.MigrationStatusFailed, err.Error()
	}
	return directory.MigrationStatusDone, ""
}

func (m *Manager) settleJobResult(ctx context.Context, job directory.MigrationJob, prog directory.MigrationProgress, wmJSON, repJSON string, err error) {
	cs, hasCloud := m.store.(cloudJobStore)
	if !hasCloud {
		status, errMsg := legacyTerminalOutcome(ctx, err)
		if fErr := m.store.FinishMigrationJob(job.ID, status, prog, errMsg); fErr != nil {
			return
		}
		return
	}
	status, phase, nextSync, errMsg := computeNextCycleState(ctx, job, err)
	if fErr := cs.FinishMigrationCycle(job.ID, status, phase, prog, wmJSON, repJSON, nextSync, errMsg); fErr != nil {
		return
	}
	if job.BatchID > 0 {
		if bErr := cs.RecomputeMigrationBatchStatus(job.BatchID); bErr != nil {
			log.Printf("migrateops: recompute batch %d: %v", job.BatchID, bErr)
		}
	}
}

func computeNextCycleState(ctx context.Context, job directory.MigrationJob, err error) (string, string, int64, string) {
	curPhase := effectiveJobPhase(job)
	if ctx.Err() != nil {
		return directory.MigrationStatusCancelled, curPhase, 0, ctx.Err().Error()
	}
	if err != nil {
		return directory.MigrationStatusFailed, curPhase, 0, err.Error()
	}
	if curPhase == directory.MigrationPhaseCutover {
		return directory.MigrationStatusCompleted, directory.MigrationPhaseCompleted, 0, ""
	}
	if job.SyncIntervalMinutes <= 0 && job.BatchID == 0 && job.CutoverAt <= 0 {
		return directory.MigrationStatusDone, directory.MigrationPhaseCompleted, 0, ""
	}
	status, phase, nextAt := scheduleNextDeltaOrCutover(time.Now().Unix(), job.SyncIntervalMinutes, job.CutoverAt)
	return status, phase, nextAt, ""
}

func scheduleNextDeltaOrCutover(now int64, intervalMinutes int, cutoverAt int64) (string, string, int64) {
	nextDelta := computeNextDeltaTime(now, intervalMinutes)
	if cutoverAt > 0 {
		if cutoverAt <= now {
			return directory.MigrationStatusPending, directory.MigrationPhaseCutover, now
		}
		if nextDelta == 0 || nextDelta >= cutoverAt {
			return directory.MigrationStatusCutoverPending, directory.MigrationPhaseCutover, cutoverAt
		}
	}
	return directory.MigrationStatusSynced, directory.MigrationPhaseDelta, nextDelta
}

func computeNextDeltaTime(now int64, intervalMinutes int) int64 {
	if intervalMinutes <= 0 {
		return 0
	}
	return now + int64(intervalMinutes)*60
}

func effectiveJobPhase(job directory.MigrationJob) string {
	if strings.TrimSpace(job.Phase) != "" {
		return job.Phase
	}
	return directory.MigrationPhaseInitial
}

func (m *Manager) openTargetMailbox(email string) (*objectstore.Store, directory.UserDetail, error) {
	u, ok, err := m.store.GetUser(email)
	if err != nil {
		return nil, directory.UserDetail{}, err
	}
	if !ok {
		return nil, directory.UserDetail{}, fmt.Errorf("target user %q not found", email)
	}
	st, err := objectstore.Open(u.Maildir)
	if err != nil {
		return nil, directory.UserDetail{}, fmt.Errorf("open target mailbox: %w", err)
	}
	return st, u, nil
}

func (m *Manager) runIMAPSyncJob(ctx context.Context, job directory.MigrationJob, batchSize int) (directory.MigrationProgress, string, string, error) {
	st, _, err := m.openTargetMailbox(job.TargetEmail)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	opts, err := decodeJobOpts(job.OptionsJSON)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	ep, hasEP, err := m.loadEndpointForJob(job)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	allowInternal := m.allowInternalSources()
	cfg, err := buildIMAPConfigForJob(job, opts, ep, hasEP, batchSize, allowInternal)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	prog, nextWM, syncErr := SyncIMAPWithState(ctx, st, cfg, func(p directory.MigrationProgress) {
		if uErr := m.store.UpdateMigrationProgress(job.ID, p); uErr != nil {
			return
		}
	})
	wmStr := encodeIMAPWatermark(nextWM, job.WatermarkJSON)
	repStr := encodeMigrationReport(MigrationReport{
		Phase:      effectiveJobPhase(job),
		Provider:   directory.MigrationKindIMAPSync,
		MailCopied: prog.CopiedItems,
	})
	return prog, wmStr, repStr, syncErr
}

func buildIMAPConfigForJob(job directory.MigrationJob, opts jobOptsPayload, ep directory.MigrationEndpoint, hasEP bool, batchSize int, allowInternal bool) (IMAPSyncConfig, error) {
	cfg := IMAPSyncConfig{
		Host:          firstNonEmpty(job.SourceHost, ep.Host),
		Port:          firstPositiveInt(job.SourcePort, ep.Port),
		TLSMode:       firstNonEmpty(job.SourceTLS, ep.TLSMode),
		VerifyTLS:     job.SourceVerify,
		User:          firstNonEmpty(job.SourceUser, ep.Username),
		Pass:          firstNonEmpty(job.SourcePass, ep.Password),
		AuthMode:      firstNonEmpty(job.AuthMode, ep.AuthMode),
		AccessToken:   job.OAuthToken,
		FolderPrefix:  opts.FolderPrefix,
		Exclude:       opts.Exclude,
		BatchSize:     batchSize,
		DryRun:        opts.DryRun,
		SkipDedup:     opts.SkipDedup,
		AllowInternal: allowInternal,
		Watermark:     decodeIMAPWatermark(job.WatermarkJSON),
	}
	if !job.SourceVerify && hasEP {
		cfg.VerifyTLS = ep.VerifyTLS
	}
	tp, err := resolveIMAPTokenProvider(cfg, job, opts, ep, hasEP, allowInternal)
	if err != nil {
		return cfg, err
	}
	cfg.TokenSource = tp
	return cfg, nil
}

func resolveIMAPTokenProvider(cfg IMAPSyncConfig, job directory.MigrationJob, opts jobOptsPayload, ep directory.MigrationEndpoint, hasEP, allowInternal bool) (*TokenProvider, error) {
	auth := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	if auth != directory.MigrationAuthXOAUTH2 && auth != directory.MigrationAuthOAuthBearer {
		return nil, nil
	}
	if hasEP {
		return TokenProviderForEndpoint(ep, job.OAuthToken, allowInternal)
	}
	refreshTok := opts.RefreshToken
	accessTok := job.OAuthToken
	if opts.OAuthTokenIsRefresh && strings.TrimSpace(job.OAuthToken) != "" {
		refreshTok = job.OAuthToken
		accessTok = ""
	}
	clientSecret := firstNonEmpty(opts.ClientSecret, job.SourcePass)
	if strings.TrimSpace(accessTok) == "" && strings.TrimSpace(refreshTok) == "" && strings.TrimSpace(clientSecret) == "" {
		return nil, nil
	}
	return NewTokenProvider(OAuthConfig{
		Mode:          auth,
		TokenURL:      opts.TokenURL,
		ClientID:      opts.ClientID,
		ClientSecret:  clientSecret,
		RefreshToken:  refreshTok,
		AccessToken:   accessTok,
		Scopes:        opts.Scopes,
		VerifyTLS:     cfg.VerifyTLS,
		AllowInternal: allowInternal,
	})
}

func decodeIMAPWatermark(raw string) *IMAPWatermark {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var wm IMAPWatermark
	if err := json.Unmarshal([]byte(raw), &wm); err != nil {
		return nil
	}
	return &wm
}

func encodeIMAPWatermark(wm *IMAPWatermark, prev string) string {
	if wm == nil {
		return prev
	}
	b, err := json.Marshal(wm)
	if err != nil {
		return prev
	}
	return string(b)
}

func encodeMigrationReport(rep MigrationReport) string {
	b, err := json.Marshal(rep)
	if err != nil {
		return ""
	}
	return string(b)
}

func (m *Manager) loadEndpointForJob(job directory.MigrationJob) (directory.MigrationEndpoint, bool, error) {
	if job.EndpointID <= 0 {
		return directory.MigrationEndpoint{}, false, nil
	}
	cs, ok := m.store.(cloudJobStore)
	if !ok {
		return directory.MigrationEndpoint{}, false, errors.New("migrateops: directory store does not support endpoints")
	}
	ep, found, err := cs.GetMigrationEndpointWithSecrets(job.EndpointID)
	if err != nil {
		return directory.MigrationEndpoint{}, false, err
	}
	if !found {
		return directory.MigrationEndpoint{}, false, fmt.Errorf("migration endpoint %d not found", job.EndpointID)
	}
	if !ep.Enabled {
		return directory.MigrationEndpoint{}, false, fmt.Errorf("migration endpoint %q is disabled", ep.Name)
	}
	return ep, true, nil
}

func (m *Manager) runCloudJob(ctx context.Context, job directory.MigrationJob, batchSize int) (directory.MigrationProgress, string, string, error) {
	st, _, err := m.openTargetMailbox(job.TargetEmail)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	opts, err := decodeJobOpts(job.OptionsJSON)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	ep, hasEP, err := m.loadEndpointForJob(job)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	allowInternal := m.allowInternalSources()
	tp, err := resolveCloudTokenProvider(job, opts, ep, hasEP, allowInternal)
	if err != nil {
		return job.Progress, job.WatermarkJSON, job.ReportJSON, err
	}
	deps := m.buildCloudSyncDeps(job, st, opts)
	return dispatchCloudConnector(ctx, job, opts, ep, tp, deps, batchSize, allowInternal)
}

func resolveCloudTokenProvider(job directory.MigrationJob, opts jobOptsPayload, ep directory.MigrationEndpoint, hasEP, allowInternal bool) (*TokenProvider, error) {
	if hasEP {
		return TokenProviderForEndpoint(ep, job.OAuthToken, allowInternal)
	}
	return NewTokenProvider(OAuthConfig{
		Mode:          job.AuthMode,
		TokenURL:      opts.TokenURL,
		ClientID:      opts.ClientID,
		ClientSecret:  opts.ClientSecret,
		RefreshToken:  firstNonEmpty(opts.RefreshToken, job.SourcePass),
		AccessToken:   job.OAuthToken,
		Scopes:        opts.Scopes,
		VerifyTLS:     job.SourceVerify,
		AllowInternal: allowInternal,
	})
}

func (m *Manager) buildCloudSyncDeps(job directory.MigrationJob, st *objectstore.Store, opts jobOptsPayload) SyncWriterDeps {
	m.mu.Lock()
	pubSvc := m.pubFolders
	m.mu.Unlock()
	var itemMap ItemMapStore
	if cs, ok := m.store.(cloudJobStore); ok {
		itemMap = cs
	}
	var prog directory.MigrationProgress
	return SyncWriterDeps{
		JobID:        job.ID,
		DomainName:   m.resolveDomainName(job),
		Dst:          st,
		ItemMap:      itemMap,
		Users:        m.store,
		PublicFolder: pubSvc,
		Scope:        opts.toSyncScope(),
		Report:       &MigrationReport{Phase: effectiveJobPhase(job), Provider: job.Kind},
		Progress:     &prog,
		OnProgress: func(p directory.MigrationProgress) {
			if uErr := m.store.UpdateMigrationProgress(job.ID, p); uErr != nil {
				return
			}
		},
	}
}

func (m *Manager) resolveDomainName(job directory.MigrationJob) string {
	if cs, ok := m.store.(cloudJobStore); ok && job.DomainID > 0 {
		if dom, found, err := cs.GetDomain(job.DomainID); err == nil && found {
			return dom.Name
		}
	}
	if _, after, ok := strings.Cut(job.TargetEmail, "@"); ok {
		return strings.ToLower(strings.TrimSpace(after))
	}
	return ""
}

func dispatchCloudConnector(ctx context.Context, job directory.MigrationJob, opts jobOptsPayload, ep directory.MigrationEndpoint, tp *TokenProvider, deps SyncWriterDeps, batchSize int, allowInternal bool) (directory.MigrationProgress, string, string, error) {
	sourceUser := firstNonEmpty(job.SourceUser, ep.Username)
	verifyTLS := job.SourceVerify || ep.VerifyTLS
	endpointURL := firstNonEmpty(opts.EndpointURL, ep.EndpointURL, job.SourceHost)
	var prog directory.MigrationProgress
	var wm string
	var rep MigrationReport
	var err error
	switch job.Kind {
	case directory.MigrationKindM365Graph:
		prog, wm, rep, err = SyncMicrosoftGraph(ctx, GraphConfig{
			BaseURL:         endpointURL,
			SourceUser:      sourceUser,
			TokenSource:     tp,
			SharedMailboxes: opts.SharedMailboxes,
			VerifyTLS:       verifyTLS,
			AllowInternal:   allowInternal,
			BatchSize:       batchSize,
		}, deps, job.WatermarkJSON)
	case directory.MigrationKindExchangeEWS:
		prog, wm, rep, err = SyncExchangeEWS(ctx, EWSConfig{
			EndpointURL:   endpointURL,
			SourceUser:    sourceUser,
			BasicUser:     sourceUser,
			BasicPass:     firstNonEmpty(job.SourcePass, ep.Password),
			TokenSource:   tp,
			Impersonate:   tp != nil,
			VerifyTLS:     verifyTLS,
			AllowInternal: allowInternal,
		}, deps, job.WatermarkJSON)
	case directory.MigrationKindGoogleWorkspace:
		prog, wm, rep, err = SyncGoogleWorkspace(ctx, GoogleConfig{
			GmailBaseURL:    opts.GmailBaseURL,
			CalendarBaseURL: opts.CalendarBaseURL,
			PeopleBaseURL:   opts.PeopleBaseURL,
			TasksBaseURL:    opts.TasksBaseURL,
			SourceUser:      sourceUser,
			TokenSource:     tp,
			VerifyTLS:       verifyTLS,
			AllowInternal:   allowInternal,
		}, deps, job.WatermarkJSON)
	default:
		return job.Progress, job.WatermarkJSON, job.ReportJSON, fmt.Errorf("unsupported cloud migration kind %q", job.Kind)
	}
	return prog, wm, encodeMigrationReport(rep), err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func (m *Manager) allowInternalSources() bool {
	fs, found, err := m.store.GetFetchSettings()
	return err == nil && found && fs.AllowInternalSources
}
