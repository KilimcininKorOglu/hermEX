// Package zap executes Zero-Hour Auto Purge (ZAP) post-delivery threat
// remediation across local and remote mailbox pods, integrating with central
// AV quarantine, message trace timelines, phishing reports, and ClamAV
// signature revision monitoring.
package zap

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// RunRequest configures one ZAP remediation or dry-run execution.
type RunRequest struct {
	TriggerType    string
	SourceReportID int64
	Action         string
	DryRun         bool
	ScopeType      string
	ScopeDomainID  int64
	ScopeOrgID     int64
	ScopeMailbox   string
	Criteria       directory.ZAPCriteria
	Reason         string
	RequestedBy    string
}

// Manager orchestrates ZAP scans, quarantine integration, rollbacks, and ClamAV polling.
type Manager struct {
	dir     *directory.SQLDirectory
	cfg     *config.Config
	bridge  *podbridge.Client
	nodeID  int
	logger  *logging.Logger
	scanner *antivirus.Scanner
	nowFn   func() time.Time
}

// NewManager constructs a ZAP Manager bound to directory, config, and optional pod bridge.
func NewManager(dir *directory.SQLDirectory, cfg *config.Config, bridge *podbridge.Client, nodeID int, logger *logging.Logger) *Manager {
	var sc *antivirus.Scanner
	if cfg != nil && strings.TrimSpace(cfg.ClamdAddr) != "" {
		if created, err := antivirus.New(cfg.ClamdAddr); err == nil {
			sc = created
		} else if logger != nil {
			logger.Warn(logging.Admin, "zap.clamd_init.fail", logging.Fields{"err": err.Error()})
		}
	}
	return &Manager{
		dir:     dir,
		cfg:     cfg,
		bridge:  bridge,
		nodeID:  nodeID,
		logger:  logger,
		scanner: sc,
		nowFn:   time.Now,
	}
}

// SetScanner overrides the ClamAV scanner (intended for deterministic unit tests).
func (m *Manager) SetScanner(sc *antivirus.Scanner) {
	m.scanner = sc
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// RunJob resolves scoped user mailboxes, scans local and remote pods, records
// quarantine copies and trace events, and persists the finished ZAP job summary.
func (m *Manager) RunJob(ctx context.Context, req RunRequest) (directory.ZAPJob, []directory.ZAPJobItem, error) {
	req, err := m.normalizeAndValidateReq(req)
	if err != nil {
		return directory.ZAPJob{}, nil, err
	}
	targets, err := m.resolveTargets(req)
	if err != nil {
		return directory.ZAPJob{}, nil, err
	}
	job := directory.ZAPJob{
		TriggerType:    req.TriggerType,
		SourceReportID: req.SourceReportID,
		Action:         req.Action,
		DryRun:         req.DryRun,
		ScopeType:      req.ScopeType,
		ScopeDomainID:  req.ScopeDomainID,
		ScopeOrgID:     req.ScopeOrgID,
		ScopeMailbox:   req.ScopeMailbox,
		CriteriaJSON:   directory.EncodeZAPCriteria(req.Criteria),
		Reason:         req.Reason,
		Status:         directory.ZAPJobStatusRunning,
		RequestedBy:    req.RequestedBy,
		StartedAt:      m.now().Unix(),
	}
	jobID, err := m.dir.CreateZAPJob(job)
	if err != nil {
		return directory.ZAPJob{}, nil, err
	}
	job.ID = jobID
	items, jobErr := m.executeAcrossTargets(ctx, &job, req, targets)
	m.finalizeJob(&job, jobErr)
	m.emitJobWebhook(job, directory.WebhookEventZAPCompleted)
	return job, items, nil
}

func (m *Manager) normalizeAndValidateReq(req RunRequest) (RunRequest, error) {
	req.Criteria = directory.NormalizeZAPCriteria(req.Criteria)
	if req.TriggerType == "" {
		req.TriggerType = directory.ZAPTriggerManual
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if req.Action == "" {
		req.Action = directory.ZAPActionQuarantine
		if st, err := m.dir.GetZAPSettings(); err == nil && directory.ValidZAPAction(st.DefaultAction) {
			req.Action = st.DefaultAction
		}
	}
	if !directory.ValidZAPAction(req.Action) {
		return req, fmt.Errorf("%w: unsupported action %q", directory.ErrInvalidZAPRequest, req.Action)
	}
	req.ScopeType = strings.ToLower(strings.TrimSpace(req.ScopeType))
	if req.ScopeType == "" {
		req.ScopeType = directory.ZAPScopeAll
	}
	if !directory.ValidZAPScope(req.ScopeType) {
		return req, fmt.Errorf("%w: unsupported scope %q", directory.ErrInvalidZAPRequest, req.ScopeType)
	}
	if !req.Criteria.HasPredicate() {
		return req, fmt.Errorf("%w: at least one match criterion is required", directory.ErrInvalidZAPRequest)
	}
	return req, nil
}

func (m *Manager) resolveTargets(req RunRequest) ([]directory.SearchableMailbox, error) {
	allBoxes, err := m.dir.ListSearchableMailboxes("", true)
	if err != nil {
		return nil, err
	}
	orgDomIDs := map[int64]bool{}
	if req.ScopeType == directory.ZAPScopeOrg {
		orgDomIDs, err = m.orgDomainSet(req.ScopeOrgID)
		if err != nil {
			return nil, err
		}
	}
	var out []directory.SearchableMailbox
	for i := range allBoxes {
		b := allBoxes[i]
		if b.IsGroup || b.IsExternal || strings.TrimSpace(b.Maildir) == "" {
			continue
		}
		if matchesZAPScope(b, req, orgDomIDs) {
			out = append(out, b)
		}
	}
	return out, nil
}

func (m *Manager) orgDomainSet(orgID int64) (map[int64]bool, error) {
	doms, err := m.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	set := make(map[int64]bool)
	for i := range doms {
		if doms[i].OrgID == orgID {
			set[doms[i].ID] = true
		}
	}
	return set, nil
}

func matchesZAPScope(b directory.SearchableMailbox, req RunRequest, orgDomIDs map[int64]bool) bool {
	switch req.ScopeType {
	case directory.ZAPScopeAll:
		return true
	case directory.ZAPScopeDomain:
		return req.ScopeDomainID > 0 && b.DomainID == req.ScopeDomainID
	case directory.ZAPScopeOrg:
		return orgDomIDs[b.DomainID]
	case directory.ZAPScopeMailbox:
		return strings.EqualFold(strings.TrimSpace(b.Email), strings.TrimSpace(req.ScopeMailbox))
	default:
		return false
	}
}

func (m *Manager) executeAcrossTargets(ctx context.Context, job *directory.ZAPJob, req RunRequest, targets []directory.SearchableMailbox) ([]directory.ZAPJobItem, error) {
	var allItems []directory.ZAPJobItem
	var firstErr error
	var sinceUnix int64
	if req.Criteria.LookbackHours > 0 {
		sinceUnix = m.now().Add(-time.Duration(req.Criteria.LookbackHours) * time.Hour).Unix()
	}
	for i := range targets {
		if ctx.Err() != nil {
			return allItems, ctx.Err()
		}
		b := targets[i]
		job.MailboxesScan++
		resp, err := m.scanMailbox(ctx, b, req, sinceUnix)
		if err != nil {
			job.MessagesFailed++
			if firstErr == nil {
				firstErr = err
			}
			m.logWarn("zap.mailbox_scan.fail", b.Email, err)
			continue
		}
		job.MessagesScan += resp.MessagesScanned
		job.MessagesMatched += resp.MessagesMatched
		job.MessagesFailed += resp.MessagesFailed
		recorded := m.persistScanItems(ctx, job, b, req, resp.Items)
		allItems = append(allItems, recorded...)
	}
	return allItems, firstErr
}

func (m *Manager) scanMailbox(ctx context.Context, b directory.SearchableMailbox, req RunRequest, sinceUnix int64) (podbridge.ZAPScanResp, error) {
	bridgeReq := podbridge.ZAPScanReq{
		StorePath:      b.Maildir,
		Action:         req.Action,
		DryRun:         req.DryRun,
		MessageIDs:     req.Criteria.MessageIDs,
		Senders:        req.Criteria.Senders,
		URLs:           req.Criteria.URLs,
		AttachmentSHA:  req.Criteria.AttachmentSHA,
		MessageSHA256:  req.Criteria.MessageSHA256,
		UseClamAV:      req.Criteria.UseClamAV,
		LookbackUnix:   sinceUnix,
		IncludeDeleted: req.Criteria.IncludeDeleted,
	}
	if b.Homeserver != m.nodeID && m.bridge != nil {
		return m.bridge.AdminZAPScan(ctx, b.Homeserver, bridgeReq)
	}
	return m.scanLocalMailbox(ctx, b.Maildir, req, sinceUnix)
}

func (m *Manager) scanLocalMailbox(ctx context.Context, maildir string, req RunRequest, sinceUnix int64) (podbridge.ZAPScanResp, error) {
	st, err := objectstore.OpenExisting(maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return podbridge.ZAPScanResp{}, nil
	}
	if err != nil {
		return podbridge.ZAPScanResp{}, err
	}
	defer m.closeStore(st, maildir)
	var since time.Time
	if sinceUnix > 0 {
		since = time.Unix(sinceUnix, 0).UTC()
	}
	opts := objectstore.ZAPScanOpts{
		Action:         req.Action,
		DryRun:         req.DryRun,
		MessageIDs:     req.Criteria.MessageIDs,
		Senders:        req.Criteria.Senders,
		URLs:           req.Criteria.URLs,
		AttachmentSHA:  req.Criteria.AttachmentSHA,
		MessageSHA256:  req.Criteria.MessageSHA256,
		UseClamAV:      req.Criteria.UseClamAV,
		LookbackSince:  since,
		IncludeDeleted: req.Criteria.IncludeDeleted,
	}
	res, err := st.ExecuteZAP(ctx, opts, m.localAVScanner(req.Criteria.UseClamAV))
	if err != nil {
		return podbridge.ZAPScanResp{}, err
	}
	return convertStoreZAPResp(res), nil
}

func (m *Manager) localAVScanner(useClamAV bool) objectstore.ZAPAVScanFunc {
	if !useClamAV || m.scanner == nil {
		return nil
	}
	return func(raw []byte) (objectstore.ZAPAVResult, error) {
		res, err := m.scanner.Scan(raw)
		if err != nil {
			return objectstore.ZAPAVResult{}, err
		}
		if res.Clean {
			return objectstore.ZAPAVResult{}, nil
		}
		return objectstore.ZAPAVResult{Infected: true, VirusName: res.VirusName}, nil
	}
}

func convertStoreZAPResp(res objectstore.ZAPScanResult) podbridge.ZAPScanResp {
	items := make([]podbridge.ZAPScanItemDTO, len(res.Items))
	for i := range res.Items {
		it := res.Items[i]
		b64 := ""
		if len(it.RawEML) > 0 {
			b64 = base64.StdEncoding.EncodeToString(it.RawEML)
		}
		items[i] = podbridge.ZAPScanItemDTO{
			OrigFolderID:   it.OrigFolderID,
			OrigFolderPath: it.OrigFolderPath,
			MessageID:      it.MessageID,
			NewMessageID:   it.NewMessageID,
			InternetMsgID:  it.InternetMsgID,
			Sender:         it.Sender,
			Subject:        it.Subject,
			MatchReason:    it.MatchReason,
			ActionTaken:    it.ActionTaken,
			RawEMLB64:      b64,
			SizeBytes:      it.SizeBytes,
			ErrText:        it.ErrText,
		}
	}
	return podbridge.ZAPScanResp{
		MessagesScanned: res.MessagesScanned,
		MessagesMatched: res.MessagesMatched,
		MessagesPurged:  res.MessagesPurged,
		MessagesFailed:  res.MessagesFailed,
		Items:           items,
	}
}

func (m *Manager) persistScanItems(ctx context.Context, job *directory.ZAPJob, b directory.SearchableMailbox, req RunRequest, dtos []podbridge.ZAPScanItemDTO) []directory.ZAPJobItem {
	var saved []directory.ZAPJobItem
	nowUnix := m.now().Unix()
	for i := range dtos {
		d := dtos[i]
		item := directory.ZAPJobItem{
			JobID: job.ID, Mailbox: b.Email, DomainID: b.DomainID, NodeID: b.Homeserver,
			OrigFolderID: d.OrigFolderID, OrigFolderPath: d.OrigFolderPath,
			MessageID: d.MessageID, NewMessageID: d.NewMessageID,
			InternetMsgID: d.InternetMsgID, Sender: d.Sender, Subject: d.Subject,
			MatchReason: d.MatchReason, ActionTaken: d.ActionTaken, ErrorText: d.ErrText,
			Status: directory.ZAPItemStatusMatched, ProcessedAt: nowUnix,
		}
		m.finalizeOneScanItem(ctx, job, b, req, d, &item)
		if id, err := m.dir.AddZAPJobItem(item); err == nil {
			item.ID = id
		} else {
			m.logWarn("zap.item_insert.fail", b.Email, err)
		}
		saved = append(saved, item)
	}
	return saved
}

func (m *Manager) finalizeOneScanItem(ctx context.Context, job *directory.ZAPJob, b directory.SearchableMailbox, req RunRequest, d podbridge.ZAPScanItemDTO, item *directory.ZAPJobItem) {
	if req.DryRun {
		return
	}
	if d.ErrText != "" {
		item.Status = directory.ZAPItemStatusFailed
		return
	}
	if req.Action == directory.ZAPActionQuarantine {
		qID, qErr := m.storeQuarantineCopy(b, d)
		if qErr != nil {
			item.Status = directory.ZAPItemStatusFailed
			item.ErrorText = qErr.Error()
			job.MessagesFailed++
			if rbErr := m.rollbackStoreItem(ctx, b.Homeserver, b.Maildir, *item); rbErr != nil {
				m.logWarn("zap.compensate_rollback.fail", b.Email, rbErr)
			}
			return
		}
		item.QuarantineID = qID
	}
	item.Status = directory.ZAPItemStatusPurged
	job.MessagesPurged++
	m.recordTraceZAPEvent(b.Email, *item)
}

func (m *Manager) storeQuarantineCopy(b directory.SearchableMailbox, d podbridge.ZAPScanItemDTO) (int64, error) {
	var raw []byte
	if d.RawEMLB64 != "" {
		var decErr error
		raw, decErr = base64.StdEncoding.DecodeString(d.RawEMLB64)
		if decErr != nil {
			return 0, decErr
		}
	}
	now := m.now().Unix()
	qID, err := m.dir.QuarantineMessage(directory.QuarantineEntry{
		Direction:  "zap",
		MailFrom:   d.Sender,
		Recipients: []string{b.Email},
		Subject:    d.Subject,
		VirusName:  "ZAP:" + d.MatchReason,
		DomainID:   b.DomainID,
		CreatedAt:  now,
		SizeBytes:  int64(len(raw)),
	})
	if err != nil {
		return 0, err
	}
	if len(raw) > 0 {
		if pErr := m.dir.SaveQuarantinePayload(qID, raw, now); pErr != nil {
			if delErr := m.dir.DeleteQuarantine(qID); delErr != nil {
				m.logWarn("zap.quarantine_cleanup.fail", b.Email, delErr)
			}
			return 0, pErr
		}
	}
	return qID, nil
}

func (m *Manager) recordTraceZAPEvent(mailbox string, it directory.ZAPJobItem) {
	if it.InternetMsgID == "" {
		return
	}
	tid, found, err := m.dir.FindLatestMessageTraceID(it.InternetMsgID, mailbox)
	if err != nil || !found {
		return
	}
	st := directory.TraceStatusQuarantined
	if it.ActionTaken == directory.ZAPActionSoftDelete || it.ActionTaken == directory.ZAPActionMoveToJunk {
		st = directory.TraceStatusDropped
	}
	detail := fmt.Sprintf("ZAP %s (%s)", it.ActionTaken, it.MatchReason)
	if aErr := m.dir.AppendMessageTraceEvent(tid, directory.MessageTraceEvent{
		Stage:      "zap",
		Status:     it.ActionTaken,
		NodeID:     m.nodeID,
		Summary:    detail,
		OccurredAt: it.ProcessedAt,
	}, directory.MessageTracePatch{
		Status:       new(st),
		StatusDetail: new(detail),
	}); aErr != nil {
		m.logWarn("zap.trace_event.fail", mailbox, aErr)
	}
}

func (m *Manager) finalizeJob(job *directory.ZAPJob, jobErr error) {
	job.FinishedAt = m.now().Unix()
	switch {
	case jobErr != nil && job.MessagesPurged == 0 && job.MessagesMatched == 0:
		job.Status = directory.ZAPJobStatusFailed
		job.ErrorText = jobErr.Error()
	case job.MessagesFailed > 0 || jobErr != nil:
		job.Status = directory.ZAPJobStatusPartial
		if jobErr != nil {
			job.ErrorText = jobErr.Error()
		}
	default:
		job.Status = directory.ZAPJobStatusCompleted
	}
	if err := m.dir.FinishZAPJob(*job); err != nil {
		m.logWarn("zap.finish_job.fail", job.RequestedBy, err)
	}
}

// RollbackJob restores either one ZAP job item (itemID > 0) or all purged items in jobID.
func (m *Manager) RollbackJob(ctx context.Context, jobID, itemID int64, actor string) (directory.ZAPJob, int, error) {
	job, found, err := m.dir.GetZAPJob(jobID)
	if err != nil {
		return directory.ZAPJob{}, 0, err
	}
	if !found {
		return directory.ZAPJob{}, 0, objectstore.ErrNotFound
	}
	items, err := m.dir.ListZAPJobItems(jobID)
	if err != nil {
		return directory.ZAPJob{}, 0, err
	}
	boxes, err := m.mailboxPathMap()
	if err != nil {
		return directory.ZAPJob{}, 0, err
	}
	restored, firstErr := m.rollbackSelectedItems(ctx, items, boxes, itemID, actor)
	updated, uErr := m.dir.UpdateZAPJobRollbackCounts(jobID)
	if uErr != nil {
		return job, restored, uErr
	}
	if restored > 0 {
		m.emitJobWebhook(updated, directory.WebhookEventZAPRolledBack)
	}
	return updated, restored, firstErr
}

func (m *Manager) mailboxPathMap() (map[string]directory.SearchableMailbox, error) {
	allBoxes, err := m.dir.ListSearchableMailboxes("", true)
	if err != nil {
		return nil, err
	}
	out := make(map[string]directory.SearchableMailbox, len(allBoxes))
	for i := range allBoxes {
		out[strings.ToLower(strings.TrimSpace(allBoxes[i].Email))] = allBoxes[i]
	}
	return out, nil
}

func (m *Manager) rollbackSelectedItems(ctx context.Context, items []directory.ZAPJobItem, boxes map[string]directory.SearchableMailbox, itemID int64, actor string) (int, error) {
	restored := 0
	var firstErr error
	now := m.now().Unix()
	for i := range items {
		it := items[i]
		if it.Status != directory.ZAPItemStatusPurged || (itemID > 0 && it.ID != itemID) {
			continue
		}
		if err := m.rollbackOneItem(ctx, it, boxes, actor, now); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		restored++
	}
	return restored, firstErr
}

func (m *Manager) rollbackOneItem(ctx context.Context, it directory.ZAPJobItem, boxes map[string]directory.SearchableMailbox, actor string, now int64) error {
	box, ok := boxes[strings.ToLower(it.Mailbox)]
	if !ok {
		return fmt.Errorf("zap: mailbox %q not found", it.Mailbox)
	}
	if err := m.rollbackStoreItem(ctx, box.Homeserver, box.Maildir, it); err != nil {
		return err
	}
	okMark, mErr := m.dir.MarkZAPItemRolledBack(it.ID, actor, now)
	if mErr != nil {
		return mErr
	}
	if !okMark {
		return fmt.Errorf("zap: item %d already rolled back", it.ID)
	}
	m.markQuarantineReleased(it.QuarantineID, actor, now)
	return nil
}

func (m *Manager) rollbackStoreItem(ctx context.Context, nodeID int, maildir string, it directory.ZAPJobItem) error {
	if nodeID != m.nodeID && m.bridge != nil {
		resp, err := m.bridge.AdminZAPRollback(ctx, nodeID, podbridge.ZAPRollbackReq{
			StorePath:    maildir,
			OrigFolderID: it.OrigFolderID,
			MessageID:    it.MessageID,
			NewMessageID: it.NewMessageID,
			Action:       it.ActionTaken,
		})
		if err != nil || !resp.OK {
			return err
		}
		return nil
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	defer m.closeStore(st, maildir)
	return st.RollbackZAPItem(it.OrigFolderID, it.MessageID, it.NewMessageID, it.ActionTaken)
}

func (m *Manager) markQuarantineReleased(qID int64, actor string, when int64) {
	if qID <= 0 {
		return
	}
	ok, err := m.dir.DecideAVQuarantine(qID, directory.AVStatusHeld, directory.AVStatusReleased, actor, "ZAP rollback", when)
	if err != nil || !ok {
		m.logWarn("zap.quarantine_release.fail", actor, err)
	}
}

func (m *Manager) emitJobWebhook(job directory.ZAPJob, eventType string) {
	m.dir.EmitWebhookEvent(directory.WebhookEvent{
		EventType: eventType,
		DomainID:  job.ScopeDomainID,
		Actor:     job.RequestedBy,
		Subject:   fmt.Sprintf("ZAP job #%d (%s)", job.ID, job.Status),
		Data: map[string]any{
			"job_id":            job.ID,
			"trigger_type":      job.TriggerType,
			"action":            job.Action,
			"dry_run":           job.DryRun,
			"scope_type":        job.ScopeType,
			"status":            job.Status,
			"messages_matched":  job.MessagesMatched,
			"messages_purged":   job.MessagesPurged,
			"rolled_back_count": job.RolledBackCount,
		},
	})
}

func (m *Manager) closeStore(st *objectstore.Store, maildir string) {
	if err := st.Close(); err != nil {
		m.logWarn("zap.store_close.fail", maildir, err)
	}
}

func (m *Manager) logWarn(name, target string, err error) {
	if m.logger == nil || err == nil {
		return
	}
	m.logger.Warn(logging.Admin, name, logging.Fields{"target": target, "err": err.Error()})
}
