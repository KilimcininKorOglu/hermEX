package webmailapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

const (
	undoSendSettingsKey  = "undoSend"
	maxPendingUndoPerUsr = 20
	undoPollInterval     = 250 * time.Millisecond
	undoMaintInterval    = time.Minute
	undoClaimStaleAfter  = 120
	undoPruneAfterSec    = 86400
)

// UndoSendStore persists pending Undo Send items in shared MariaDB across pods.
type UndoSendStore interface {
	EnqueueUndoSend(rec directory.UndoSendRecord, maxPerUser int) error
	CancelUndoSend(id, userEmail string) (directory.UndoSendRecord, bool, error)
	ClaimDueUndoSends(nowMS int64, workerID string, limit int) ([]directory.UndoSendRecord, error)
	ClaimUndoSendNow(id, userEmail, workerID string) (directory.UndoSendRecord, bool, error)
	CompleteUndoSend(id, status, lastErr string) error
	ListPendingUndoSends(userEmail string) ([]directory.UndoSendSummary, error)
	ReclaimStaleUndoSends(staleBeforeUnix int64) (int64, error)
	PruneOldUndoSends(olderThanUnix int64) (int64, error)
}

func newUndoWorkerID() string {
	return fmt.Sprintf("webmail-%d-%s", os.Getpid(), randomHex()[:8])
}

// undoSendSettingsJSON holds the user's configured Undo Send delay in seconds.
// Valid values are 0 (disabled), 5, 10, 20, and 30.
type undoSendSettingsJSON struct {
	DelaySeconds int `json:"delaySeconds"`
}

// validUndoSendDelay reports whether sec is one of the supported undo windows.
func validUndoSendDelay(sec int) bool {
	switch sec {
	case 0, 5, 10, 20, 30:
		return true
	default:
		return false
	}
}

type pendingUndoSend struct {
	id         string
	claims     sessionClaims
	recipients []string
	raw        []byte
	draftRaw   []byte
	draftID    string
	kind       string
	dlpOpts    mta.DLPSendOptions
	until      time.Time
	timer      *time.Timer
	started    bool
	canceled   bool
}

type undoSendQueue struct {
	mu            sync.Mutex
	entries       map[string]*pendingUndoSend
	wg            sync.WaitGroup
	maxPerUser    int
	delayOverride time.Duration
	now           func() time.Time
}

func newUndoSendQueue() *undoSendQueue {
	return &undoSendQueue{
		entries:    make(map[string]*pendingUndoSend),
		maxPerUser: maxPendingUndoPerUsr,
		now:        time.Now,
	}
}

func (q *undoSendQueue) countForUser(email string) int {
	n := 0
	for id := range q.entries {
		if q.entries[id].claims.Email == email {
			n++
		}
	}
	return n
}

func (q *undoSendQueue) effectiveDelay(delay time.Duration) time.Duration {
	if q.delayOverride > 0 {
		return q.delayOverride
	}
	return delay
}

func (q *undoSendQueue) enqueue(entry *pendingUndoSend, delay time.Duration, fire func(string)) (string, time.Time, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.countForUser(entry.claims.Email) >= q.maxPerUser {
		return "", time.Time{}, false
	}
	id := randomHex()
	eff := q.effectiveDelay(delay)
	until := q.now().Add(eff)
	entry.id = id
	entry.until = until
	entry.timer = time.AfterFunc(eff, func() { fire(id) })
	q.entries[id] = entry
	return id, until, true
}

func (q *undoSendQueue) cancel(id, email string) (*pendingUndoSend, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entry, ok := q.entries[id]
	if !ok || entry.claims.Email != email || entry.started || entry.canceled {
		return nil, false
	}
	entry.canceled = true
	delete(q.entries, id)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	return entry, true
}

func (q *undoSendQueue) takeForFire(id string) (*pendingUndoSend, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entry, ok := q.entries[id]
	if !ok || entry.started || entry.canceled {
		return nil, false
	}
	entry.started = true
	delete(q.entries, id)
	q.wg.Add(1)
	return entry, true
}

func (q *undoSendQueue) takeForSendNow(id, email string) (*pendingUndoSend, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entry, ok := q.entries[id]
	if !ok || entry.claims.Email != email || entry.started || entry.canceled {
		return nil, false
	}
	entry.started = true
	delete(q.entries, id)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	q.wg.Add(1)
	return entry, true
}

func (q *undoSendQueue) listPending(email string) []pendingUndoSend {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []pendingUndoSend
	for id := range q.entries {
		e := q.entries[id]
		if e.claims.Email == email && !e.started && !e.canceled {
			out = append(out, *e)
		}
	}
	return out
}

func (q *undoSendQueue) drainAll() []*pendingUndoSend {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.entries) == 0 {
		return nil
	}
	out := make([]*pendingUndoSend, 0, len(q.entries))
	for id, entry := range q.entries {
		delete(q.entries, id)
		if entry.started || entry.canceled {
			continue
		}
		entry.started = true
		if entry.timer != nil {
			entry.timer.Stop()
		}
		q.wg.Add(1)
		out = append(out, entry)
	}
	return out
}

func (s *Server) handleGetUndoSendSettings(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		cfg := undoSendSettingsJSON{DelaySeconds: 0}
		if err := decodeSetting(m, undoSendSettingsKey, &cfg); err != nil {
			return settingsUnreadable(err), false
		}
		if !validUndoSendDelay(cfg.DelaySeconds) {
			cfg.DelaySeconds = 0
		}
		return cfg, false
	})
}

func (s *Server) handlePutUndoSendSettings(w http.ResponseWriter, r *http.Request) {
	var in undoSendSettingsJSON
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if !validUndoSendDelay(in.DelaySeconds) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "delaySeconds must be one of 0, 5, 10, 20, 30"})
		return
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		if err := putSetting(m, undoSendSettingsKey, in); err != nil {
			return settingsUnsaved(err), false
		}
		return in, true
	})
}

func (s *Server) undoSendDelay(mailbox string) time.Duration {
	if s.undoQueue == nil {
		return 0
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return 0
	}
	defer closeStore(st)
	unlock := s.lockSettings(mailbox)
	defer unlock()
	m, loaded := sharedSettings(st)
	if !loaded {
		return 0
	}
	var cfg undoSendSettingsJSON
	if err := decodeSetting(m, undoSendSettingsKey, &cfg); err != nil {
		logError("undo-send-settings-read", err, logging.Fields{})
		return 0
	}
	if !validUndoSendDelay(cfg.DelaySeconds) {
		return 0
	}
	return time.Duration(cfg.DelaySeconds) * time.Second
}

func (s *Server) enqueueUndoResponse(
	w http.ResponseWriter,
	c sessionClaims,
	recipients []string,
	raw, draftRaw []byte,
	draftID, kind string,
	dlpOpts mta.DLPSendOptions,
	delay time.Duration,
) {
	if s.undoStore != nil {
		s.enqueueDBUndoResponse(w, c, recipients, raw, draftRaw, draftID, kind, dlpOpts, delay)
		return
	}
	s.enqueueMemUndoResponse(w, c, recipients, raw, draftRaw, draftID, kind, dlpOpts, delay)
}

func (s *Server) enqueueMemUndoResponse(
	w http.ResponseWriter,
	c sessionClaims,
	recipients []string,
	raw, draftRaw []byte,
	draftID, kind string,
	dlpOpts mta.DLPSendOptions,
	delay time.Duration,
) {
	if s.undoQueue == nil {
		return
	}
	entry := &pendingUndoSend{
		claims:     c,
		recipients: append([]string(nil), recipients...),
		raw:        append([]byte(nil), raw...),
		draftRaw:   append([]byte(nil), draftRaw...),
		draftID:    draftID,
		kind:       kind,
		dlpOpts:    dlpOpts,
	}
	id, until, ok := s.undoQueue.enqueue(entry, delay, s.firePendingUndo)
	if !ok {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many pending sends"})
		return
	}
	writeUndoQueuedJSON(w, id, delay, until)
}

func (s *Server) enqueueDBUndoResponse(
	w http.ResponseWriter,
	c sessionClaims,
	recipients []string,
	raw, draftRaw []byte,
	draftID, kind string,
	dlpOpts mta.DLPSendOptions,
	delay time.Duration,
) {
	rcptJSON, err := json.Marshal(recipients)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "encode recipients failed"})
		return
	}
	dlpJSON, err := json.Marshal(dlpOpts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "encode options failed"})
		return
	}
	eff := s.undoQueue.effectiveDelay(delay)
	until := s.undoQueue.now().Add(eff)
	id := randomHex()
	rec := directory.UndoSendRecord{
		ID: id, UserEmail: c.Email, MailboxPath: c.Mailbox, NodeID: s.nodeID,
		Kind: kind, RecipientsJSON: string(rcptJSON),
		RawBody: raw, DraftRaw: draftRaw, DraftID: draftID,
		DLPOptsJSON: string(dlpJSON), DeliverAfterMS: until.UnixMilli(),
	}
	if err := s.undoStore.EnqueueUndoSend(rec, s.undoQueue.maxPerUser); err != nil {
		if errors.Is(err, directory.ErrUndoSendLimitReached) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many pending sends"})
			return
		}
		logError("undo-send-db-enqueue", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to queue pending send"})
		return
	}
	writeUndoQueuedJSON(w, id, delay, until)
}

func writeUndoQueuedJSON(w http.ResponseWriter, id string, delay time.Duration, until time.Time) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"undoPending": true,
		"undoId":      id,
		"undoSeconds": int(delay / time.Second),
		"undoUntil":   until.UTC().Format(time.RFC3339),
	})
}

func (s *Server) firePendingUndo(id string) {
	if s.undoQueue == nil {
		return
	}
	entry, ok := s.undoQueue.takeForFire(id)
	if !ok {
		return
	}
	defer s.undoQueue.wg.Done()
	if err := s.deliverPendingUndo(entry); err != nil {
		logError("undo-send-fire", err, logging.Fields{"id": id})
	}
}

func (s *Server) deliverPendingUndo(entry *pendingUndoSend) error {
	var keepOwnCopy bool
	var err error
	if entry.kind == "mail-raw" {
		keepOwnCopy, err = s.deliverRawUndo(entry)
	} else {
		_, keepOwnCopy, err = mta.SendAndRelayWithDLP(
			s.accounts, s.spool, entry.claims.Email, entry.recipients, entry.raw, time.Now(), entry.dlpOpts,
		)
	}
	if err != nil {
		logError("undo-send-deliver", err, logging.Fields{"user": entry.claims.Email, "kind": entry.kind})
		draftBytes := fallbackDraftBytes(entry.draftRaw, entry.raw)
		if savedID, saveErr := saveUndoDraft(entry.claims, draftBytes, entry.draftID); saveErr != nil {
			logError("undo-send-recover-draft", saveErr, logging.Fields{"user": entry.claims.Email, "draft": savedID})
		}
		return err
	}
	afterSend(entry.claims, entry.raw, entry.draftID, entry.kind, keepOwnCopy)
	return nil
}

func (s *Server) deliverRawUndo(entry *pendingUndoSend) (bool, error) {
	unresolved, keepOwnCopy, err := mta.SendAndRelay(
		s.accounts, s.spool, entry.claims.Email, entry.recipients, entry.raw, time.Now(),
	)
	if len(unresolved) > 0 && err == nil {
		logError("undo-send-unresolved", err, logging.Fields{"count": len(unresolved)})
	}
	return keepOwnCopy, err
}

func fallbackDraftBytes(draftRaw, raw []byte) []byte {
	if len(draftRaw) > 0 {
		return draftRaw
	}
	return raw
}

func (s *Server) entryFromDBRecord(rec directory.UndoSendRecord) (*pendingUndoSend, error) {
	var recipients []string
	if err := json.Unmarshal([]byte(rec.RecipientsJSON), &recipients); err != nil {
		return nil, err
	}
	var dlpOpts mta.DLPSendOptions
	if rec.DLPOptsJSON != "" {
		if err := json.Unmarshal([]byte(rec.DLPOptsJSON), &dlpOpts); err != nil {
			return nil, err
		}
	}
	mailbox := rec.MailboxPath
	if resolved, ok := s.accounts.Resolve(rec.UserEmail); ok && resolved != "" {
		mailbox = resolved
	}
	return &pendingUndoSend{
		id:         rec.ID,
		claims:     sessionClaims{Email: rec.UserEmail, Mailbox: mailbox},
		recipients: recipients,
		raw:        rec.RawBody,
		draftRaw:   rec.DraftRaw,
		draftID:    rec.DraftID,
		kind:       rec.Kind,
		dlpOpts:    dlpOpts,
	}, nil
}

// StartUndoSendWorker polls shared MariaDB undo_send_queue rows across pods and
// delivers expired sends using FOR UPDATE SKIP LOCKED.
func (s *Server) StartUndoSendWorker(ctx context.Context) {
	if s == nil || s.undoStore == nil {
		return
	}
	poll := time.NewTicker(undoPollInterval)
	defer poll.Stop()
	lastMaint := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-poll.C:
			s.runUndoPollTick(now)
			if lastMaint.IsZero() || now.Sub(lastMaint) >= undoMaintInterval {
				lastMaint = now
				s.runUndoMaintenancePass(now)
			}
		}
	}
}

func (s *Server) runUndoPollTick(now time.Time) {
	rows, err := s.undoStore.ClaimDueUndoSends(now.UnixMilli(), s.undoWorkerID, 20)
	if err != nil {
		logError("undo-send-claim-due", err, logging.Fields{})
		return
	}
	for idx := range rows {
		rec := rows[idx]
		s.undoQueue.wg.Add(1)
		go func(r directory.UndoSendRecord) {
			defer s.undoQueue.wg.Done()
			s.deliverDBRecordAndComplete(r)
		}(rec)
	}
}

func (s *Server) deliverDBRecordAndComplete(rec directory.UndoSendRecord) {
	entry, err := s.entryFromDBRecord(rec)
	if err != nil {
		logError("undo-send-decode-db", err, logging.Fields{"id": rec.ID})
		s.completeUndoRowLogged(rec.ID, directory.UndoSendStatusFailed, err.Error())
		return
	}
	dErr := s.deliverPendingUndo(entry)
	if dErr != nil {
		s.completeUndoRowLogged(rec.ID, directory.UndoSendStatusFailed, dErr.Error())
		return
	}
	s.completeUndoRowLogged(rec.ID, directory.UndoSendStatusSent, "")
}

func (s *Server) completeUndoRowLogged(id, status, lastErr string) {
	if err := s.undoStore.CompleteUndoSend(id, status, lastErr); err != nil {
		logError("undo-send-complete-db", err, logging.Fields{"id": id, "status": status})
	}
}

func (s *Server) runUndoMaintenancePass(now time.Time) {
	if reclaimed, err := s.undoStore.ReclaimStaleUndoSends(now.Unix() - undoClaimStaleAfter); err != nil {
		logError("undo-send-reclaim", err, logging.Fields{})
	} else if reclaimed > 0 {
		logError("undo-send-reclaimed", fmt.Errorf("reclaimed %d stale undo jobs", reclaimed), logging.Fields{})
	}
	if dirLock, ok := s.undoStore.(interface {
		TryLock(context.Context, string) (func(), bool, error)
	}); ok {
		release, got, lErr := dirLock.TryLock(context.Background(), directory.LockUndoSendPrune)
		if lErr != nil || !got {
			return
		}
		defer release()
	}
	if pruned, err := s.undoStore.PruneOldUndoSends(now.Unix() - undoPruneAfterSec); err != nil {
		logError("undo-send-prune", err, logging.Fields{})
	} else if pruned < 0 {
		logError("undo-send-prune-count", errors.New("unexpected negative prune count"), logging.Fields{})
	}
}

func (s *Server) handleMailUndoSend(w http.ResponseWriter, r *http.Request) {
	c, reqID, ok := decodeUndoActionReq(w, r, s)
	if !ok {
		return
	}
	entry, found, err := s.cancelUndoEntry(reqID, c)
	if err != nil {
		logError("undo-send-cancel", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not cancel send"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "send window expired"})
		return
	}
	draftID, err := saveUndoDraft(entry.claims, fallbackDraftBytes(entry.draftRaw, entry.raw), entry.draftID)
	if err != nil {
		logError("undo-send-draft", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "send canceled, could not save draft"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "draftId": draftID})
}

func (s *Server) cancelUndoEntry(id string, c sessionClaims) (*pendingUndoSend, bool, error) {
	if s.undoStore != nil {
		rec, found, err := s.undoStore.CancelUndoSend(id, c.Email)
		if err != nil || !found {
			return nil, found, err
		}
		entry, decErr := s.entryFromDBRecord(rec)
		if decErr != nil {
			return nil, false, decErr
		}
		entry.claims.Mailbox = c.Mailbox
		return entry, true, nil
	}
	if s.undoQueue == nil {
		return nil, false, nil
	}
	entry, found := s.undoQueue.cancel(id, c.Email)
	return entry, found, nil
}

type pendingUndoItemResp struct {
	ID               string   `json:"id"`
	Kind             string   `json:"kind"`
	Recipients       []string `json:"recipients"`
	DeliverAfter     string   `json:"deliverAfter"`
	RemainingSeconds int      `json:"remainingSeconds"`
}

func (s *Server) handleListPendingUndoSend(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	items, err := s.listPendingUndoItems(c.Email)
	if err != nil {
		logError("undo-send-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list pending sends"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": items})
}

func (s *Server) listPendingUndoItems(email string) ([]pendingUndoItemResp, error) {
	now := time.Now()
	if s.undoStore != nil {
		rows, err := s.undoStore.ListPendingUndoSends(email)
		if err != nil {
			return nil, err
		}
		out := make([]pendingUndoItemResp, 0, len(rows))
		for idx := range rows {
			out = append(out, pendingRespFromDB(rows[idx], now))
		}
		return out, nil
	}
	list := s.undoQueue.listPending(email)
	out := make([]pendingUndoItemResp, 0, len(list))
	for idx := range list {
		rem := max(0, int(time.Until(list[idx].until).Seconds()))
		out = append(out, pendingUndoItemResp{
			ID: list[idx].id, Kind: list[idx].kind, Recipients: list[idx].recipients,
			DeliverAfter: list[idx].until.UTC().Format(time.RFC3339), RemainingSeconds: rem,
		})
	}
	return out, nil
}

func pendingRespFromDB(row directory.UndoSendSummary, now time.Time) pendingUndoItemResp {
	var rcpts []string
	if err := json.Unmarshal([]byte(row.RecipientsJSON), &rcpts); err != nil {
		rcpts = nil
	}
	until := time.UnixMilli(row.DeliverAfterMS)
	rem := max(0, int(until.Sub(now).Seconds()))
	return pendingUndoItemResp{
		ID: row.ID, Kind: row.Kind, Recipients: rcpts,
		DeliverAfter: until.UTC().Format(time.RFC3339), RemainingSeconds: rem,
	}
}

func (s *Server) handleMailUndoSendNow(w http.ResponseWriter, r *http.Request) {
	c, reqID, ok := decodeUndoActionReq(w, r, s)
	if !ok {
		return
	}
	if s.undoStore != nil {
		rec, found, err := s.undoStore.ClaimUndoSendNow(reqID, c.Email, s.undoWorkerID)
		if err != nil {
			logError("undo-send-now-claim", err, logging.Fields{"user": c.Email})
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not send immediately"})
			return
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "send window expired"})
			return
		}
		s.deliverDBRecordAndComplete(rec)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	entry, found := s.undoQueue.takeForSendNow(reqID, c.Email)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "send window expired"})
		return
	}
	dErr := s.deliverPendingUndo(entry)
	s.undoQueue.wg.Done()
	if dErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delivery failed; saved to drafts"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeUndoActionReq(w http.ResponseWriter, r *http.Request, s *Server) (sessionClaims, string, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, "", false
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return sessionClaims{}, "", false
	}
	return c, req.ID, true
}

// FlushPendingUndo drains in-memory Undo Send entries on shutdown, while preserving
// shared MariaDB pending windows across pod restarts.
func (s *Server) FlushPendingUndo() error {
	if s.undoQueue == nil {
		return nil
	}
	if s.undoStore != nil {
		s.undoQueue.wg.Wait()
		return nil
	}
	entries := s.undoQueue.drainAll()
	for i := range entries {
		entry := entries[i]
		if dErr := s.deliverPendingUndo(entry); dErr != nil {
			logError("undo-send-flush", dErr, logging.Fields{"user": entry.claims.Email})
		}
		s.undoQueue.wg.Done()
	}
	s.undoQueue.wg.Wait()
	return nil
}

func saveUndoDraft(c sessionClaims, draftRaw []byte, oldDraftID string) (string, error) {
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		return "", err
	}
	defer closeStore(st)
	removeSentDraft(st, oldDraftID, c.Email)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDDraft), draftRaw, time.Now(), objectstore.FlagSeen)
	if err != nil {
		return "", err
	}
	return messageID("drafts", info.UID), nil
}
