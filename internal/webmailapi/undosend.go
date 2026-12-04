package webmailapi

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

const (
	undoSendSettingsKey  = "undoSend"
	maxPendingUndoPerUsr = 20
)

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
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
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
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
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

func (s *Server) enqueueUndoResponse(w http.ResponseWriter, c sessionClaims, recipients []string, raw, draftRaw []byte, draftID, kind string, dlpOpts mta.DLPSendOptions, delay time.Duration) {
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
	s.deliverPendingUndo(entry)
}

func (s *Server) deliverPendingUndo(entry *pendingUndoSend) {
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
		draftBytes := entry.draftRaw
		if len(draftBytes) == 0 {
			draftBytes = entry.raw
		}
		if savedID, saveErr := saveUndoDraft(entry.claims, draftBytes, entry.draftID); saveErr != nil {
			logError("undo-send-recover-draft", saveErr, logging.Fields{"user": entry.claims.Email, "draft": savedID})
		}
		return
	}
	afterSend(entry.claims, entry.raw, entry.draftID, entry.kind, keepOwnCopy)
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

func (s *Server) handleMailUndoSend(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if s.undoQueue == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "send window expired"})
		return
	}
	entry, found := s.undoQueue.cancel(req.ID, c.Email)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "send window expired"})
		return
	}
	draftBytes := entry.draftRaw
	if len(draftBytes) == 0 {
		draftBytes = entry.raw
	}
	draftID, err := saveUndoDraft(entry.claims, draftBytes, entry.draftID)
	if err != nil {
		logError("undo-send-draft", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "send canceled, could not save draft"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "draftId": draftID})
}

// FlushPendingUndo delivers any queued Undo Send messages before process
// shutdown so a restart never drops a message whose undo window was still open.
func (s *Server) FlushPendingUndo() error {
	if s.undoQueue == nil {
		return nil
	}
	entries := s.undoQueue.drainAll()
	for i := range entries {
		entry := entries[i]
		s.deliverPendingUndo(entry)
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
