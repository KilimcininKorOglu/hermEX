package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/relay"
)

// MailQueue is the administrative view onto the outbound relay spool: list the
// queued recipient deliveries, filter by RFC 6710 priority lane, flush a
// deferred one to immediate retry, reprioritize one, or drop one.
type MailQueue interface {
	List() ([]relay.QueueEntry, error)
	ListLane(lane string) ([]relay.QueueEntry, error)
	Stats() (relay.QueueSummary, error)
	RetryNow(recipientID int64) error
	Reprioritize(recipientID int64, priority int) error
	Delete(recipientID int64) error
}

// relaySpool is the production MailQueue: it opens the shared relay spool at the
// configured DSN/path for each call and closes it before returning.
type relaySpool struct{ target string }

func withRelaySpool(target string, fn func(*relay.Spool) error) error {
	sp, err := relay.Open(target)
	if err != nil {
		return err
	}
	err = fn(sp)
	if cerr := sp.Close(); err == nil {
		err = cerr
	}
	return err
}

func (rs relaySpool) List() (entries []relay.QueueEntry, err error) {
	return rs.ListLane("")
}

func (rs relaySpool) ListLane(lane string) (entries []relay.QueueEntry, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var lerr error
		entries, lerr = sp.ListFiltered(lane)
		return lerr
	})
	return entries, err
}

func (rs relaySpool) Stats() (sum relay.QueueSummary, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var serr error
		sum, serr = sp.QueueStats()
		return serr
	})
	return sum, err
}

func (rs relaySpool) RetryNow(recipientID int64) error {
	return withRelaySpool(rs.target, func(sp *relay.Spool) error {
		return sp.RetryNow(recipientID, time.Now())
	})
}

func (rs relaySpool) Reprioritize(recipientID int64, priority int) error {
	return withRelaySpool(rs.target, func(sp *relay.Spool) error {
		return sp.Reprioritize(recipientID, priority)
	})
}

func (rs relaySpool) Delete(recipientID int64) error {
	return withRelaySpool(rs.target, func(sp *relay.Spool) error {
		return sp.Delete(recipientID)
	})
}

// mailqView is one queued delivery rendered for the admin page: the identity and
// envelope, a derived status, priority lane, and human-readable times and size.
type mailqView struct {
	ID           int64
	From         string
	Recipient    string
	Attempts     int
	Enqueued     stamp
	NextAttempt  stamp
	Status       string
	LastError    string
	Size         string
	MTPriority   int
	PriorityLane string
}

// mailqViews reads the queue filtered by optional lane and projects each entry for display.
func (s *Server) mailqViews(c clock, lang, lane string) ([]mailqView, error) {
	entries, err := s.mailq.ListLane(lane)
	if err != nil {
		return nil, err
	}
	out := make([]mailqView, 0, len(entries))
	for _, e := range entries {
		status, next := deriveMailqStatus(c, e)
		priorityLane := e.PriorityLane
		if priorityLane == "" {
			priorityLane = relay.LaneForPriority(e.MTPriority)
		}
		out = append(out, mailqView{
			ID: e.RecipientID, From: e.From, Recipient: e.Recipient, Attempts: e.Attempts,
			Enqueued: c.at(e.EnqueuedAt), NextAttempt: next,
			Status: status, LastError: e.LastError, Size: sizeMsg(int64(e.Size), lang),
			MTPriority: e.MTPriority, PriorityLane: priorityLane,
		})
	}
	return out, nil
}

func deriveMailqStatus(c clock, e relay.QueueEntry) (string, stamp) {
	status := "Pending"
	var next stamp
	if e.Attempts > 0 || e.LastError != "" {
		status = "Deferred"
		next = c.at(e.NextAttempt)
	}
	if e.Interrupted {
		status = "Interrupted"
	}
	if e.Held {
		status, next = "Held", stamp{}
	}
	return status, next
}

// handleUIMailq renders the outbound mail-queue page (system admins or QueueOperator).
func (s *Server) handleUIMailq(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	lane, err := relay.NormalizeLaneFilter(r.URL.Query().Get("lane"))
	errMsg := ""
	if err != nil {
		lane = ""
		errMsg = "mailq.invalidLane"
	}
	data := s.mailqPanelData(r, s.canOperateQueue(cl.UserID), lane, errMsg)
	data["Nav"] = "mailq"
	s.render(w, r, "mailq.html", data)
}

// handleUIMailqPanel renders just the queue table (refresh / post-action swap).
func (s *Server) handleUIMailqPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	lane, err := relay.NormalizeLaneFilter(r.URL.Query().Get("lane"))
	errMsg := ""
	if err != nil {
		lane = ""
		errMsg = "mailq.invalidLane"
	}
	s.renderMailqPanel(w, r, s.canOperateQueue(cl.UserID), lane, errMsg)
}

// handleUIMailqRetry flushes a deferred entry to immediate retry, then re-renders
// the queue panel.
func (s *Server) handleUIMailqRetry(w http.ResponseWriter, r *http.Request) {
	s.handleUIMailqEntryOp(w, r, "mailq.flushFailed", s.mailq.RetryNow)
}

// handleUIMailqDelete drops a queued entry (no bounce), then re-renders the panel.
func (s *Server) handleUIMailqDelete(w http.ResponseWriter, r *http.Request) {
	s.handleUIMailqEntryOp(w, r, "mailq.deleteFailed", s.mailq.Delete)
}

// handleUIMailqPriority updates an entry's RFC 6710 MT-PRIORITY and lane.
func (s *Server) handleUIMailqPriority(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	lane, laneErr := relay.NormalizeLaneFilter(r.PostFormValue("lane"))
	if laneErr != nil {
		lane = ""
	}
	id, idErr := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	prio, pErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("priority")))
	errMsg := ""
	switch {
	case idErr != nil:
		errMsg = s.notice("mailq.priorityFailed", idErr)
	case pErr != nil || !relay.ValidPriority(prio):
		errMsg = "mailq.invalidPriority"
	default:
		if err := s.mailq.Reprioritize(id, prio); err != nil {
			errMsg = s.notice("mailq.priorityFailed", err)
		}
	}
	s.renderMailqPanel(w, r, s.canOperateQueue(cl.UserID), lane, errMsg)
}

func (s *Server) handleUIMailqEntryOp(w http.ResponseWriter, r *http.Request, failKey string, op func(int64) error) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	lane, laneErr := relay.NormalizeLaneFilter(r.PostFormValue("lane"))
	if laneErr != nil {
		lane = ""
	}
	errMsg := ""
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil {
		errMsg = s.notice(failKey, err)
	} else if err := op(id); err != nil {
		errMsg = s.notice(failKey, err)
	}
	s.renderMailqPanel(w, r, s.canOperateQueue(cl.UserID), lane, errMsg)
}

func (s *Server) mailqPanelData(r *http.Request, canOperate bool, lane, errMsg string) map[string]any {
	views, err := s.mailqViews(requestClock(r), requestLang(r), lane)
	if err != nil && errMsg == "" {
		errMsg = s.notice("mailq.unread", err)
	}
	sum, serr := s.mailq.Stats()
	if serr != nil && errMsg == "" {
		errMsg = s.notice("mailq.unread", serr)
	}
	return map[string]any{
		"CSRF":       csrfCookieValue(r),
		"Queue":      views,
		"Summary":    sum,
		"Lane":       lane,
		"Error":      errMsg,
		"CanOperate": canOperate,
	}
}

// renderMailqPanel renders the queue table partial with the current entries and an
// optional error banner.
func (s *Server) renderMailqPanel(w http.ResponseWriter, r *http.Request, canOperate bool, lane, errMsg string) {
	s.render(w, r, "mailq-panel", s.mailqPanelData(r, canOperate, lane, errMsg))
}

// handleGetMailq returns the queue as JSON, optionally filtered by ?lane=.
func (s *Server) handleGetMailq(w http.ResponseWriter, r *http.Request) {
	lane, err := relay.NormalizeLaneFilter(r.URL.Query().Get("lane"))
	if err != nil {
		http.Error(w, "invalid lane", http.StatusBadRequest)
		return
	}
	entries, err := s.mailq.ListLane(lane)
	if err != nil {
		s.fail(w, "could not read the mail queue", err, http.StatusInternalServerError)
		return
	}
	if entries == nil {
		entries = []relay.QueueEntry{}
	}
	writeJSON(w, entries)
}

// handleGetMailqSummary returns queue totals and per-lane counts as JSON.
func (s *Server) handleGetMailqSummary(w http.ResponseWriter, _ *http.Request) {
	sum, err := s.mailq.Stats()
	if err != nil {
		s.fail(w, "could not read the mail queue summary", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, sum)
}

// handleReprioritizeMailq updates a queued recipient's RFC 6710 MT-PRIORITY.
func (s *Server) handleReprioritizeMailq(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	var req struct {
		Priority *int `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Priority == nil {
		http.Error(w, "priority is required", http.StatusBadRequest)
		return
	}
	if !relay.ValidPriority(*req.Priority) {
		http.Error(w, "priority must be between -9 and 9", http.StatusBadRequest)
		return
	}
	if err := s.mailq.Reprioritize(id, *req.Priority); err != nil {
		s.fail(w, "could not reprioritize entry", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRetryMailq flushes one queued entry to immediate retry (system admins).
func (s *Server) handleRetryMailq(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.mailq.RetryNow(id); err != nil {
		s.fail(w, "could not flush entry", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteMailq drops one queued entry without a bounce (system admins).
func (s *Server) handleDeleteMailq(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	if err := s.mailq.Delete(id); err != nil {
		s.fail(w, "could not delete entry", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
