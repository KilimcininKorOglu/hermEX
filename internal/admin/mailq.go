package admin

import (
	"net/http"
	"strconv"
	"time"

	"hermex/internal/relay"
)

// MailQueue is the administrative view onto the outbound relay spool: list the
// queued recipient deliveries, flush a deferred one to immediate retry, or drop
// one. The concrete relaySpool satisfies it; tests substitute a real spool at a
// temp path (the spool is plain SQLite, so no fake is needed). It is the native
// equivalent of a postfix-style mail-queue page, hermEX has no postfix, so it
// reads its own durable relay spool instead.
type MailQueue interface {
	List() ([]relay.QueueEntry, error)
	Stats() (relay.QueueSummary, error)
	RetryNow(recipientID int64) error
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
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var lerr error
		entries, lerr = sp.List()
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

func (rs relaySpool) Delete(recipientID int64) error {
	return withRelaySpool(rs.target, func(sp *relay.Spool) error {
		return sp.Delete(recipientID)
	})
}

// mailqView is one queued delivery rendered for the admin page: the identity and
// envelope, a derived status, and human-readable times and size.
type mailqView struct {
	ID          int64
	From        string
	Recipient   string
	Attempts    int
	Enqueued    stamp
	NextAttempt stamp
	Status      string
	LastError   string
	Size        string
}

// mailqViews reads the queue and projects each entry for display. An entry that
// has been attempted (has a recorded error) is "Deferred" and shows its next
// retry time; one awaiting its first attempt is "Pending".
func (s *Server) mailqViews(c clock, lang string) ([]mailqView, error) {
	entries, err := s.mailq.List()
	if err != nil {
		return nil, err
	}
	out := make([]mailqView, 0, len(entries))
	for _, e := range entries {
		status := "Pending"
		var next stamp
		if e.Attempts > 0 || e.LastError != "" {
			status = "Deferred"
			next = c.at(e.NextAttempt)
		}
		// An interrupted row is never handed back to delivery (it may already have
		// been accepted by the recipient's server), so it would otherwise sit here
		// looking like an ordinary deferral that never retries.
		if e.Interrupted {
			status = "Interrupted"
		}
		// A held row waits for an administrator, so it has no next retry to show.
		if e.Held {
			status, next = "Held", stamp{}
		}
		out = append(out, mailqView{
			ID: e.RecipientID, From: e.From, Recipient: e.Recipient, Attempts: e.Attempts,
			Enqueued: c.at(e.EnqueuedAt), NextAttempt: next,
			Status: status, LastError: e.LastError, Size: sizeMsg(int64(e.Size), lang),
		})
	}
	return out, nil
}

// handleUIMailq renders the outbound mail-queue page (system admins or QueueOperator).
func (s *Server) handleUIMailq(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	views, err := s.mailqViews(requestClock(r), requestLang(r))
	errMsg := ""
	if err != nil {
		errMsg = s.notice("mailq.unread", err)
	}
	s.render(w, r, "mailq.html", map[string]any{
		"Nav": "mailq", "CSRF": csrfCookieValue(r), "Queue": views, "Error": errMsg,
		"CanOperate": s.canOperateQueue(cl.UserID),
	})
}

// handleUIMailqPanel renders just the queue table (refresh / post-action swap).
func (s *Server) handleUIMailqPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	s.renderMailqPanel(w, r, s.canOperateQueue(cl.UserID), "")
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

func (s *Server) handleUIMailqEntryOp(w http.ResponseWriter, r *http.Request, failKey string, op func(int64) error) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	errMsg := ""
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil {
		errMsg = s.notice(failKey, err)
	} else if err := op(id); err != nil {
		errMsg = s.notice(failKey, err)
	}
	s.renderMailqPanel(w, r, s.canOperateQueue(cl.UserID), errMsg)
}

// renderMailqPanel renders the queue table partial with the current entries and an
// optional error banner.
func (s *Server) renderMailqPanel(w http.ResponseWriter, r *http.Request, canOperate bool, errMsg string) {
	views, err := s.mailqViews(requestClock(r), requestLang(r))
	if err != nil && errMsg == "" {
		errMsg = s.notice("mailq.unread", err)
	}
	s.render(w, r, "mailq-panel", map[string]any{
		"CSRF": csrfCookieValue(r), "Queue": views, "Error": errMsg, "CanOperate": canOperate,
	})
}

// handleGetMailq returns the queue as JSON (system admins).
func (s *Server) handleGetMailq(w http.ResponseWriter, r *http.Request) {
	entries, err := s.mailq.List()
	if err != nil {
		s.fail(w, "could not read the mail queue", err, http.StatusInternalServerError)
		return
	}
	if entries == nil {
		entries = []relay.QueueEntry{}
	}
	writeJSON(w, entries)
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
