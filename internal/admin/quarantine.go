package admin

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// quarantineMsg is one Junk-folder message shown in the admin quarantine review:
// metadata only (date, sender, subject, size), never the body, so an admin
// reviewing a user's quarantine for false positives does not read their mail.
type quarantineMsg struct {
	UID     uint32
	Date    stamp
	Sender  string
	Subject string
	Size    string
}

// handleUIQuarantine renders a user's Junk folder for admin review: each message's
// metadata with per-message release and delete controls. It is a read page, gated on
// system read authority only; the state-changing release and delete are gated
// separately with CSRF.
func (s *Server) handleUIQuarantine(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiRequireCapPage(s.canReadQuarantine, w, r); !ok {
		return
	}
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	s.renderQuarantine(w, r, r.PathValue("email"), maildir, csrfCookieValue(r), panelNotice{})
}

// handleUIQuarantineRelease moves a quarantined message from Junk back to the inbox,
// the admin has judged it a false positive (ham), so it is filed without re-scoring,
// and re-renders the panel. A UID that has since moved (the user acted via webmail, or
// new mail shifted the folder) yields a benign notice, not an error.
func (s *Server) handleUIQuarantineRelease(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	uid, uidOK := quarantineUID(r)
	email := r.PathValue("email")
	notice := okNotice("userQuarantine.released")
	if !uidOK {
		notice = warnNotice("userQuarantine.releaseFailed")
	} else if err := s.mutateQuarantineItem(r.Context(), email, maildir, "release", uid); err != nil {
		notice = warnNotice("userQuarantine.releaseFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "user_quarantine_release", logging.Fields{
			"email": email, "uid": uid,
		})
	}
	s.renderQuarantine(w, r, email, maildir, csrfCookieValue(r), notice)
}

// handleUIQuarantineDelete permanently deletes a quarantined message and re-renders
// the panel. As with release, a UID that is already gone yields a benign notice.
func (s *Server) handleUIQuarantineDelete(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	uid, uidOK := quarantineUID(r)
	email := r.PathValue("email")
	notice := okNotice("userQuarantine.deleted")
	if !uidOK {
		notice = warnNotice("userQuarantine.deleteFailed")
	} else if err := s.mutateQuarantineItem(r.Context(), email, maildir, "delete", uid); err != nil {
		notice = warnNotice("userQuarantine.deleteFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "user_quarantine_delete", logging.Fields{
			"email": email, "uid": uid,
		})
	}
	s.renderQuarantine(w, r, email, maildir, csrfCookieValue(r), notice)
}

func (s *Server) mutateQuarantineItem(ctx context.Context, email, maildir, op string, uid uint32) error {
	if nodeID, remote := s.remoteUserNode(email); remote {
		_, err := s.bridge.AdminQuarantine(ctx, nodeID, podbridge.AdminQuarantineReq{
			Op: op, Maildir: maildir, UID: uid,
		})
		return err
	}
	return s.quarantineMutate(maildir, func(st *objectstore.Store) error {
		if op == "release" {
			_, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), uid, int64(mapi.PrivateFIDInbox))
			return err
		}
		return st.HoldSafeDeleteUID(int64(mapi.PrivateFIDJunk), uid)
	})
}

// quarantineUID reads the target message UID from the posted form.
func quarantineUID(r *http.Request) (uint32, bool) {
	uid, err := strconv.ParseUint(r.PostFormValue("uid"), 10, 32)
	return uint32(uid), err == nil
}

// quarantineMutate runs fn against the existing mailbox store. A mailbox that was
// never provisioned has no quarantined message to act on, so it is not created.
func (s *Server) quarantineMutate(maildir string, fn func(*objectstore.Store) error) error {
	return withExistingStore(maildir, fn)
}

// renderQuarantine reads the user's Junk folder and renders the quarantine panel. A
// mailbox that was never provisioned shows an empty quarantine, and is not created
// by the read; a store that fails to open is reported.
func (s *Server) listQuarantineItems(ctx context.Context, email, maildir string) ([]podbridge.QuarantineItem, bool, error) {
	if nodeID, remote := s.remoteUserNode(email); remote {
		resp, err := s.bridge.AdminQuarantine(ctx, nodeID, podbridge.AdminQuarantineReq{
			Op: "list", Maildir: maildir,
		})
		return resp.Items, true, err
	}
	st, err := objectstore.OpenExisting(maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if cerr := st.Close(); cerr != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin,
			Name: "quarantine.store_close.fail", Err: cerr.Error(),
		})
	}
	if err != nil {
		return nil, true, err
	}
	items := make([]podbridge.QuarantineItem, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, podbridge.QuarantineItem{
			UID: m.UID, InternalDate: m.InternalDate, Sender: m.Sender, Subject: m.Subject, Size: m.Size,
		})
	}
	return items, true, nil
}

func (s *Server) renderQuarantine(w http.ResponseWriter, r *http.Request, email, maildir, csrf string, notice panelNotice) {
	data := map[string]any{"Email": email, "CSRF": csrf, "Notice": notice}
	items, provisioned, err := s.listQuarantineItems(r.Context(), email, maildir)
	if !provisioned {
		s.render(w, r, "quarantine", data)
		return
	}
	if err != nil {
		data["Error"] = s.notice("userQuarantine.junkUnread", err)
		s.render(w, r, "quarantine", data)
		return
	}
	c, lang := requestClock(r), requestLang(r)
	views := make([]quarantineMsg, 0, len(items))
	for _, m := range items {
		views = append(views, quarantineMsg{
			UID:     m.UID,
			Date:    c.at(m.InternalDate),
			Sender:  m.Sender,
			Subject: m.Subject,
			Size:    sizeMsg(m.Size, lang),
		})
	}
	data["Messages"] = views
	s.render(w, r, "quarantine", data)
}

func (s *Server) authorizeUserQuarantineREST(w http.ResponseWriter, r *http.Request, write bool) (claims, directory.UserDetail, bool) {
	cl := claimsOf(r)
	email := strings.TrimSpace(r.PathValue("email"))
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "could not read user", err, http.StatusInternalServerError)
		return claims{}, directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return claims{}, directory.UserDetail{}, false
	}
	perms := s.adminPerms(cl.UserID)
	allowed := s.canReadQuarantine(cl.UserID) || domainReadAllowed(perms, u.DomainID)
	if write {
		allowed = s.canOperateQuarantine(cl.UserID) || domainWriteAllowed(perms, u.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return claims{}, directory.UserDetail{}, false
	}
	return cl, u, true
}

func (s *Server) handleListUserQuarantineREST(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.authorizeUserQuarantineREST(w, r, false)
	if !ok {
		return
	}
	items, provisioned, err := s.listQuarantineItems(r.Context(), u.Username, u.Maildir)
	if err != nil {
		s.fail(w, "could not list user quarantine", err, http.StatusInternalServerError)
		return
	}
	if !provisioned || items == nil {
		items = []podbridge.QuarantineItem{}
	}
	writeJSON(w, items)
}

func (s *Server) handleReleaseUserQuarantineREST(w http.ResponseWriter, r *http.Request) {
	s.mutateUserQuarantineREST(w, r, "release", "user_quarantine_release")
}

func (s *Server) handleDeleteUserQuarantineREST(w http.ResponseWriter, r *http.Request) {
	s.mutateUserQuarantineREST(w, r, "delete", "user_quarantine_delete")
}

func (s *Server) mutateUserQuarantineREST(w http.ResponseWriter, r *http.Request, op, auditAction string) {
	cl, u, ok := s.authorizeUserQuarantineREST(w, r, true)
	if !ok {
		return
	}
	uidVal, err := strconv.ParseUint(r.PathValue("uid"), 10, 32)
	if err != nil || uidVal == 0 {
		http.Error(w, "invalid message uid", http.StatusBadRequest)
		return
	}
	uid := uint32(uidVal)
	if err := s.mutateQuarantineItem(r.Context(), u.Username, u.Maildir, op, uid); err != nil {
		if errors.Is(err, objectstore.ErrNotProvisioned) || errors.Is(err, objectstore.ErrNotFound) {
			http.Error(w, "quarantined message not found", http.StatusNotFound)
			return
		}
		s.fail(w, "quarantine action failed", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, auditAction, logging.Fields{
		"email": u.Username, "domain_id": u.DomainID, "uid": uid, "action": op,
	})
	writeJSON(w, map[string]any{"ok": true, "email": u.Username, "uid": uid, "action": op})
}
