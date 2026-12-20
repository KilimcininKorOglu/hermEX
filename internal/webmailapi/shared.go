package webmailapi

import (
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// mailboxCtx is the resolved store for a mail request: the caller's own mailbox,
// their Online Archive (?mailbox=archive), or a shared mailbox (?owner=).
type mailboxCtx struct {
	st      *objectstore.Store
	owner   string // canonical shared-mailbox address; "" for the own mailbox
	shared  bool
	archive bool
	user    string // the authenticated caller's address
}

// openMailbox opens the caller's own mailbox, their Online Archive when
// ?mailbox=archive is set, or a shared mailbox named by ?owner=. All store
// paths are strictly server-derived from directory lookups (IDOR-safe).
func (s *Server) openMailbox(w http.ResponseWriter, r *http.Request) (*mailboxCtx, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	want := strings.TrimSpace(r.URL.Query().Get("owner"))
	wantArchive := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("mailbox")), "archive")
	if wantArchive {
		if want != "" && !strings.EqualFold(want, c.Email) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "archive access denied"})
			return nil, false
		}
		return s.openArchiveMailbox(w, c.Email)
	}
	if want == "" || strings.EqualFold(want, c.Email) {
		st, ok := openSessionStore(w, c)
		if !ok {
			return nil, false
		}
		return &mailboxCtx{st: st, user: c.Email}, true
	}
	return s.openShared(w, r, c.Email, want, c.Jti)
}

// openArchiveMailbox opens the authenticated user's own In-Place Online Archive
// without auto-provisioning.
func (s *Server) openArchiveMailbox(w http.ResponseWriter, user string) (*mailboxCtx, bool) {
	arch, found, err := s.lookupUserArchive(user)
	if err != nil {
		logError("archive-lookup", err, logging.Fields{"user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "archive lookup failed"})
		return nil, false
	}
	if !found || !arch.Enabled || arch.Maildir == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "online archive is not enabled"})
		return nil, false
	}
	st, err := objectstore.OpenExisting(arch.Maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "online archive is not provisioned"})
		return nil, false
	}
	if err != nil {
		logError("archive-open", err, logging.Fields{"user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "online archive unavailable"})
		return nil, false
	}
	return &mailboxCtx{st: st, user: user, archive: true}, true
}

// openOwnMailStore opens the caller's own primary store, or their Online
// Archive when ?mailbox=archive is set. Shared ?owner= access is forbidden.
func (s *Server) openOwnMailStore(w http.ResponseWriter, r *http.Request) (*objectstore.Store, sessionClaims, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, sessionClaims{}, false
	}
	if want := strings.TrimSpace(r.URL.Query().Get("owner")); want != "" && !strings.EqualFold(want, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, sessionClaims{}, false
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("mailbox")), "archive") {
		mb, ok := s.openArchiveMailbox(w, c.Email)
		if !ok {
			return nil, sessionClaims{}, false
		}
		return mb.st, c, true
	}
	st, ok := openSessionStore(w, c)
	return st, c, ok
}

// openOwnMailStoreOnly opens the caller's own primary store or Online Archive
// when the caller's session claims are not needed directly.
func (s *Server) openOwnMailStoreOnly(w http.ResponseWriter, r *http.Request) (*objectstore.Store, bool) {
	st, _, ok := s.openOwnMailStore(w, r)
	return st, ok
}

// openShared opens the shared mailbox the caller named. The store path comes
// from the directory's own SharedMailboxes() listing, never from the request, so
// a forged owner can only ever name a mailbox already shared with this caller.
func (s *Server) openShared(w http.ResponseWriter, r *http.Request, caller, want, jti string) (*mailboxCtx, bool) {
	lister, ok := s.auth.(directory.SharedMailboxLister)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return nil, false
	}
	boxes, err := lister.SharedMailboxes(caller)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "directory error"})
		return nil, false
	}
	for _, b := range boxes {
		if strings.EqualFold(b.Address, want) {
			mb, opened := openSharedStore(w, b, caller)
			if opened {
				s.recordWebmailAudit(r, jti, caller, directory.AuditActorDelegate, sharedAccessAction(r), directory.AuditOutcomeSuccess, b.Address, map[string]any{"method": r.Method, "path": r.URL.Path})
			} else {
				s.recordWebmailAudit(r, jti, caller, directory.AuditActorDelegate, "mailbox.delegate_open", directory.AuditOutcomeDenied, b.Address, map[string]any{"path": r.URL.Path})
			}
			return mb, opened
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	return nil, false
}

// openSharedStore opens one shared mailbox and re-checks the caller's folder
// permission in the store itself, so a stale directory grant cannot open a
// mailbox the store no longer shares.
func openSharedStore(w http.ResponseWriter, b directory.SharedMailbox, caller string) (*mailboxCtx, bool) {
	// The shared mailbox belongs to someone else, so opening it must never
	// provision it.
	st, err := objectstore.OpenExisting(b.StorePath)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return nil, false
	}
	if err != nil {
		logError("shared-mailbox-open", err, logging.Fields{"mailbox": b.Address})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return nil, false
	}
	if !callerMayOpenShared(st, caller) {
		closeStore(st)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, false
	}
	return &mailboxCtx{st: st, owner: b.Address, shared: true, user: caller}, true
}

// callerMayOpenShared is the store-open gate: the caller is an additional store
// owner, holds a folder grant, or is a designated delegate. Per-folder read/write
// rights are still checked per operation.
func callerMayOpenShared(st *objectstore.Store, user string) bool {
	if owner, err := st.IsStoreOwner(user); err == nil && owner {
		return true
	}
	if granted, err := st.HasFolderGrant(user); err == nil && granted {
		return true
	}
	if dels, err := st.GetDelegates(); err == nil {
		for _, d := range dels {
			if strings.EqualFold(d, user) {
				return true
			}
		}
	}
	return false
}

// readAllowed gates a read on a shared folder via FrightsReadAny (a store owner is
// elevated by ResolvePermission). The own mailbox is always allowed.
func (mb *mailboxCtx) readAllowed(fid int64) bool {
	if !mb.shared {
		return true
	}
	rights, err := mb.st.ResolvePermission(fid, mb.user)
	return err == nil && rights&mapi.FrightsReadAny != 0
}

// writeAllowed gates a mutation on a shared folder via FrightsDeleteAny (a store
// owner is elevated by ResolvePermission). The own mailbox is always allowed.
func (mb *mailboxCtx) writeAllowed(fid int64) bool {
	if !mb.shared {
		return true
	}
	rights, err := mb.st.ResolvePermission(fid, mb.user)
	return err == nil && rights&mapi.FrightsDeleteAny != 0
}

// identity is the address the mailbox acts as: the shared mailbox's own address,
// or the caller's for the own mailbox.
func (mb *mailboxCtx) identity() string {
	if mb.shared {
		return mb.owner
	}
	return mb.user
}

func (mb *mailboxCtx) canViewAllPrivate() bool {
	if mb == nil || !mb.shared {
		return true
	}
	allowed, err := mb.st.DelegateCanViewPrivate(mb.user)
	return err == nil && allowed
}

func (mb *mailboxCtx) canViewPrivateItem(msgID int64) bool {
	if mb.canViewAllPrivate() {
		return true
	}
	return !isWebmailPrivateMessage(mb.st, msgID)
}

func (mb *mailboxCtx) filterPrivateMessages(msgs []objectstore.MessageInfo) []objectstore.MessageInfo {
	if mb.canViewAllPrivate() {
		return msgs
	}
	out := make([]objectstore.MessageInfo, 0, len(msgs))
	for i := range msgs {
		if !isWebmailPrivateMessage(mb.st, msgs[i].ID) {
			out = append(out, msgs[i])
		}
	}
	return out
}

func isWebmailPrivateMessage(st *objectstore.Store, msgID int64) bool {
	if st == nil || msgID <= 0 {
		return false
	}
	props, err := st.GetMessageProperties(msgID, mapi.PrSensitivity)
	if err != nil {
		return false
	}
	raw, ok := props.Get(mapi.PrSensitivity)
	if !ok {
		return false
	}
	n, ok := raw.(int32)
	return ok && n >= 2
}

// openPIMStore opens the caller's mailbox or a shared mailbox named by ?owner=
// and enforces every bit in need on fid when accessing a shared mailbox.
func (s *Server) openPIMStore(w http.ResponseWriter, r *http.Request, fid int64, need uint32) (*mailboxCtx, bool) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return nil, false
	}
	if !mb.shared {
		return mb, true
	}
	rights, err := mb.st.ResolvePermission(fid, mb.user)
	if err != nil || rights&need != need {
		closeStore(mb.st)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, false
	}
	return mb, true
}
