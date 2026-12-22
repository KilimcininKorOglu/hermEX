package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

type mailboxAuditRowView struct {
	ID          int64
	Time        stamp
	Source      string
	Action      string
	Outcome     string
	Actor       string
	ActorType   string
	Mailbox     string
	RemoteIP    string
	MessageID   string
	Subject     string
	Folder      string
	Destination string
	Format      string
	Count       int
}

func (s *Server) handleUIMailboxAudit(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	sc, err := s.callerAuditScopes(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	s.render(w, r, "mailbox_audit.html", s.mailboxAuditPageData(r, cl, panelNotice{}))
}

func (s *Server) mailboxAuditPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":    "mailboxAudit",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
		"System": s.isSystemAdmin(cl.UserID),
		"Filter": mailboxAuditFilterMap(r),
	}
	st, ok := s.mailboxAuditStore()
	if !ok {
		data["Error"] = "mailboxAudit.unsupported"
		return data
	}
	cfg, _, sErr := st.GetMailboxAuditSettings()
	if sErr != nil {
		data["Error"] = "mailboxAudit.loadFailed"
		return data
	}
	data["Settings"] = cfg
	f, _, allowed, fErr := s.auditFilterForUI(r, cl.UserID)
	if fErr != nil || !allowed {
		data["Error"] = "mailboxAudit.loadFailed"
		return data
	}
	applyMailboxAuditParams(r, &f)
	items, total, lErr := st.ListMailboxAuditEntries(f)
	if lErr != nil {
		data["Error"] = "mailboxAudit.loadFailed"
		return data
	}
	data["Entries"] = toMailboxAuditRows(items)
	data["Total"] = total
	data["ExportQuery"] = buildMailboxAuditExportQuery(r)
	return data
}

func mailboxAuditFilterMap(r *http.Request) map[string]string {
	q := r.URL.Query()
	return map[string]string{
		"mailbox":    strings.TrimSpace(q.Get("mailbox")),
		"actor":      strings.TrimSpace(q.Get("actor")),
		"actor_type": strings.TrimSpace(q.Get("actor_type")),
		"action":     strings.TrimSpace(q.Get("action")),
		"source":     strings.TrimSpace(q.Get("source")),
		"from":       strings.TrimSpace(q.Get("from")),
		"to":         strings.TrimSpace(q.Get("to")),
		"q":          strings.TrimSpace(q.Get("q")),
	}
}

func buildMailboxAuditExportQuery(r *http.Request) string {
	vals := url.Values{}
	for k, v := range mailboxAuditFilterMap(r) {
		if v != "" {
			vals.Set(k, v)
		}
	}
	if enc := vals.Encode(); enc != "" {
		return "&" + enc
	}
	return ""
}

func toMailboxAuditRows(items []directory.MailboxAuditEntry) []mailboxAuditRowView {
	out := make([]mailboxAuditRowView, 0, len(items))
	for i := range items {
		it := items[i]
		ts := time.Unix(it.OccurredAt, 0).UTC()
		out = append(out, mailboxAuditRowView{
			ID: it.ID,
			Time: stamp{
				ISO:   ts.Format(time.RFC3339),
				Short: ts.Format("2006-01-02 15:04"),
				Full:  ts.Format(time.RFC3339),
			},
			Source:      it.Source,
			Action:      it.Action,
			Outcome:     it.Outcome,
			Actor:       it.Actor,
			ActorType:   it.ActorType,
			Mailbox:     it.Target,
			RemoteIP:    it.RemoteIP,
			MessageID:   it.MessageID,
			Subject:     it.Subject,
			Folder:      it.Folder,
			Destination: it.Destination,
			Format:      it.Format,
			Count:       it.Count,
		})
	}
	return out
}

func (s *Server) handleUISaveMailboxAuditSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, ok := s.mailboxAuditStore()
	if !ok {
		s.render(w, r, "mailbox-audit-settings-panel", map[string]any{"Notice": panelNotice{Kind: "error", Text: "mailboxAudit.unsupported"}})
		return
	}
	cfg := directory.MailboxAuditSettings{
		Enabled:        r.PostFormValue("enabled") != "",
		DelegateRead:   r.PostFormValue("delegate_read") != "",
		DelegateMove:   r.PostFormValue("delegate_move") != "",
		DelegateDelete: r.PostFormValue("delegate_delete") != "",
		DelegateExport: r.PostFormValue("delegate_export") != "",
		DelegateSend:   r.PostFormValue("delegate_send") != "",
		AdminAccess:    r.PostFormValue("admin_access") != "",
		OwnerAccess:    r.PostFormValue("owner_access") != "",
		OwnerRead:      r.PostFormValue("owner_read") != "",
		OwnerMove:      r.PostFormValue("owner_move") != "",
		OwnerDelete:    r.PostFormValue("owner_delete") != "",
		OwnerExport:    r.PostFormValue("owner_export") != "",
	}
	if err := st.SetMailboxAuditSettings(cfg); err != nil {
		s.render(w, r, "mailbox-audit-settings-panel", map[string]any{
			"CSRF": csrfCookieValue(r), "System": true, "Settings": cfg,
			"Notice": panelNotice{Kind: "error", Text: "mailboxAudit.saveFailed"},
		})
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "audit", Action: "mailbox_audit.settings", TargetType: "settings", Target: "mailbox_audit",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": cfg.Enabled, "owner_access": cfg.OwnerAccess, "actor": cl.Login, "updated": strconv.FormatInt(cfg.UpdatedAt, 10)}),
	})
	s.render(w, r, "mailbox-audit-settings-panel", map[string]any{
		"CSRF": csrfCookieValue(r), "System": true, "Settings": cfg,
		"Notice": panelNotice{Kind: "ok", Text: "mailboxAudit.saved"},
	})
}
