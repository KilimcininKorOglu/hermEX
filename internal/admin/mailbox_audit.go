package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// MailboxAuditStore is the optional directory capability backing Search-MailboxAuditLog.
type MailboxAuditStore interface {
	GetMailboxAuditSettings() (directory.MailboxAuditSettings, bool, error)
	SetMailboxAuditSettings(s directory.MailboxAuditSettings) error
	ListMailboxAuditEntries(f directory.AuditFilter) ([]directory.MailboxAuditEntry, int, error)
}

func (s *Server) mailboxAuditStore() (MailboxAuditStore, bool) {
	st, ok := s.dir.(MailboxAuditStore)
	return st, ok
}

func (s *Server) registerMailboxAuditRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/mailbox-audit/settings", s.protect(s.requireSystemRead(s.handleGetMailboxAuditSettings)))
	mux.Handle("PUT /admin/mailbox-audit/settings", s.protect(s.requireSystem(s.handleSetMailboxAuditSettings)))
	mux.Handle("GET /admin/mailbox-audit", s.protect(http.HandlerFunc(s.handleListMailboxAudit)))
	mux.Handle("GET /admin/mailbox-audit/export", s.protect(http.HandlerFunc(s.handleExportMailboxAudit)))

	mux.HandleFunc("GET /admin/ui/mailbox-audit", s.handleUIMailboxAudit)
	mux.HandleFunc("POST /admin/ui/mailbox-audit/settings", s.handleUISaveMailboxAuditSettings)
}

func (s *Server) handleGetMailboxAuditSettings(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.mailboxAuditStore()
	if !ok {
		http.Error(w, "mailbox audit unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetMailboxAuditSettings()
	if err != nil {
		s.fail(w, "could not read mailbox audit settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type mailboxAuditPatch struct {
	Enabled        *bool `json:"enabled"`
	DelegateRead   *bool `json:"delegate_read"`
	DelegateMove   *bool `json:"delegate_move"`
	DelegateDelete *bool `json:"delegate_delete"`
	DelegateExport *bool `json:"delegate_export"`
	DelegateSend   *bool `json:"delegate_send"`
	AdminAccess    *bool `json:"admin_access"`
	OwnerAccess    *bool `json:"owner_access"`
	OwnerRead      *bool `json:"owner_read"`
	OwnerMove      *bool `json:"owner_move"`
	OwnerDelete    *bool `json:"owner_delete"`
	OwnerExport    *bool `json:"owner_export"`
}

func applyMailboxAuditPatch(cfg *directory.MailboxAuditSettings, p mailboxAuditPatch) {
	setIf(&cfg.Enabled, p.Enabled)
	setIf(&cfg.DelegateRead, p.DelegateRead)
	setIf(&cfg.DelegateMove, p.DelegateMove)
	setIf(&cfg.DelegateDelete, p.DelegateDelete)
	setIf(&cfg.DelegateExport, p.DelegateExport)
	setIf(&cfg.DelegateSend, p.DelegateSend)
	setIf(&cfg.AdminAccess, p.AdminAccess)
	setIf(&cfg.OwnerAccess, p.OwnerAccess)
	setIf(&cfg.OwnerRead, p.OwnerRead)
	setIf(&cfg.OwnerMove, p.OwnerMove)
	setIf(&cfg.OwnerDelete, p.OwnerDelete)
	setIf(&cfg.OwnerExport, p.OwnerExport)
}

func (s *Server) handleSetMailboxAuditSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.mailboxAuditStore()
	if !ok {
		http.Error(w, "mailbox audit unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetMailboxAuditSettings()
	if err != nil {
		s.fail(w, "could not read mailbox audit settings", err, http.StatusInternalServerError)
		return
	}
	var patch mailboxAuditPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	applyMailboxAuditPatch(&cfg, patch)
	if err := st.SetMailboxAuditSettings(cfg); err != nil {
		s.fail(w, "could not save mailbox audit settings", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "audit", Action: "mailbox_audit.settings", TargetType: "settings", Target: "mailbox_audit",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": cfg.Enabled, "owner_access": cfg.OwnerAccess}),
	})
	updated, _, uErr := st.GetMailboxAuditSettings()
	if uErr != nil {
		writeJSON(w, cfg)
		return
	}
	writeJSON(w, updated)
}

func applyMailboxAuditParams(r *http.Request, f *directory.AuditFilter) {
	applyAuditQueryParams(r, f)
	f.Category = "mailbox"
	if mbox := strings.TrimSpace(r.URL.Query().Get("mailbox")); mbox != "" {
		f.Target = mbox
	}
}

func (s *Server) handleListMailboxAudit(w http.ResponseWriter, r *http.Request) {
	st, ok := s.mailboxAuditStore()
	if !ok {
		http.Error(w, "mailbox audit unavailable", http.StatusNotImplemented)
		return
	}
	f, sc, allowed, err := s.auditFilterForCaller(r)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	applyMailboxAuditParams(r, &f)
	items, total, err := st.ListMailboxAuditEntries(f)
	if err != nil {
		s.fail(w, "could not query mailbox audit log", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"entries":    items,
		"total":      total,
		"limit":      f.Limit,
		"offset":     f.Offset,
		"all_scopes": sc.allRead,
	})
}

func (s *Server) handleExportMailboxAudit(w http.ResponseWriter, r *http.Request) {
	st, ok := s.mailboxAuditStore()
	if !ok {
		http.Error(w, "mailbox audit unavailable", http.StatusNotImplemented)
		return
	}
	f, sc, allowed, err := s.auditFilterForCaller(r)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	applyMailboxAuditParams(r, &f)
	if r.URL.Query().Get("limit") == "" {
		f.Limit = 1000
	}
	items, total, err := st.ListMailboxAuditEntries(f)
	if err != nil {
		s.fail(w, "could not export mailbox audit log", err, http.StatusInternalServerError)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	s.recordAuditExportEvent(r, "mailbox_"+format, len(items), sc.allRead)
	writeMailboxAuditExport(w, format, items, total)
}

func writeMailboxAuditExport(w http.ResponseWriter, format string, items []directory.MailboxAuditEntry, total int) {
	switch format {
	case "csv":
		data, err := renderMailboxAuditCSV(items)
		if err != nil {
			http.Error(w, "export failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hermex-mailbox-audit.csv"`)
		writeRawBytes(w, data)
	case "ndjson":
		var buf bytes.Buffer
		for i := range items {
			b, err := json.Marshal(items[i])
			if err != nil {
				http.Error(w, "export failed", http.StatusInternalServerError)
				return
			}
			if _, wErr := buf.Write(b); wErr != nil {
				http.Error(w, "export failed", http.StatusInternalServerError)
				return
			}
			if wErr := buf.WriteByte('\n'); wErr != nil {
				http.Error(w, "export failed", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hermex-mailbox-audit.ndjson"`)
		writeRawBytes(w, buf.Bytes())
	default:
		writeJSON(w, map[string]any{"entries": items, "total": total})
	}
}

func renderMailboxAuditCSV(items []directory.MailboxAuditEntry) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write([]string{
		"id", "occurred_at", "source", "action", "outcome",
		"actor", "actor_type", "mailbox", "remote_ip",
		"message_id", "subject", "folder", "destination", "format", "count",
	}); err != nil {
		return nil, err
	}
	for i := range items {
		it := items[i]
		row := []string{
			strconv.FormatInt(it.ID, 10), strconv.FormatInt(it.OccurredAt, 10),
			it.Source, it.Action, it.Outcome, it.Actor, it.ActorType,
			it.Target, it.RemoteIP, it.MessageID, it.Subject, it.Folder,
			it.Destination, it.Format, strconv.Itoa(it.Count),
		}
		if err := cw.Write(row); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}
