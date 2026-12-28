package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/observability"
)

// MessageTraceStore is the optional directory capability backing message trace API and UI.
type MessageTraceStore interface {
	ListMessageTraces(f directory.MessageTraceFilter) ([]directory.MessageTrace, int, error)
	GetMessageTrace(traceID string) (directory.MessageTraceDetail, bool, error)
	GetMessageTraceSettings() (directory.MessageTraceSettings, error)
	SetMessageTraceSettings(s directory.MessageTraceSettings) error
}

func (s *Server) messageTraceStore() (MessageTraceStore, bool) {
	st, ok := s.dir.(MessageTraceStore)
	return st, ok
}

func (s *Server) registerMessageTraceRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/message-trace", s.protect(http.HandlerFunc(s.handleListMessageTraces)))
	mux.Handle("GET /admin/message-trace/export", s.protect(http.HandlerFunc(s.handleExportMessageTraces)))
	mux.Handle("GET /admin/message-trace/settings", s.protect(http.HandlerFunc(s.handleGetMessageTraceSettings)))
	mux.Handle("PUT /admin/message-trace/settings", s.protect(s.requireSystem(s.handleSetMessageTraceSettings)))
	mux.Handle("GET /admin/message-trace/{traceID}", s.protect(http.HandlerFunc(s.handleGetMessageTrace)))

	mux.HandleFunc("GET /admin/ui/message-trace", s.handleUIMessageTracePage)
	mux.HandleFunc("GET /admin/ui/message-trace/{traceID}", s.handleUIMessageTraceDetail)
	mux.HandleFunc("POST /admin/ui/message-trace/settings", s.handleUISaveMessageTraceSettings)
}

func applyMessageTraceQueryParams(r *http.Request, f *directory.MessageTraceFilter) {
	q := r.URL.Query()
	f.OTelTraceID = resolveOTelTraceFilter(q.Get("otel_trace_id"), q.Get("traceparent"))
	f.Sender = strings.TrimSpace(q.Get("sender"))
	f.Recipient = strings.TrimSpace(q.Get("recipient"))
	f.MessageID = strings.TrimSpace(q.Get("message_id"))
	f.Status = strings.TrimSpace(q.Get("status"))
	f.Direction = strings.TrimSpace(q.Get("direction"))
	f.Source = strings.TrimSpace(q.Get("source"))
	f.Query = strings.TrimSpace(q.Get("q"))
	f.Since = parseAuditTimeParam(firstNonEmptyStr(q.Get("since"), q.Get("from")), false)
	f.Until = parseAuditTimeParam(firstNonEmptyStr(q.Get("until"), q.Get("to")), true)
	f.Limit = parseBoundedInt(q.Get("limit"), 100, 1000)
	f.Offset = max(parseBoundedInt(q.Get("offset"), 0, 1000000), 0)
}

func resolveOTelTraceFilter(otelID, traceparent string) string {
	if v := strings.ToLower(strings.TrimSpace(otelID)); v != "" {
		return v
	}
	tp := strings.TrimSpace(traceparent)
	if tp == "" {
		return ""
	}
	if parsed := observability.ParseTraceparentTraceID(tp); parsed != "" {
		return parsed
	}
	// Fail closed on malformed traceparent input so no unrelated traces match.
	return "__invalid__"
}

func (s *Server) messageTraceFilterForUser(r *http.Request, userID int64) (directory.MessageTraceFilter, bool, error) {
	all, domIDs, allowed, err := s.callerMessageTraceScope(userID)
	if err != nil {
		return directory.MessageTraceFilter{}, false, err
	}
	if !allowed {
		return directory.MessageTraceFilter{}, false, nil
	}
	f := directory.MessageTraceFilter{AllScopes: all, DomainIDs: domIDs}
	applyMessageTraceQueryParams(r, &f)
	return f, true, nil
}

func traceInScope(all bool, domIDs []int64, t directory.MessageTrace) bool {
	if all {
		return true
	}
	return (t.SenderDomainID > 0 && slices.Contains(domIDs, t.SenderDomainID)) ||
		(t.RecipientDomainID > 0 && slices.Contains(domIDs, t.RecipientDomainID))
}

func (s *Server) handleListMessageTraces(w http.ResponseWriter, r *http.Request) {
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	f, allowed, err := s.messageTraceFilterForUser(r, claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	items, total, err := store.ListMessageTraces(f)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"traces":     normalizeNilSlice(items),
		"total":      total,
		"limit":      f.Limit,
		"offset":     f.Offset,
		"all_scopes": f.AllScopes,
	})
}

func (s *Server) handleGetMessageTrace(w http.ResponseWriter, r *http.Request) {
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	all, domIDs, allowed, err := s.callerMessageTraceScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	det, found, err := store.GetMessageTrace(r.PathValue("traceID"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "message trace not found", http.StatusNotFound)
		return
	}
	if !traceInScope(all, domIDs, det.Trace) {
		http.Error(w, "forbidden: trace is outside your scope", http.StatusForbidden)
		return
	}
	writeJSON(w, det)
}

func (s *Server) handleExportMessageTraces(w http.ResponseWriter, r *http.Request) {
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	f, allowed, err := s.messageTraceFilterForUser(r, claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	if r.URL.Query().Get("limit") == "" {
		f.Limit = 1000
	}
	items, total, err := store.ListMessageTraces(f)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "mailflow",
		Action:      "message_trace.export",
		TargetType:  "message_trace",
		Target:      format,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"count": len(items), "total": total, "all_scopes": f.AllScopes}),
	})
	if format == "csv" {
		s.writeMessageTraceCSV(w, items)
		return
	}
	s.writeMessageTraceJSON(w, items, total)
}

func (s *Server) writeMessageTraceJSON(w http.ResponseWriter, items []directory.MessageTrace, total int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="message-trace.json"`)
	if err := json.NewEncoder(w).Encode(map[string]any{"traces": normalizeNilSlice(items), "total": total}); err != nil {
		s.fail(w, "encode error", err, http.StatusInternalServerError)
	}
}

func (s *Server) writeMessageTraceCSV(w http.ResponseWriter, items []directory.MessageTrace) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	header := []string{"trace_id", "otel_trace_id", "started_at", "direction", "source", "sender", "recipient", "subject", "message_id", "size_bytes", "remote_ip", "tls_version", "spam_score", "spam_verdict", "av_verdict", "status", "status_detail"}
	if err := cw.Write(header); err != nil {
		s.fail(w, "csv error", err, http.StatusInternalServerError)
		return
	}
	for idx := range items {
		t := items[idx]
		row := []string{
			t.TraceID, t.OTelTraceID,
			time.Unix(t.StartedAt, 0).UTC().Format(time.RFC3339),
			t.Direction, t.Source, t.Sender, t.Recipient, t.Subject, t.MessageID,
			strconv.FormatInt(t.SizeBytes, 10), t.RemoteIP, t.TLSVersion,
			strconv.Itoa(t.SpamScore), t.SpamVerdict, t.AVVerdict, t.Status, t.StatusDetail,
		}
		if err := cw.Write(row); err != nil {
			s.fail(w, "csv error", err, http.StatusInternalServerError)
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.fail(w, "csv error", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="message-trace.csv"`)
	if _, err := w.Write(buf.Bytes()); err != nil {
		s.fail(w, "write error", err, http.StatusInternalServerError)
	}
}

func (s *Server) handleGetMessageTraceSettings(w http.ResponseWriter, r *http.Request) {
	if !s.canReadAllMessageTraces(claimsOf(r).UserID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	st, err := store.GetMessageTraceSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetMessageTraceSettings(w http.ResponseWriter, r *http.Request) {
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	var req directory.MessageTraceSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := store.SetMessageTraceSettings(req); err != nil {
		if errors.Is(err, directory.ErrInvalidMessageTraceSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	updated, gErr := store.GetMessageTraceSettings()
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "settings",
		Action:      "message_trace_settings.update",
		TargetType:  "message_trace_settings",
		Target:      "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": updated.Enabled, "retention_days": updated.RetentionDays}),
	})
	writeJSON(w, updated)
}
