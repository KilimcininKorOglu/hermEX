package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/siem"
)

func (s *Server) auditFilterForCaller(r *http.Request) (directory.AuditFilter, ruleAccessScopes, bool, error) {
	cl := claimsOf(r)
	sc, err := s.callerAuditScopes(cl.UserID)
	if err != nil {
		return directory.AuditFilter{}, ruleAccessScopes{}, false, err
	}
	if !sc.hasAnyRead() {
		return directory.AuditFilter{}, sc, false, nil
	}
	f := directory.AuditFilter{
		AllScopes: sc.allRead,
		OrgIDs:    sc.orgReadIDs,
		DomainIDs: sc.domReadIDs,
	}
	applyAuditQueryParams(r, &f)
	return f, sc, true, nil
}

func (s *Server) auditFilterForUI(r *http.Request, userID int64) (directory.AuditFilter, ruleAccessScopes, bool, error) {
	sc, err := s.callerAuditScopes(userID)
	if err != nil {
		return directory.AuditFilter{}, ruleAccessScopes{}, false, err
	}
	if !sc.hasAnyRead() {
		return directory.AuditFilter{}, sc, false, nil
	}
	f := directory.AuditFilter{
		AllScopes: sc.allRead,
		OrgIDs:    sc.orgReadIDs,
		DomainIDs: sc.domReadIDs,
	}
	applyAuditQueryParams(r, &f)
	return f, sc, true, nil
}

func applyAuditQueryParams(r *http.Request, f *directory.AuditFilter) {
	q := r.URL.Query()
	f.Source = strings.TrimSpace(q.Get("source"))
	f.Category = strings.TrimSpace(q.Get("category"))
	f.Action = strings.TrimSpace(q.Get("action"))
	f.Outcome = strings.TrimSpace(q.Get("outcome"))
	f.Actor = strings.TrimSpace(q.Get("actor"))
	f.ActorType = strings.TrimSpace(q.Get("actor_type"))
	f.Target = strings.TrimSpace(q.Get("target"))
	f.TargetType = strings.TrimSpace(q.Get("target_type"))
	f.SessionID = strings.TrimSpace(q.Get("session_id"))
	f.CorrelationID = strings.TrimSpace(q.Get("correlation_id"))
	f.RemoteIP = strings.TrimSpace(q.Get("ip"))
	if f.RemoteIP == "" {
		f.RemoteIP = strings.TrimSpace(q.Get("remote_ip"))
	}
	f.Query = strings.TrimSpace(q.Get("q"))
	f.AuthTokenID = parsePositiveInt64(q.Get("token_id"))
	f.Since = parseAuditTimeParam(firstNonEmptyStr(q.Get("since"), q.Get("from")), false)
	f.Until = parseAuditTimeParam(firstNonEmptyStr(q.Get("until"), q.Get("to")), true)
	f.Limit = parseBoundedInt(q.Get("limit"), 100, 1000)
	f.Offset = max(parseBoundedInt(q.Get("offset"), 0, 1000000), 0)
}

func parsePositiveInt64(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func parseBoundedInt(raw string, defVal, maxVal int) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 {
		return defVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func parseAuditTimeParam(raw string, endOfDay bool) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if ts, err := strconv.ParseInt(raw, 10, 64); err == nil && ts > 0 {
		return ts
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.Unix()
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.Unix() + 86399
		}
		return t.Unix()
	}
	return 0
}

func scopeAllowsAuditEvent(sc ruleAccessScopes, ev directory.AuditEvent) bool {
	if sc.allRead {
		return true
	}
	return (ev.OrgID > 0 && slices.Contains(sc.orgReadIDs, ev.OrgID)) ||
		(ev.DomainID > 0 && slices.Contains(sc.domReadIDs, ev.DomainID))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	f, sc, allowed, err := s.auditFilterForCaller(r)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	items, total, err := s.dir.ListAuditEvents(f)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"events":     normalizeNilSlice(items),
		"total":      total,
		"limit":      f.Limit,
		"offset":     f.Offset,
		"all_scopes": sc.allRead,
	})
}

func (s *Server) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid audit event id", http.StatusBadRequest)
		return
	}
	sc, err := s.callerAuditScopes(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	ev, found, err := s.dir.GetAuditEvent(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "audit event not found", http.StatusNotFound)
		return
	}
	if !scopeAllowsAuditEvent(sc, ev) {
		http.Error(w, "forbidden: event is outside your administrative scope", http.StatusForbidden)
		return
	}
	writeJSON(w, ev)
}

func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	f, sc, allowed, err := s.auditFilterForCaller(r)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return
	}
	if r.URL.Query().Get("limit") == "" {
		f.Limit = 1000
	}
	items, total, err := s.dir.ListAuditEvents(f)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	s.recordAuditExportEvent(r, format, len(items), sc.allRead)
	writeAuditExportResponse(w, format, items, total)
}

func (s *Server) recordAuditExportEvent(r *http.Request, format string, count int, allScopes bool) {
	details := encodeSanitizedDetails(map[string]any{
		"format":     format,
		"exported":   count,
		"all_scopes": allScopes,
	})
	s.recordAudit(r, directory.AuditEvent{
		Category:    "audit",
		Action:      "audit.export",
		Outcome:     directory.AuditOutcomeSuccess,
		ActorType:   directory.AuditActorAdmin,
		TargetType:  "audit_trail",
		Target:      format,
		DetailsJSON: details,
	})
}

func writeAuditExportResponse(w http.ResponseWriter, format string, items []directory.AuditEvent, total int) {
	switch format {
	case "csv":
		data, err := RenderAuditCSV(items)
		if err != nil {
			http.Error(w, "export failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hermex-audit.csv"`)
		w.WriteHeader(http.StatusOK)
		n, wErr := w.Write(data)
		if wErr != nil || n < 0 {
			return
		}
	case "ndjson":
		writeAuditBinaryExport(w, "application/x-ndjson; charset=utf-8", "hermex-audit.ndjson", RenderAuditNDJSON(items))
	case "cef":
		writeAuditBinaryExport(w, "text/plain; charset=utf-8", "hermex-audit.cef", siem.RenderAuditCEF(items))
	case "leef":
		writeAuditBinaryExport(w, "text/plain; charset=utf-8", "hermex-audit.leef", siem.RenderAuditLEEF(items))
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hermex-audit.json"`)
		writeJSON(w, map[string]any{"events": normalizeNilSlice(items), "total": total})
	default:
		http.Error(w, "format must be json, ndjson, csv, cef, or leef", http.StatusBadRequest)
	}
}

func writeAuditBinaryExport(w http.ResponseWriter, contentType, filename string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	n, wErr := w.Write(data)
	if wErr != nil || n < 0 {
		return
	}
}

// CSVSafeCell neutralizes spreadsheet formula injection (CWE-1236) while conforming to RFC 4180.
func CSVSafeCell(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	default:
		return v
	}
}

// RenderAuditCSV encodes audit events as RFC 4180 CRLF CSV with CWE-1236 formula neutralization.
func RenderAuditCSV(items []directory.AuditEvent) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	cw.UseCRLF = true
	header := []string{
		"id", "occurred_at_utc", "source", "category", "action", "outcome",
		"actor", "actor_user_id", "actor_type", "auth_method", "auth_token_id", "auth_token_name",
		"session_id", "correlation_id", "remote_ip", "target_type", "target",
		"org_id", "domain_id", "details_json", "prev_hash", "event_hash",
	}
	if err := cw.Write(header); err != nil {
		return nil, err
	}
	for idx := range items {
		row := auditCSVRow(items[idx])
		if err := cw.Write(row); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

func auditCSVRow(ev directory.AuditEvent) []string {
	ts := time.Unix(ev.OccurredAt, 0).UTC().Format(time.RFC3339)
	return []string{
		strconv.FormatInt(ev.ID, 10),
		ts,
		CSVSafeCell(ev.Source),
		CSVSafeCell(ev.Category),
		CSVSafeCell(ev.Action),
		CSVSafeCell(ev.Outcome),
		CSVSafeCell(ev.Actor),
		strconv.FormatInt(ev.ActorUserID, 10),
		CSVSafeCell(ev.ActorType),
		CSVSafeCell(ev.AuthMethod),
		strconv.FormatInt(ev.AuthTokenID, 10),
		CSVSafeCell(ev.AuthTokenName),
		CSVSafeCell(ev.SessionID),
		CSVSafeCell(ev.CorrelationID),
		CSVSafeCell(ev.RemoteIP),
		CSVSafeCell(ev.TargetType),
		CSVSafeCell(ev.Target),
		strconv.FormatInt(ev.OrgID, 10),
		strconv.FormatInt(ev.DomainID, 10),
		CSVSafeCell(ev.DetailsJSON),
		ev.PrevHash,
		ev.EventHash,
	}
}

// RenderAuditNDJSON encodes audit events as newline-delimited JSON objects.
func RenderAuditNDJSON(items []directory.AuditEvent) []byte {
	var buf bytes.Buffer
	for idx := range items {
		line, err := json.Marshal(items[idx])
		if err != nil {
			continue
		}
		if _, wErr := buf.Write(line); wErr != nil {
			return buf.Bytes()
		}
		if bErr := buf.WriteByte('\n'); bErr != nil {
			return buf.Bytes()
		}
	}
	return buf.Bytes()
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.dir.VerifyAuditChain()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleGetAuditSettings(w http.ResponseWriter, r *http.Request) {
	st, found, err := s.dir.GetAuditSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"configured": found, "settings": st})
}

func (s *Server) handleSetAuditSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RetentionDays *int `json:"retention_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RetentionDays == nil || *req.RetentionDays < 0 {
		http.Error(w, "retention_days must be >= 0", http.StatusBadRequest)
		return
	}
	oldSt, oldFound, oldErr := s.dir.GetAuditSettings()
	if err := s.dir.SetAuditRetentionDays(*req.RetentionDays); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "audit.retention", map[string]any{
		"old_days":       auditOld(oldSt.RetentionDays, oldErr),
		"old_configured": oldFound,
		"new_days":       *req.RetentionDays,
	})
	st, found, err := s.dir.GetAuditSettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"configured": found, "settings": st})
}
