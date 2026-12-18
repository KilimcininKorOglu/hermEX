package admin

import (
	"errors"
	"net/http"
	"strconv"

	"hermex/internal/directory"
)

type traceListRow struct {
	TraceID     string
	Started     stamp
	Direction   string
	Source      string
	Sender      string
	Recipient   string
	Subject     string
	SizeBytes   int64
	TLSVersion  string
	SpamScore   int
	SpamVerdict string
	AVVerdict   string
	Status      string
}

type traceEventRow struct {
	Occurred    stamp
	Stage       string
	Status      string
	NodeID      int
	HostOrIP    string
	EgressIP    string
	TLSLabel    string
	TLSPolicy   string
	SMTPCode    int
	Summary     string
	DetailsJSON string
}

func (s *Server) handleUIMessageTracePage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	f, allowed, err := s.messageTraceFilterForUser(r, cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	data, dErr := s.buildMessageTracePageData(r, cl, f, "", "")
	if dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	s.render(w, r, "message_trace.html", data)
}

func (s *Server) buildMessageTracePageData(r *http.Request, cl claims, f directory.MessageTraceFilter, noticeKey, errKey string) (map[string]any, error) {
	c := requestClock(r)
	isSys := s.isSystemAdmin(cl.UserID)
	rows := []traceListRow{}
	total := 0
	st := directory.MessageTraceSettings{Enabled: true, RetentionDays: directory.DefaultMessageTraceRetentionDays}
	store, ok := s.messageTraceStore()
	if !ok {
		errKey = "msgtrace.unsupported"
	} else {
		items, cnt, lErr := store.ListMessageTraces(f)
		if lErr != nil {
			return nil, lErr
		}
		total = cnt
		rows = toTraceListRows(items, c)
		loaded, sErr := store.GetMessageTraceSettings()
		if sErr != nil {
			return nil, sErr
		}
		st = loaded
	}
	q := r.URL.Query()
	return map[string]any{
		"Nav":      "messagetrace",
		"CSRF":     csrfCookieValue(r),
		"System":   isSys,
		"Rows":     rows,
		"Total":    total,
		"Filter":   f,
		"QueryStr": q.Encode(),
		"SinceRaw": firstNonEmptyStr(q.Get("since"), q.Get("from")),
		"UntilRaw": firstNonEmptyStr(q.Get("until"), q.Get("to")),
		"Settings": st,
		"Notice":   noticeKey,
		"Error":    errKey,
	}, nil
}

func toTraceListRows(items []directory.MessageTrace, c clock) []traceListRow {
	out := make([]traceListRow, len(items))
	for i := range items {
		t := items[i]
		out[i] = traceListRow{
			TraceID:     t.TraceID,
			Started:     c.unix(t.StartedAt),
			Direction:   t.Direction,
			Source:      t.Source,
			Sender:      t.Sender,
			Recipient:   t.Recipient,
			Subject:     t.Subject,
			SizeBytes:   t.SizeBytes,
			TLSVersion:  t.TLSVersion,
			SpamScore:   t.SpamScore,
			SpamVerdict: t.SpamVerdict,
			AVVerdict:   t.AVVerdict,
			Status:      t.Status,
		}
	}
	return out
}

func (s *Server) handleUIMessageTraceDetail(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	store, ok := s.messageTraceStore()
	if !ok {
		http.Error(w, "message trace unsupported", http.StatusNotImplemented)
		return
	}
	all, domIDs, allowed, err := s.callerMessageTraceScope(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	det, found, gErr := store.GetMessageTrace(r.PathValue("traceID"))
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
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
	c := requestClock(r)
	evRows := make([]traceEventRow, len(det.Events))
	for i := range det.Events {
		ev := det.Events[i]
		evRows[i] = traceEventRow{
			Occurred:    c.unix(ev.OccurredAt),
			Stage:       ev.Stage,
			Status:      ev.Status,
			NodeID:      ev.NodeID,
			HostOrIP:    firstNonEmptyStr(ev.RemoteHost, ev.RemoteIP),
			EgressIP:    ev.EgressIP,
			TLSLabel:    joinTLSLabel(ev.TLSVersion, ev.TLSCipher),
			TLSPolicy:   ev.TLSPolicy,
			SMTPCode:    ev.SMTPCode,
			Summary:     ev.Summary,
			DetailsJSON: ev.DetailsJSON,
		}
	}
	s.render(w, r, "message_trace_detail.html", map[string]any{
		"Nav":     "messagetrace",
		"Trace":   det.Trace,
		"Started": c.unix(det.Trace.StartedAt),
		"Events":  evRows,
	})
}

func joinTLSLabel(ver, cipher string) string {
	if ver == "" {
		return cipher
	}
	if cipher == "" {
		return ver
	}
	return ver + " / " + cipher
}

func (s *Server) handleUISaveMessageTraceSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden: system admin required", http.StatusForbidden)
		return
	}
	store, ok := s.messageTraceStore()
	if !ok {
		s.renderMessageTraceSettingsResult(w, r, cl, "", "msgtrace.unsupported")
		return
	}
	days, err := strconv.Atoi(r.FormValue("retention_days"))
	if err != nil {
		s.renderMessageTraceSettingsResult(w, r, cl, "", "msgtrace.invalidSettings")
		return
	}
	in := directory.MessageTraceSettings{
		Enabled:       r.FormValue("enabled") == "1" || r.FormValue("enabled") == "on",
		RetentionDays: days,
	}
	if sErr := store.SetMessageTraceSettings(in); sErr != nil {
		key := "msgtrace.settingsFailed"
		if errors.Is(sErr, directory.ErrInvalidMessageTraceSettings) {
			key = "msgtrace.invalidSettings"
		}
		s.renderMessageTraceSettingsResult(w, r, cl, "", key)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "settings",
		Action:      "message_trace_settings.update",
		TargetType:  "message_trace_settings",
		Target:      "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": in.Enabled, "retention_days": in.RetentionDays}),
	})
	s.renderMessageTraceSettingsResult(w, r, cl, "msgtrace.settingsSaved", "")
}

func (s *Server) renderMessageTraceSettingsResult(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string) {
	f := directory.MessageTraceFilter{AllScopes: true, Limit: 100}
	data, err := s.buildMessageTracePageData(r, cl, f, noticeKey, errKey)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.render(w, r, "message_trace.html", data)
}
