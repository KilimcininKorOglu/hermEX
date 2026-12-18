package admin

import (
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/siem"
)

func (s *Server) handleUISIEM(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canVerifyAudit, w, r)
	if !ok {
		return
	}
	s.render(w, r, "siem.html", s.siemPageData(r, cl, panelNotice{}, ""))
}

func (s *Server) handleUISIEMPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canVerifyAudit, w, r)
	if !ok {
		return
	}
	s.render(w, r, "siem-panel", s.siemPageData(r, cl, panelNotice{}, ""))
}

func (s *Server) siemPageData(r *http.Request, cl claims, notice panelNotice, errDetail string) map[string]any {
	data := map[string]any{
		"Nav":         "siem",
		"CSRF":        csrfCookieValue(r),
		"Clock":       requestClock(r),
		"CanWrite":    s.isSystemAdmin(cl.UserID),
		"Notice":      notice,
		"ErrorDetail": errDetail,
		"Sinks":       []directory.SIEMSink{},
	}
	sinks, err := s.dir.ListSIEMSinks()
	if err != nil {
		data["SinksError"] = "siem.actionFailed"
		return data
	}
	for i := range sinks {
		sinks[i] = redactSIEMSink(sinks[i])
	}
	data["Sinks"] = sinks
	return data
}

func (s *Server) renderSIEMNotice(w http.ResponseWriter, r *http.Request, cl claims, notice panelNotice, errDetail string) {
	s.render(w, r, "siem-panel", s.siemPageData(r, cl, notice, errDetail))
}

func splitCSVFormField(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleUICreateSIEMSink(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	fac := parseFormIntOrDefault(r.PostFormValue("facility"), directory.DefaultSIEMFacility)
	batch := parseFormIntOrDefault(r.PostFormValue("batch_size"), directory.DefaultSIEMBatchSize)
	insec := r.PostFormValue("insecure_skip_verify") != ""
	allowInt := r.PostFormValue("allow_internal") != ""
	en := r.PostFormValue("enabled") != ""
	in := siemCreateInput{
		Name:               r.PostFormValue("name"),
		Kind:               r.PostFormValue("kind"),
		Format:             r.PostFormValue("format"),
		Endpoint:           r.PostFormValue("endpoint"),
		Framing:            r.PostFormValue("framing"),
		Facility:           &fac,
		AppName:            r.PostFormValue("app_name"),
		HECToken:           r.PostFormValue("hec_token"),
		HECIndex:           r.PostFormValue("hec_index"),
		HECSource:          r.PostFormValue("hec_source"),
		HECSourcetype:      r.PostFormValue("hec_sourcetype"),
		CACertPEM:          r.PostFormValue("ca_cert_pem"),
		ClientCertPEM:      r.PostFormValue("client_cert_pem"),
		ClientKeyPEM:       r.PostFormValue("client_key_pem"),
		InsecureSkipVerify: &insec,
		AllowInternal:      &allowInt,
		Sources:            splitCSVFormField(r.PostFormValue("sources")),
		Categories:         splitCSVFormField(r.PostFormValue("categories")),
		Outcomes:           splitCSVFormField(r.PostFormValue("outcomes")),
		BatchSize:          batch,
		Enabled:            &en,
		StartFrom:          r.PostFormValue("start_from"),
	}
	sink, err := s.buildSIEMSinkFromCreate(in)
	if err != nil {
		s.renderSIEMNotice(w, r, cl, errorNotice("siem.invalidInput"), err.Error())
		return
	}
	id, err := s.dir.CreateSIEMSink(sink)
	if err != nil {
		s.renderSIEMNotice(w, r, cl, s.failNotice("siem.actionFailed", err), "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "siem_sink.create", logging.Fields{"siem_id": id, "kind": sink.Kind, "target": sink.Name})
	s.renderSIEMNotice(w, r, cl, okNotice("siem.created"), "")
}

func (s *Server) uiLoadSIEMSink(w http.ResponseWriter, r *http.Request, cl claims) (directory.SIEMSink, bool) {
	id := parseFormInt64Zero(r.PostFormValue("id"))
	if id <= 0 {
		s.renderSIEMNotice(w, r, cl, errorNotice("siem.notFound"), "")
		return directory.SIEMSink{}, false
	}
	sink, found, err := s.dir.GetSIEMSink(id)
	if err != nil || !found {
		s.renderSIEMNotice(w, r, cl, errorNotice("siem.notFound"), "")
		return directory.SIEMSink{}, false
	}
	return sink, true
}

func (s *Server) handleUITogglePauseSIEMSink(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	sink, found := s.uiLoadSIEMSink(w, r, cl)
	if !found {
		return
	}
	nextPaused := !sink.Paused
	reason := ""
	key := "siem.resumedMsg"
	if nextPaused {
		reason = "paused by administrator"
		key = "siem.pausedMsg"
	}
	if _, err := s.dir.SetSIEMSinkPaused(sink.ID, nextPaused, reason); err != nil {
		s.renderSIEMNotice(w, r, cl, s.failNotice("siem.actionFailed", err), "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "siem_sink.toggle_pause", logging.Fields{"siem_id": sink.ID, "paused": nextPaused})
	s.renderSIEMNotice(w, r, cl, okNotice(key), "")
}

func (s *Server) handleUITestSIEMSink(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	sink, found := s.uiLoadSIEMSink(w, r, cl)
	if !found {
		return
	}
	if err := siem.SendTest(r.Context(), sink, s.siemHostname()); err != nil {
		s.renderSIEMNotice(w, r, cl, errorNotice("siem.testFailed"), err.Error())
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "siem_sink.test", logging.Fields{"siem_id": sink.ID, "target": sink.Name})
	s.renderSIEMNotice(w, r, cl, okNotice("siem.testOK"), "")
}

func (s *Server) handleUIDeleteSIEMSink(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	sink, found := s.uiLoadSIEMSink(w, r, cl)
	if !found {
		return
	}
	if _, err := s.dir.DeleteSIEMSink(sink.ID); err != nil {
		s.renderSIEMNotice(w, r, cl, s.failNotice("siem.actionFailed", err), "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "siem_sink.delete", logging.Fields{"siem_id": sink.ID, "target": sink.Name})
	s.renderSIEMNotice(w, r, cl, okNotice("siem.deleted"), "")
}

func (s *Server) handleUIFlushSIEM(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	if _, err := siem.StreamDue(r.Context(), s.dir, s.siemHostname(), time.Now().Unix()); err != nil {
		s.renderSIEMNotice(w, r, cl, s.failNotice("siem.actionFailed", err), "")
		return
	}
	s.renderSIEMNotice(w, r, cl, okNotice("siem.flushed"), "")
}
