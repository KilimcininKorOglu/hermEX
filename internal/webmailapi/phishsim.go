package webmailapi

import (
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/phishsim"
	"hermex/internal/quarantine"
	"hermex/internal/serve"
)

type phishSimStore interface {
	LookupPhishingSimTargetByToken(token string) (directory.PhishingSimTargetLookup, bool, error)
	RecordPhishingSimEvent(targetID int64, eventType, clientIP, userAgent, detail string, nowUnix int64) (bool, error)
	CorrelatePhishingSimReport(token, messageID, recipient string, nowUnix int64) (directory.PhishingSimTargetLookup, bool, error)
}

func (s *Server) handlePhishSimLanding(w http.ResponseWriter, r *http.Request) {
	lookup, ok := s.loadActivePhishSimTarget(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC().Unix()
	if ps, has := s.auth.(phishSimStore); has {
		if _, err := ps.RecordPhishingSimEvent(lookup.TargetID, directory.PhishingSimEventClicked, serve.ClientAddr(r), r.UserAgent(), "landing_get", now); err != nil {
			logError("phishsim-record-click", err, logging.Fields{"campaign_id": lookup.CampaignID, "target_id": lookup.TargetID})
		}
	}
	if lookup.Mode == directory.PhishingSimModeCredentialHarvest {
		writePhishSimHTML(w, http.StatusOK, phishsim.RenderCredentialLandingPage(lookup))
		return
	}
	writePhishSimHTML(w, http.StatusOK, phishsim.RenderTrainingPage(lookup, directory.PhishingSimModeLinkClick))
}

// handlePhishSimSubmit records a credential_harvest submission event and renders
// the training page without ever reading, parsing, storing, or logging the request body.
func (s *Server) handlePhishSimSubmit(w http.ResponseWriter, r *http.Request) {
	lookup, ok := s.loadActivePhishSimTarget(w, r)
	if !ok {
		return
	}
	if lookup.Mode != directory.PhishingSimModeCredentialHarvest {
		writePhishSimHTML(w, http.StatusNotFound, phishsim.RenderInvalidTokenPage(lookup.Lang))
		return
	}
	now := time.Now().UTC().Unix()
	if ps, has := s.auth.(phishSimStore); has {
		if _, err := ps.RecordPhishingSimEvent(lookup.TargetID, directory.PhishingSimEventSubmitted, serve.ClientAddr(r), r.UserAgent(), "form_submit", now); err != nil {
			logError("phishsim-record-submit", err, logging.Fields{"campaign_id": lookup.CampaignID, "target_id": lookup.TargetID})
		}
	}
	writePhishSimHTML(w, http.StatusOK, phishsim.RenderTrainingPage(lookup, directory.PhishingSimModeCredentialHarvest))
}

func (s *Server) loadActivePhishSimTarget(w http.ResponseWriter, r *http.Request) (directory.PhishingSimTargetLookup, bool) {
	ps, ok := s.auth.(phishSimStore)
	if !ok {
		writePhishSimHTML(w, http.StatusNotFound, phishsim.RenderInvalidTokenPage("en"))
		return directory.PhishingSimTargetLookup{}, false
	}
	tok := strings.TrimSpace(r.PathValue("token"))
	if !phishsim.IsValidToken(tok) {
		writePhishSimHTML(w, http.StatusNotFound, phishsim.RenderInvalidTokenPage("en"))
		return directory.PhishingSimTargetLookup{}, false
	}
	lookup, found, err := ps.LookupPhishingSimTargetByToken(tok)
	if err != nil {
		logError("phishsim-lookup", err, nil)
		writePhishSimHTML(w, http.StatusServiceUnavailable, phishsim.RenderInvalidTokenPage("en"))
		return directory.PhishingSimTargetLookup{}, false
	}
	if !found {
		writePhishSimHTML(w, http.StatusNotFound, phishsim.RenderInvalidTokenPage("en"))
		return directory.PhishingSimTargetLookup{}, false
	}
	if !simTargetActive(lookup, time.Now().UTC().Unix()) {
		writePhishSimHTML(w, http.StatusGone, phishsim.RenderInvalidTokenPage(lookup.Lang))
		return directory.PhishingSimTargetLookup{}, false
	}
	return lookup, true
}

func simTargetActive(lookup directory.PhishingSimTargetLookup, nowUnix int64) bool {
	if lookup.CampaignStatus == directory.PhishingSimStatusCancelled || lookup.CampaignStatus == directory.PhishingSimStatusCompleted {
		return false
	}
	if lookup.ExpiresAt > 0 && lookup.ExpiresAt <= nowUnix {
		return false
	}
	return true
}

func writePhishSimHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	w.WriteHeader(status)
	writeBody(w, []byte(body))
}

func (s *Server) tryHandleSimulationReport(w http.ResponseWriter, mb *mailboxCtx, fid int64, uid uint32, kind string, req mailReportReq, raw []byte, prev quarantine.Preview) bool {
	if kind != directory.ReportTypePhishing {
		return false
	}
	ps, ok := s.auth.(phishSimStore)
	if !ok {
		return false
	}
	tok := extractHeaderValue(raw, phishsim.SimulationHeader)
	if tok != "" && !phishsim.IsValidToken(tok) {
		tok = ""
	}
	match, matched, err := ps.CorrelatePhishingSimReport(tok, prev.MessageID, mb.user, time.Now().UTC().Unix())
	if err != nil {
		logError("phishsim-report-correlate", err, logging.Fields{"reporter": mb.user})
		return false
	}
	if !matched {
		return false
	}
	movedTo := s.applyReportFolderDisposition(mb, fid, uid, kind, req.MoveTo)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"report_id":           0,
		"report_type":         kind,
		"arf_sent":            false,
		"moved_to":            movedTo,
		"rule_updated":        "",
		"simulation":          true,
		"simulation_campaign": match.CampaignName,
		"simulation_title":    match.TrainingTitle,
	})
	return true
}
