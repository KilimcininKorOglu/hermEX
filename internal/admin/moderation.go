package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type moderationItemView struct {
	ID         int64
	RuleName   string
	Direction  string
	From       string
	Recipients string
	Subject    string
	Moderators string
	Status     string
	Created    stamp
	Expires    stamp
	CanDecide  bool
}

func (s *Server) handleListModeration(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve moderation scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	items, err := s.dir.ListModeration(status, sc.allRead, sc.orgReadIDs, sc.domReadIDs, 200)
	if err != nil {
		s.fail(w, "could not list moderation queue", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.ModerationRecord{}
	}
	writeJSON(w, items)
}

func (s *Server) handleGetModeration(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "moderation id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve moderation scopes", err, http.StatusInternalServerError)
		return
	}
	rec, found, err := s.dir.GetModeration(id)
	if err != nil {
		s.fail(w, "could not read moderation item", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "moderation item not found", http.StatusNotFound)
		return
	}
	if !sc.canReadModeration(rec) {
		http.Error(w, "forbidden: moderation item outside your scope", http.StatusForbidden)
		return
	}
	preview := ""
	if s.modExec != nil {
		if p, pErr := s.modExec.Preview(id); pErr == nil {
			preview = p
		}
	}
	writeJSON(w, map[string]any{"record": rec, "preview": preview})
}

func (s *Server) handleApproveModeration(w http.ResponseWriter, r *http.Request) {
	s.handleDecideModerationAPI(w, r, true)
}

func (s *Server) handleRejectModeration(w http.ResponseWriter, r *http.Request) {
	s.handleDecideModerationAPI(w, r, false)
}

func (s *Server) handleDecideModerationAPI(w http.ResponseWriter, r *http.Request, approve bool) {
	id, ok := parsePathInt64(w, r, "id", "moderation id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve moderation scopes", err, http.StatusInternalServerError)
		return
	}
	rec, found, err := s.dir.GetModeration(id)
	if err != nil {
		s.fail(w, "could not load moderation item", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "moderation item not found", http.StatusNotFound)
		return
	}
	if !sc.canWriteModeration(rec) {
		http.Error(w, "forbidden: moderation item outside your write authority", http.StatusForbidden)
		return
	}
	if s.modExec == nil {
		http.Error(w, "moderation executor not configured", http.StatusServiceUnavailable)
		return
	}
	reason := readDecisionReason(r)
	if err := s.executeModerationDecision(approve, id, cl.Login, reason); err != nil {
		s.fail(w, "moderation decision failed", err, http.StatusConflict)
		return
	}
	action := "moderation.reject"
	if approve {
		action = "moderation.approve"
	}
	s.auditSettingChangeReq(r, cl.Login, action, logging.Fields{"moderation_id": id, "reason": reason})
	writeJSON(w, map[string]any{"id": id, "status": decisionStatus(approve)})
}

func readDecisionReason(r *http.Request) string {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return ""
	}
	return strings.TrimSpace(body.Reason)
}

func decisionStatus(approve bool) string {
	if approve {
		return directory.ModStatusApproved
	}
	return directory.ModStatusRejected
}

func (s *Server) executeModerationDecision(approve bool, id int64, actor, reason string) error {
	if approve {
		return s.modExec.Approve(id, actor, reason)
	}
	return s.modExec.Reject(id, actor, reason)
}

func (s *Server) handleGetModerationSettings(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cfg, found, err := s.dir.GetModerationSettings()
	if err != nil {
		s.fail(w, "could not read moderation settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg.DefaultExpireHours = 48
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetModerationSettings(w http.ResponseWriter, r *http.Request) {
	var in directory.ModerationSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	old, oldFound, oldErr := s.dir.GetModerationSettings()
	if err := s.dir.SetModerationSettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "moderation_settings", logging.Fields{
		"old_hours": auditOld(old.DefaultExpireHours, oldErr), "old_found": oldFound,
		"new_hours": in.DefaultExpireHours,
	})
	writeJSON(w, in)
}

func (s *Server) handleUIModeration(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status == "" {
		status = directory.ModStatusPending
	}
	s.render(w, r, "moderation.html", s.moderationPageData(r, cl.UserID, sc, status, panelNotice{}))
}

func (s *Server) handleUIModerationDetail(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "moderation id")
	if !idOK {
		return
	}
	rec, found, err := s.dir.GetModeration(id)
	if err != nil {
		s.fail(w, "could not load moderation item", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "moderation item not found", http.StatusNotFound)
		return
	}
	if !sc.canReadModeration(rec) {
		http.Error(w, "forbidden: moderation item outside your scope", http.StatusForbidden)
		return
	}
	preview := ""
	if s.modExec != nil {
		if p, pErr := s.modExec.Preview(id); pErr == nil {
			preview = p
		}
	}
	data := s.moderationPageData(r, cl.UserID, sc, rec.Status, panelNotice{})
	data["Detail"] = rec
	data["Preview"] = preview
	s.render(w, r, "moderation.html", data)
}

func (s *Server) handleUIApproveModeration(w http.ResponseWriter, r *http.Request) {
	s.handleUIDecideModeration(w, r, true)
}

func (s *Server) handleUIRejectModeration(w http.ResponseWriter, r *http.Request) {
	s.handleUIDecideModeration(w, r, false)
}

func (s *Server) handleUIDecideModeration(w http.ResponseWriter, r *http.Request, approve bool) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "moderation id")
	if !idOK {
		return
	}
	rec, found, err := s.dir.GetModeration(id)
	if err != nil || !found {
		s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, errorNotice("moderation.notFound")))
		return
	}
	if !sc.canWriteModeration(rec) {
		http.Error(w, "forbidden: moderation item outside your authority", http.StatusForbidden)
		return
	}
	if s.modExec == nil {
		s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, errorNotice("moderation.executorMissing")))
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if err := s.executeModerationDecision(approve, id, cl.Login, reason); err != nil {
		s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, s.failNotice("moderation.decisionFailed", err)))
		return
	}
	okKey := "moderation.rejectedNotice"
	auditName := "moderation.reject"
	if approve {
		okKey = "moderation.approvedNotice"
		auditName = "moderation.approve"
	}
	s.auditSettingChangeReq(r, cl.Login, auditName, logging.Fields{"moderation_id": id, "reason": reason})
	s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, okNotice(okKey)))
}

func (s *Server) handleUISaveModerationSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	hours, err := strconv.Atoi(strings.TrimSpace(r.FormValue("default_expire_hours")))
	sc, sErr := s.callerComplianceScopes(cl.UserID, false)
	if sErr != nil {
		s.fail(w, "server error", sErr, http.StatusInternalServerError)
		return
	}
	if err != nil {
		s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, errorNotice("moderation.invalidExpire")))
		return
	}
	if err := s.dir.SetModerationSettings(directory.ModerationSettings{DefaultExpireHours: hours}); err != nil {
		s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, s.failNotice("moderation.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "moderation_settings", logging.Fields{"default_expire_hours": hours})
	s.render(w, r, "moderation-panel", s.moderationPageData(r, cl.UserID, sc, directory.ModStatusPending, okNotice("moderation.settingsSaved")))
}

func (s *Server) moderationPageData(r *http.Request, userID int64, sc ruleAccessScopes, status string, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav": "moderation", "CSRF": csrfCookieValue(r), "Notice": notice,
		"FilterStatus": status, "IsSystemAdmin": s.isSystemAdmin(userID),
		"CanEditSettings": s.canWriteComplianceSystem(userID),
	}
	queryStatus := status
	if status == "all" {
		queryStatus = ""
	}
	rows, err := s.dir.ListModeration(queryStatus, sc.allRead, sc.orgReadIDs, sc.domReadIDs, 200)
	if err != nil {
		data["Error"] = s.notice("moderation.unread", err)
	}
	c := requestClock(r)
	views := make([]moderationItemView, 0, len(rows))
	for i := range rows {
		rec := rows[i]
		views = append(views, moderationItemView{
			ID:         rec.ID,
			RuleName:   rec.RuleName,
			Direction:  rec.Direction,
			From:       rec.MailFrom,
			Recipients: strings.Join(rec.Recipients, ", "),
			Subject:    rec.Subject,
			Moderators: strings.Join(rec.Moderators, ", "),
			Status:     rec.Status,
			Created:    c.unix(rec.CreatedAt),
			Expires:    moderationExpiryStamp(c, rec.ExpiresAt),
			CanDecide:  rec.Status == directory.ModStatusPending && sc.canWriteModeration(rec),
		})
	}
	data["Items"] = views
	cfg, found, cfgErr := s.dir.GetModerationSettings()
	if cfgErr == nil {
		if !found {
			cfg.DefaultExpireHours = 48
		}
		data["ExpireHours"] = cfg.DefaultExpireHours
	}
	return data
}

func moderationExpiryStamp(c clock, expiresAt int64) stamp {
	if expiresAt <= 0 {
		return stamp{}
	}
	return c.unix(expiresAt)
}
