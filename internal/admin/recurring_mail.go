package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type recurringMailPatch struct {
	Enabled                       *bool `json:"enabled"`
	MaxRulesPerUser               *int  `json:"max_rules_per_user"`
	MinIntervalMinutes            *int  `json:"min_interval_minutes"`
	MaxRecipientsPerRule          *int  `json:"max_recipients_per_rule"`
	AllowExternal                 *bool `json:"allow_external"`
	DefaultApprovalTimeoutMinutes *int  `json:"default_approval_timeout_minutes"`
}

func (s *Server) effectiveRecurringMailSettings() (directory.RecurringMailSettings, error) {
	st, found, err := s.dir.GetRecurringMailSettings()
	if err != nil {
		return directory.RecurringMailSettings{}, err
	}
	if !found {
		return directory.DefaultRecurringMailSettings(), nil
	}
	return st, nil
}

func mergeRecurringMailPatch(cur directory.RecurringMailSettings, p recurringMailPatch) directory.RecurringMailSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.MaxRulesPerUser = orKeep(p.MaxRulesPerUser, cur.MaxRulesPerUser)
	next.MinIntervalMinutes = orKeep(p.MinIntervalMinutes, cur.MinIntervalMinutes)
	next.MaxRecipientsPerRule = orKeep(p.MaxRecipientsPerRule, cur.MaxRecipientsPerRule)
	next.AllowExternal = orKeep(p.AllowExternal, cur.AllowExternal)
	next.DefaultApprovalTimeoutMinutes = orKeep(p.DefaultApprovalTimeoutMinutes, cur.DefaultApprovalTimeoutMinutes)
	return next
}

func (s *Server) handleGetRecurringMailSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveRecurringMailSettings()
	if err != nil {
		s.fail(w, "could not read recurring mail settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetRecurringMailSettings(w http.ResponseWriter, r *http.Request) {
	var in recurringMailPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveRecurringMailSettings()
	if err != nil {
		s.fail(w, "could not read recurring mail settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeRecurringMailPatch(cur, in)
	if err := directory.ValidateRecurringMailSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetRecurringMailSettings(next); err != nil {
		s.fail(w, "could not save recurring mail settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveRecurringMailSettings()
	if err != nil {
		s.fail(w, "could not read recurring mail settings", err, http.StatusInternalServerError)
		return
	}
	s.auditRecurringMailChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) handleAdminListRecurringMailRules(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rules, err := s.dir.AdminListRecurringMailRules(r.URL.Query().Get("user"), r.URL.Query().Get("status"), limit)
	if err != nil {
		s.fail(w, "could not list recurring mail rules", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"rules": rules})
}

func (s *Server) auditRecurringMailChange(r *http.Request, actor string, st directory.RecurringMailSettings) {
	s.auditSettingChangeReq(r, actor, "recurring_mail_settings", logging.Fields{
		"enabled":                          st.Enabled,
		"max_rules_per_user":               st.MaxRulesPerUser,
		"min_interval_minutes":             st.MinIntervalMinutes,
		"max_recipients_per_rule":          st.MaxRecipientsPerRule,
		"allow_external":                   st.AllowExternal,
		"default_approval_timeout_minutes": st.DefaultApprovalTimeoutMinutes,
	})
}

func (s *Server) fillRecurringMailSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetRecurringMailSettings()
	if !s.noteRead(failed, "recurringMailSettings", "what.recurringMailSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultRecurringMailSettings()
	}
	data["RecurringMailSettings"] = st
}

func recurringMailFromForm(r *http.Request) (directory.RecurringMailSettings, bool) {
	st := directory.RecurringMailSettings{
		Enabled:                       r.PostFormValue("enabled") != "",
		MaxRulesPerUser:               formInt(r, "max_rules_per_user"),
		MinIntervalMinutes:            formInt(r, "min_interval_minutes"),
		MaxRecipientsPerRule:          formInt(r, "max_recipients_per_rule"),
		AllowExternal:                 r.PostFormValue("allow_external") != "",
		DefaultApprovalTimeoutMinutes: formInt(r, "default_approval_timeout_minutes"),
	}
	if err := directory.ValidateRecurringMailSettings(st); err != nil {
		return directory.RecurringMailSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveRecurringMailSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := recurringMailFromForm(r)
	if !valid {
		s.render(w, r, "recurring-mail-panel", s.limitsPageData(r, errorNotice("limits.recurringMailInvalid")))
		return
	}
	if err := s.dir.SetRecurringMailSettings(st); err != nil {
		s.render(w, r, "recurring-mail-panel", s.limitsPageData(r, s.failNotice("limits.recurringMailFailed", err)))
		return
	}
	s.auditRecurringMailChange(r, cl.Login, st)
	s.render(w, r, "recurring-mail-panel", s.limitsPageData(r, okNotice("limits.recurringMailSaved")))
}
