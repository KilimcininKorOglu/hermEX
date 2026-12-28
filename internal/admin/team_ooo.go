package admin

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/webmailapi"
)

type teamOOOSettingsPatch struct {
	Enabled                 *bool `json:"enabled"`
	RequireManagerApproval  *bool `json:"require_manager_approval"`
	AutoCreateCalendarEvent *bool `json:"auto_create_calendar_event"`
	AutoEnableOOF           *bool `json:"auto_enable_oof"`
	ShowWorkingElsewhere    *bool `json:"show_working_elsewhere"`
	MaxWindowDays           *int  `json:"max_window_days"`
	MaxMembers              *int  `json:"max_members"`
	MaxLeaveDays            *int  `json:"max_leave_days"`
}

func (s *Server) effectiveTeamOOOSettings() (directory.TeamOOOSettings, error) {
	st, found, err := s.dir.GetTeamOOOSettings()
	if err != nil {
		return directory.TeamOOOSettings{}, err
	}
	if !found {
		return directory.DefaultTeamOOOSettings(), nil
	}
	return st, nil
}

func mergeTeamOOOPatch(cur directory.TeamOOOSettings, p teamOOOSettingsPatch) directory.TeamOOOSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.RequireManagerApproval = orKeep(p.RequireManagerApproval, cur.RequireManagerApproval)
	next.AutoCreateCalendarEvent = orKeep(p.AutoCreateCalendarEvent, cur.AutoCreateCalendarEvent)
	next.AutoEnableOOF = orKeep(p.AutoEnableOOF, cur.AutoEnableOOF)
	next.ShowWorkingElsewhere = orKeep(p.ShowWorkingElsewhere, cur.ShowWorkingElsewhere)
	next.MaxWindowDays = orKeep(p.MaxWindowDays, cur.MaxWindowDays)
	next.MaxMembers = orKeep(p.MaxMembers, cur.MaxMembers)
	next.MaxLeaveDays = orKeep(p.MaxLeaveDays, cur.MaxLeaveDays)
	return next
}

func (s *Server) handleGetTeamOOOSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveTeamOOOSettings()
	if err != nil {
		s.fail(w, "could not read Team OOO settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetTeamOOOSettings(w http.ResponseWriter, r *http.Request) {
	var in teamOOOSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveTeamOOOSettings()
	if err != nil {
		s.fail(w, "could not read Team OOO settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeTeamOOOPatch(cur, in)
	if err := directory.ValidateTeamOOOSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetTeamOOOSettings(next); err != nil {
		s.fail(w, "could not save Team OOO settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveTeamOOOSettings()
	if err != nil {
		s.fail(w, "could not read Team OOO settings", err, http.StatusInternalServerError)
		return
	}
	s.auditTeamOOOChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditTeamOOOChange(r *http.Request, actor string, st directory.TeamOOOSettings) {
	s.auditSettingChangeReq(r, actor, "team_ooo_settings", logging.Fields{
		"enabled":                    st.Enabled,
		"require_manager_approval":   st.RequireManagerApproval,
		"auto_create_calendar_event": st.AutoCreateCalendarEvent,
		"auto_enable_oof":            st.AutoEnableOOF,
		"show_working_elsewhere":     st.ShowWorkingElsewhere,
		"max_window_days":            st.MaxWindowDays,
		"max_members":                st.MaxMembers,
		"max_leave_days":             st.MaxLeaveDays,
	})
}

func (s *Server) allowedLeaveDomainIDs(uid int64) ([]int64, bool, error) {
	if s.isSystemAdmin(uid) {
		return nil, true, nil
	}
	doms, err := s.dir.ListDomains()
	if err != nil {
		return nil, false, err
	}
	perms := s.adminPerms(uid)
	ids := make([]int64, 0)
	for i := range doms {
		if domainWriteAllowed(perms, doms[i].ID) {
			ids = append(ids, doms[i].ID)
		}
	}
	return ids, false, nil
}

func (s *Server) handleListLeaveRequests(w http.ResponseWriter, r *http.Request) {
	uid := claimsOf(r).UserID
	domIDs, all, err := s.allowedLeaveDomainIDs(uid)
	if err != nil {
		s.fail(w, "could not resolve admin scope", err, http.StatusInternalServerError)
		return
	}
	if !all && len(domIDs) == 0 {
		writeJSON(w, []directory.LeaveRequest{})
		return
	}
	flt := directory.LeaveRequestFilter{
		DomainIDs: domIDs,
		Status:    strings.TrimSpace(r.URL.Query().Get("status")),
		Limit:     200,
	}
	if userEmail := strings.TrimSpace(r.URL.Query().Get("user")); userEmail != "" {
		flt.UserEmails = []string{userEmail}
	}
	rows, err := s.dir.ListLeaveRequests(flt)
	if err != nil {
		s.fail(w, "could not list leave requests", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (s *Server) handleDecideLeaveRequest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid request id", http.StatusBadRequest)
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	updated, code, msg := s.applyAdminLeaveDecision(cl.UserID, cl.Login, id, in.Decision, in.Note)
	if code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	writeJSON(w, updated)
}

func validLeaveDecision(d string) bool {
	return d == directory.LeaveStatusApproved || d == directory.LeaveStatusRejected || d == directory.LeaveStatusCancelled
}

func (s *Server) applyAdminLeaveDecision(uid int64, actor string, id int64, rawDecision, note string) (directory.LeaveRequest, int, string) {
	decision := strings.ToLower(strings.TrimSpace(rawDecision))
	if !validLeaveDecision(decision) {
		return directory.LeaveRequest{}, http.StatusBadRequest, "invalid decision"
	}
	cur, found, err := s.dir.GetLeaveRequest(id)
	if err != nil {
		return directory.LeaveRequest{}, http.StatusInternalServerError, "could not read leave request"
	}
	if !found {
		return directory.LeaveRequest{}, http.StatusNotFound, "leave request not found"
	}
	if !s.isSystemAdmin(uid) && !domainWriteAllowed(s.adminPerms(uid), cur.DomainID) {
		return directory.LeaveRequest{}, http.StatusForbidden, "forbidden"
	}
	return s.commitAdminLeaveDecision(cur, decision, actor, note)
}

func (s *Server) commitAdminLeaveDecision(cur directory.LeaveRequest, decision, actor, note string) (directory.LeaveRequest, int, string) {
	updated, ok, err := s.dir.DecideLeaveRequest(cur.ID, decision, actor, note)
	if errors.Is(err, directory.ErrLeaveInvalidState) {
		return directory.LeaveRequest{}, http.StatusConflict, "leave request cannot transition"
	}
	if err != nil || !ok {
		return directory.LeaveRequest{}, http.StatusInternalServerError, "could not update leave request"
	}
	s.syncAdminLeaveSideEffects(&updated, cur.CalendarEventID, decision)
	return updated, http.StatusOK, ""
}

func (s *Server) syncAdminLeaveSideEffects(lr *directory.LeaveRequest, oldEventID int64, decision string) {
	mbPath, ok := s.dir.Resolve(lr.UserEmail)
	if !ok {
		return
	}
	if decision == directory.LeaveStatusApproved {
		policy, err := s.effectiveTeamOOOSettings()
		if err != nil {
			return
		}
		evID, sErr := webmailapi.SyncLeaveCalendarEvent(mbPath, *lr, policy)
		if sErr == nil && evID > 0 {
			lr.CalendarEventID = evID
			if uErr := s.dir.SetLeaveCalendarEventID(lr.ID, evID); uErr != nil {
				log.Printf("admin: leave-save-event id=%d: %v", lr.ID, uErr)
			}
		}
		return
	}
	if decision == directory.LeaveStatusCancelled && oldEventID > 0 {
		if rErr := webmailapi.RemoveLeaveCalendarEvent(mbPath, oldEventID); rErr != nil {
			log.Printf("admin: leave-remove-event id=%d: %v", lr.ID, rErr)
		}
	}
}

func (s *Server) fillTeamOOOSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetTeamOOOSettings()
	if !s.noteRead(failed, "teamOOOSettings", "what.teamOOOSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultTeamOOOSettings()
	}
	data["TeamOOOSettings"] = st
	if pending, pErr := s.dir.ListLeaveRequests(directory.LeaveRequestFilter{Status: directory.LeaveStatusPending, Limit: 50}); pErr == nil {
		data["PendingLeaveRequests"] = pending
	}
}

func teamOOOSettingsFromForm(r *http.Request) (directory.TeamOOOSettings, bool) {
	st := directory.TeamOOOSettings{
		Enabled:                 r.PostFormValue("enabled") != "",
		RequireManagerApproval:  r.PostFormValue("require_manager_approval") != "",
		AutoCreateCalendarEvent: r.PostFormValue("auto_create_calendar_event") != "",
		AutoEnableOOF:           r.PostFormValue("auto_enable_oof") != "",
		ShowWorkingElsewhere:    r.PostFormValue("show_working_elsewhere") != "",
		MaxWindowDays:           formInt(r, "max_window_days"),
		MaxMembers:              formInt(r, "max_members"),
		MaxLeaveDays:            formInt(r, "max_leave_days"),
	}
	if err := directory.ValidateTeamOOOSettings(st); err != nil {
		return directory.TeamOOOSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveTeamOOOSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := teamOOOSettingsFromForm(r)
	if !valid {
		s.render(w, r, "team-ooo-panel", s.limitsPageData(r, errorNotice("limits.teamOOOInvalid")))
		return
	}
	if err := s.dir.SetTeamOOOSettings(st); err != nil {
		s.render(w, r, "team-ooo-panel", s.limitsPageData(r, s.failNotice("limits.teamOOOFailed", err)))
		return
	}
	s.auditTeamOOOChange(r, cl.Login, st)
	s.render(w, r, "team-ooo-panel", s.limitsPageData(r, okNotice("limits.teamOOOSaved")))
}

func (s *Server) handleUIDecideLeaveRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "team-ooo-panel", s.limitsPageData(r, errorNotice("limits.teamOOODecideFailed")))
		return
	}
	_, code, _ := s.applyAdminLeaveDecision(cl.UserID, cl.Login, id, r.PostFormValue("decision"), r.PostFormValue("note"))
	if code != http.StatusOK {
		s.render(w, r, "team-ooo-panel", s.limitsPageData(r, errorNotice("limits.teamOOODecideFailed")))
		return
	}
	s.render(w, r, "team-ooo-panel", s.limitsPageData(r, okNotice("limits.teamOOODecided")))
}
