package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type kanbanSettingsPatch struct {
	Enabled          *bool   `json:"enabled"`
	SyncFollowupFlag *bool   `json:"sync_followup_flag"`
	IncludeFlagged   *bool   `json:"include_flagged"`
	TodoLabel        *string `json:"todo_label"`
	WaitingLabel     *string `json:"waiting_label"`
	DoneLabel        *string `json:"done_label"`
	MaxItems         *int    `json:"max_items"`
}

func (s *Server) effectiveKanbanSettings() (directory.KanbanSettings, error) {
	st, found, err := s.dir.GetKanbanSettings()
	if err != nil {
		return directory.KanbanSettings{}, err
	}
	if !found {
		return directory.DefaultKanbanSettings(), nil
	}
	return st, nil
}

func mergeKanbanPatch(cur directory.KanbanSettings, p kanbanSettingsPatch) directory.KanbanSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.SyncFollowupFlag = orKeep(p.SyncFollowupFlag, cur.SyncFollowupFlag)
	next.IncludeFlagged = orKeep(p.IncludeFlagged, cur.IncludeFlagged)
	next.TodoLabel = strings.TrimSpace(orKeep(p.TodoLabel, cur.TodoLabel))
	next.WaitingLabel = strings.TrimSpace(orKeep(p.WaitingLabel, cur.WaitingLabel))
	next.DoneLabel = strings.TrimSpace(orKeep(p.DoneLabel, cur.DoneLabel))
	next.MaxItems = orKeep(p.MaxItems, cur.MaxItems)
	return next
}

func (s *Server) handleGetKanbanSettings(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	st, err := s.effectiveKanbanSettings()
	if err != nil {
		s.fail(w, "could not read follow-up board settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetKanbanSettings(w http.ResponseWriter, r *http.Request) {
	var in kanbanSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveKanbanSettings()
	if err != nil {
		s.fail(w, "could not read follow-up board settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeKanbanPatch(cur, in)
	if err := directory.ValidateKanbanSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetKanbanSettings(next); err != nil {
		s.fail(w, "could not save follow-up board settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveKanbanSettings()
	if err != nil {
		s.fail(w, "could not read follow-up board settings", err, http.StatusInternalServerError)
		return
	}
	s.auditKanbanChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditKanbanChange(r *http.Request, actor string, st directory.KanbanSettings) {
	s.auditSettingChangeReq(r, actor, "kanban_settings", logging.Fields{
		"enabled":            st.Enabled,
		"sync_followup_flag": st.SyncFollowupFlag,
		"include_flagged":    st.IncludeFlagged,
		"todo_label":         st.TodoLabel,
		"waiting_label":      st.WaitingLabel,
		"done_label":         st.DoneLabel,
		"max_items":          st.MaxItems,
	})
}

func (s *Server) fillKanbanSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetKanbanSettings()
	if !s.noteRead(failed, "kanbanSettings", "what.kanbanSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultKanbanSettings()
	}
	data["KanbanSettings"] = st
}

func kanbanSettingsFromForm(r *http.Request) (directory.KanbanSettings, bool) {
	st := directory.KanbanSettings{
		Enabled:          r.PostFormValue("enabled") != "",
		SyncFollowupFlag: r.PostFormValue("sync_followup_flag") != "",
		IncludeFlagged:   r.PostFormValue("include_flagged") != "",
		TodoLabel:        strings.TrimSpace(r.PostFormValue("todo_label")),
		WaitingLabel:     strings.TrimSpace(r.PostFormValue("waiting_label")),
		DoneLabel:        strings.TrimSpace(r.PostFormValue("done_label")),
		MaxItems:         formInt(r, "max_items"),
	}
	if err := directory.ValidateKanbanSettings(st); err != nil {
		return directory.KanbanSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveKanbanSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := kanbanSettingsFromForm(r)
	if !valid {
		s.render(w, r, "kanban-panel", s.limitsPageData(r, errorNotice("limits.kanbanInvalid")))
		return
	}
	if err := s.dir.SetKanbanSettings(st); err != nil {
		s.render(w, r, "kanban-panel", s.limitsPageData(r, s.failNotice("limits.kanbanFailed", err)))
		return
	}
	s.auditKanbanChange(r, cl.Login, st)
	s.render(w, r, "kanban-panel", s.limitsPageData(r, okNotice("limits.kanbanSaved")))
}
