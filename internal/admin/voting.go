package admin

import (
	"encoding/json"
	"net/http"
	"strconv"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type votingButtonPatch struct {
	Enabled              *bool `json:"enabled"`
	AllowCustomOptions   *bool `json:"allow_custom_options"`
	AllowExternalTNEF    *bool `json:"allow_external_tnef"`
	AllowResponseComment *bool `json:"allow_response_comment"`
	MaxOptions           *int  `json:"max_options"`
	MaxOptionLength      *int  `json:"max_option_length"`
	MaxCommentLength     *int  `json:"max_comment_length"`
}

func (s *Server) effectiveVotingButtonSettings() (directory.VotingButtonSettings, error) {
	st, found, err := s.dir.GetVotingButtonSettings()
	if err != nil {
		return directory.VotingButtonSettings{}, err
	}
	if !found {
		return directory.DefaultVotingButtonSettings(), nil
	}
	return st, nil
}

func mergeVotingButtonPatch(cur directory.VotingButtonSettings, p votingButtonPatch) directory.VotingButtonSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowCustomOptions = orKeep(p.AllowCustomOptions, cur.AllowCustomOptions)
	next.AllowExternalTNEF = orKeep(p.AllowExternalTNEF, cur.AllowExternalTNEF)
	next.AllowResponseComment = orKeep(p.AllowResponseComment, cur.AllowResponseComment)
	next.MaxOptions = orKeep(p.MaxOptions, cur.MaxOptions)
	next.MaxOptionLength = orKeep(p.MaxOptionLength, cur.MaxOptionLength)
	next.MaxCommentLength = orKeep(p.MaxCommentLength, cur.MaxCommentLength)
	return next
}

func (s *Server) handleGetVotingButtonSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveVotingButtonSettings()
	if err != nil {
		s.fail(w, "could not read voting button settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetVotingButtonSettings(w http.ResponseWriter, r *http.Request) {
	var in votingButtonPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveVotingButtonSettings()
	if err != nil {
		s.fail(w, "could not read voting button settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeVotingButtonPatch(cur, in)
	if err := directory.ValidateVotingButtonSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetVotingButtonSettings(next); err != nil {
		s.fail(w, "could not save voting button settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveVotingButtonSettings()
	if err != nil {
		s.fail(w, "could not read voting button settings", err, http.StatusInternalServerError)
		return
	}
	s.auditVotingButtonChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) handleAdminListVotingMessages(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	msgs, err := s.dir.AdminListVotingMessages(r.URL.Query().Get("organizer"), limit)
	if err != nil {
		s.fail(w, "could not list voting messages", err, http.StatusInternalServerError)
		return
	}
	if msgs == nil {
		msgs = []directory.VotingMessage{}
	}
	writeJSON(w, map[string]any{"messages": msgs})
}

func (s *Server) auditVotingButtonChange(r *http.Request, actor string, st directory.VotingButtonSettings) {
	s.auditSettingChangeReq(r, actor, "voting_button_settings", logging.Fields{
		"enabled":                st.Enabled,
		"allow_custom_options":   st.AllowCustomOptions,
		"allow_external_tnef":    st.AllowExternalTNEF,
		"allow_response_comment": st.AllowResponseComment,
		"max_options":            st.MaxOptions,
		"max_option_length":      st.MaxOptionLength,
		"max_comment_length":     st.MaxCommentLength,
	})
}

func (s *Server) fillVotingButtonSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetVotingButtonSettings()
	if !s.noteRead(failed, "votingButtonSettings", "what.votingButtonSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultVotingButtonSettings()
	}
	data["VotingButtonSettings"] = st
}

func votingButtonFromForm(r *http.Request) (directory.VotingButtonSettings, bool) {
	st := directory.VotingButtonSettings{
		Enabled:              r.PostFormValue("enabled") != "",
		AllowCustomOptions:   r.PostFormValue("allow_custom_options") != "",
		AllowExternalTNEF:    r.PostFormValue("allow_external_tnef") != "",
		AllowResponseComment: r.PostFormValue("allow_response_comment") != "",
		MaxOptions:           formInt(r, "max_options"),
		MaxOptionLength:      formInt(r, "max_option_length"),
		MaxCommentLength:     formInt(r, "max_comment_length"),
	}
	if err := directory.ValidateVotingButtonSettings(st); err != nil {
		return directory.VotingButtonSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveVotingButtonSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := votingButtonFromForm(r)
	if !valid {
		s.render(w, r, "voting-buttons-panel", s.limitsPageData(r, errorNotice("limits.votingButtonsInvalid")))
		return
	}
	if err := s.dir.SetVotingButtonSettings(st); err != nil {
		s.render(w, r, "voting-buttons-panel", s.limitsPageData(r, s.failNotice("limits.votingButtonsFailed", err)))
		return
	}
	s.auditVotingButtonChange(r, cl.Login, st)
	s.render(w, r, "voting-buttons-panel", s.limitsPageData(r, okNotice("limits.votingButtonsSaved")))
}
