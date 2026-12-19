package admin

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type structuredCardPatch struct {
	Enabled              *bool `json:"enabled"`
	AllowJSONLD          *bool `json:"allow_jsonld"`
	AllowMicrodata       *bool `json:"allow_microdata"`
	RequireAuthPass      *bool `json:"require_auth_pass"`
	AllowExternalActions *bool `json:"allow_external_actions"`
	MaxCardsPerMessage   *int  `json:"max_cards_per_message"`
	MaxHTMLBytes         *int  `json:"max_html_bytes"`
}

func (s *Server) effectiveStructuredCardSettings() (directory.StructuredCardSettings, error) {
	st, found, err := s.dir.GetStructuredCardSettings()
	if err != nil {
		return directory.StructuredCardSettings{}, err
	}
	if !found {
		return directory.DefaultStructuredCardSettings(), nil
	}
	return st, nil
}

func mergeStructuredCardPatch(cur directory.StructuredCardSettings, p structuredCardPatch) directory.StructuredCardSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowJSONLD = orKeep(p.AllowJSONLD, cur.AllowJSONLD)
	next.AllowMicrodata = orKeep(p.AllowMicrodata, cur.AllowMicrodata)
	next.RequireAuthPass = orKeep(p.RequireAuthPass, cur.RequireAuthPass)
	next.AllowExternalActions = orKeep(p.AllowExternalActions, cur.AllowExternalActions)
	next.MaxCardsPerMessage = orKeep(p.MaxCardsPerMessage, cur.MaxCardsPerMessage)
	next.MaxHTMLBytes = orKeep(p.MaxHTMLBytes, cur.MaxHTMLBytes)
	return next
}

func (s *Server) handleGetStructuredCardSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveStructuredCardSettings()
	if err != nil {
		s.fail(w, "could not read structured card settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetStructuredCardSettings(w http.ResponseWriter, r *http.Request) {
	var in structuredCardPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveStructuredCardSettings()
	if err != nil {
		s.fail(w, "could not read structured card settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeStructuredCardPatch(cur, in)
	if err := directory.ValidateStructuredCardSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetStructuredCardSettings(next); err != nil {
		s.fail(w, "could not save structured card settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveStructuredCardSettings()
	if err != nil {
		s.fail(w, "could not read structured card settings", err, http.StatusInternalServerError)
		return
	}
	s.auditStructuredCardChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditStructuredCardChange(r *http.Request, actor string, st directory.StructuredCardSettings) {
	s.auditSettingChangeReq(r, actor, "structured_card_settings", logging.Fields{
		"enabled":                st.Enabled,
		"allow_jsonld":           st.AllowJSONLD,
		"allow_microdata":        st.AllowMicrodata,
		"require_auth_pass":      st.RequireAuthPass,
		"allow_external_actions": st.AllowExternalActions,
		"max_cards_per_message":  st.MaxCardsPerMessage,
		"max_html_bytes":         st.MaxHTMLBytes,
	})
}

func (s *Server) fillStructuredCardSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetStructuredCardSettings()
	if !s.noteRead(failed, "structuredCardSettings", "what.structuredCardSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultStructuredCardSettings()
	}
	data["StructuredCardSettings"] = st
	data["StructuredCardMaxHTMLKB"] = max(32, st.MaxHTMLBytes>>10)
}

func structuredCardFromForm(r *http.Request) (directory.StructuredCardSettings, bool) {
	kb := formInt(r, "max_html_kb")
	if kb < 32 || kb > 2048 {
		return directory.StructuredCardSettings{}, false
	}
	st := directory.StructuredCardSettings{
		Enabled:              r.PostFormValue("enabled") != "",
		AllowJSONLD:          r.PostFormValue("allow_jsonld") != "",
		AllowMicrodata:       r.PostFormValue("allow_microdata") != "",
		RequireAuthPass:      r.PostFormValue("require_auth_pass") != "",
		AllowExternalActions: r.PostFormValue("allow_external_actions") != "",
		MaxCardsPerMessage:   formInt(r, "max_cards_per_message"),
		MaxHTMLBytes:         kb << 10,
	}
	if err := directory.ValidateStructuredCardSettings(st); err != nil {
		return directory.StructuredCardSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveStructuredCardSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := structuredCardFromForm(r)
	if !valid {
		s.render(w, r, "structured-cards-panel", s.limitsPageData(r, errorNotice("limits.structuredCardsInvalid")))
		return
	}
	if err := s.dir.SetStructuredCardSettings(st); err != nil {
		s.render(w, r, "structured-cards-panel", s.limitsPageData(r, s.failNotice("limits.structuredCardsFailed", err)))
		return
	}
	s.auditStructuredCardChange(r, cl.Login, st)
	s.render(w, r, "structured-cards-panel", s.limitsPageData(r, okNotice("limits.structuredCardsSaved")))
}
