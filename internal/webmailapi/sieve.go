package webmailapi

import (
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

type sieveScriptSummary struct {
	Name      string `json:"name"`
	IsActive  bool   `json:"isActive"`
	SizeBytes int64  `json:"sizeBytes"`
	UpdatedAt int64  `json:"updatedAt"`
}

type sieveScriptDetail struct {
	sieveScriptSummary
	Script string `json:"script"`
}

type sieveSettingsProvider interface {
	GetSieveSettings() (directory.SieveSettings, bool, error)
	EffectiveSieveRuleMode(domain string) (string, error)
}

func (s *Server) sieveAccessAllowed(user string) bool {
	if pr, ok := s.auth.(interface {
		Privileges(string) (directory.ServicePrivileges, bool)
	}); ok {
		privs, known := pr.Privileges(user)
		return known && privs.Sieve
	}
	if pr, ok := s.accounts.(interface {
		Privileges(string) (directory.ServicePrivileges, bool)
	}); ok {
		privs, known := pr.Privileges(user)
		return known && privs.Sieve
	}
	return true
}

func (s *Server) openSieveStore(w http.ResponseWriter, r *http.Request) (*objectstore.Store, sessionClaims, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, sessionClaims{}, false
	}
	if !s.sieveAccessAllowed(c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sieve access is disabled for this account"})
		return nil, sessionClaims{}, false
	}
	st, ok := openSessionStore(w, c)
	return st, c, ok
}

func (s *Server) sieveSettingsFor(email string) directory.SieveSettings {
	cfg := directory.SieveSettings{
		RuleMode:           directory.DefaultSieveRuleMode,
		MaxScriptBytes:     directory.DefaultSieveMaxScriptBytes,
		MaxScripts:         directory.DefaultSieveMaxScripts,
		MaxActions:         directory.DefaultSieveMaxActions,
		MaxRedirects:       directory.DefaultSieveMaxRedirects,
		MinVacationSeconds: sieve.DefaultMinVacationSeconds,
		MaxVacationSeconds: sieve.DefaultMaxVacationSeconds,
	}
	provider := s.lookupSieveProvider()
	if provider == nil {
		return cfg
	}
	if stored, found, err := provider.GetSieveSettings(); err == nil && found {
		return mergeWebmailSieveDefaults(cfg, stored)
	}
	return cfg
}

func (s *Server) sieveRuleModeFor(email string) string {
	provider := s.lookupSieveProvider()
	if provider == nil {
		return directory.DefaultSieveRuleMode
	}
	if m, err := provider.EffectiveSieveRuleMode(directory.AddressDomain(email)); err == nil && directory.ValidSieveRuleMode(m) {
		return m
	}
	return directory.DefaultSieveRuleMode
}

func (s *Server) lookupSieveProvider() sieveSettingsProvider {
	if sp, ok := s.accounts.(sieveSettingsProvider); ok {
		return sp
	}
	if sp, ok := s.auth.(sieveSettingsProvider); ok {
		return sp
	}
	return nil
}

func mergeWebmailSieveDefaults(base, stored directory.SieveSettings) directory.SieveSettings {
	if directory.ValidSieveRuleMode(stored.RuleMode) {
		base.RuleMode = stored.RuleMode
	}
	if stored.MaxScriptBytes > 0 {
		base.MaxScriptBytes = stored.MaxScriptBytes
	}
	if stored.MaxScripts > 0 {
		base.MaxScripts = stored.MaxScripts
	}
	if stored.MaxActions > 0 {
		base.MaxActions = stored.MaxActions
	}
	if stored.MaxRedirects > 0 {
		base.MaxRedirects = stored.MaxRedirects
	}
	if stored.MaxVacationSeconds > 0 {
		base.MinVacationSeconds = stored.MinVacationSeconds
		base.MaxVacationSeconds = stored.MaxVacationSeconds
	}
	if stored.DefaultIMAPSieveScript != "" {
		base.DefaultIMAPSieveScript = stored.DefaultIMAPSieveScript
	}
	return base
}

type sieveGlobalProvider interface {
	ListEffectiveGlobalScriptNames(domain string) ([]string, error)
}

func (s *Server) lookupSieveGlobalProvider() sieveGlobalProvider {
	if sp, ok := s.accounts.(sieveGlobalProvider); ok {
		return sp
	}
	if sp, ok := s.auth.(sieveGlobalProvider); ok {
		return sp
	}
	return nil
}

func (s *Server) handleListGlobalSieveScripts(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !s.sieveAccessAllowed(c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sieve access is disabled for this account"})
		return
	}
	names := []string{}
	if gp := s.lookupSieveGlobalProvider(); gp != nil {
		loaded, err := gp.ListEffectiveGlobalScriptNames(directory.AddressDomain(c.Email))
		if err != nil {
			logError("sieve-global-list", err, logging.Fields{"user": c.Email})
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list global sieve scripts"})
			return
		}
		if len(loaded) > 0 {
			names = loaded
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scripts": names})
}

func (s *Server) handleListSieveScripts(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	items, err := st.ListSieveScripts()
	if err != nil {
		logError("sieve-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list sieve scripts"})
		return
	}
	cfg := s.sieveSettingsFor(c.Email)
	mode := s.sieveRuleModeFor(c.Email)
	summaries := make([]sieveScriptSummary, 0, len(items))
	active := ""
	for i := range items {
		if items[i].IsActive {
			active = items[i].Name
		}
		summaries = append(summaries, toSieveSummary(items[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scripts":                summaries,
		"active":                 active,
		"ruleMode":               mode,
		"maxScripts":             cfg.MaxScripts,
		"maxScriptBytes":         cfg.MaxScriptBytes,
		"minVacationSeconds":     cfg.MinVacationSeconds,
		"maxVacationSeconds":     cfg.MaxVacationSeconds,
		"defaultImapsieveScript": cfg.DefaultIMAPSieveScript,
		"capabilities":           sieve.Capabilities,
	})
}

func toSieveSummary(sc objectstore.SieveScript) sieveScriptSummary {
	return sieveScriptSummary{
		Name:      sc.Name,
		IsActive:  sc.IsActive,
		SizeBytes: sc.SizeBytes,
		UpdatedAt: sc.UpdatedAt,
	}
}

func (s *Server) handleGetSieveScript(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	name := strings.TrimSpace(r.PathValue("name"))
	sc, err := st.GetSieveScript(name)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sieve script not found"})
		return
	}
	if err != nil {
		logError("sieve-get", err, logging.Fields{"user": c.Email, "name": name})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read sieve script"})
		return
	}
	writeJSON(w, http.StatusOK, sieveScriptDetail{
		sieveScriptSummary: toSieveSummary(sc),
		Script:             sc.Script,
	})
}

func (s *Server) handleValidateSieveScript(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !s.sieveAccessAllowed(c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sieve access is disabled for this account"})
		return
	}
	var req struct {
		Script string `json:"script"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if _, err := sieve.Parse(req.Script); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true})
}

func (s *Server) handlePutSieveScript(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	var req struct {
		Script   string `json:"script"`
		Activate bool   `json:"activate"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if _, err := sieve.Parse(req.Script); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	cfg := s.sieveSettingsFor(c.Email)
	sc, err := st.PutSieveScript(name, req.Script, cfg.MaxScripts, cfg.MaxScriptBytes)
	if err != nil {
		writeSieveStoreErr(w, c.Email, "sieve-put", err)
		return
	}
	if req.Activate {
		if aerr := st.SetActiveSieveScript(sc.Name); aerr != nil {
			writeSieveStoreErr(w, c.Email, "sieve-activate", aerr)
			return
		}
		sc.IsActive = true
	}
	writeJSON(w, http.StatusOK, sieveScriptDetail{
		sieveScriptSummary: toSieveSummary(sc),
		Script:             sc.Script,
	})
}

func (s *Server) handleDeleteSieveScript(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	name := strings.TrimSpace(r.PathValue("name"))
	if err := st.DeleteSieveScript(name); err != nil {
		writeSieveStoreErr(w, c.Email, "sieve-delete", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleActivateSieveScript(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	name := strings.TrimSpace(r.PathValue("name"))
	if err := st.SetActiveSieveScript(name); err != nil {
		writeSieveStoreErr(w, c.Email, "sieve-activate", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": name})
}

func (s *Server) handleDeactivateSieveScripts(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	if err := st.SetActiveSieveScript(""); err != nil {
		writeSieveStoreErr(w, c.Email, "sieve-deactivate", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": ""})
}

func writeSieveStoreErr(w http.ResponseWriter, user, op string, err error) {
	switch {
	case errors.Is(err, objectstore.ErrInvalidSieveName):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid script name or UTF-8"})
	case errors.Is(err, objectstore.ErrSieveQuota):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sieve script quota exceeded"})
	case errors.Is(err, objectstore.ErrSieveScriptActive):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot delete active sieve script; deactivate it first"})
	case errors.Is(err, objectstore.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sieve script not found"})
	default:
		logError(op, err, logging.Fields{"user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sieve operation failed"})
	}
}
