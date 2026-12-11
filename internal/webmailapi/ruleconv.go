package webmailapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/ruleconv"
	"hermex/internal/sieve"
)

type webmailRulesToSieveReq struct {
	ScriptName      string `json:"scriptName,omitempty"`
	DryRun          bool   `json:"dryRun"`
	Activate        bool   `json:"activate"`
	IncludeDisabled bool   `json:"includeDisabled"`
	Strict          bool   `json:"strict"`
}

type webmailSieveToRulesReq struct {
	Script               string `json:"script,omitempty"`
	ScriptName           string `json:"scriptName,omitempty"`
	Mode                 string `json:"mode,omitempty"`
	DryRun               bool   `json:"dryRun"`
	Strict               bool   `json:"strict"`
	CreateMissingFolders bool   `json:"createMissingFolders"`
	SyncWebmailFilters   *bool  `json:"syncWebmailFilters,omitempty"`
	RuleNamePrefix       string `json:"ruleNamePrefix,omitempty"`
}

func (s *Server) authorizeWebmailRuleConv(w http.ResponseWriter, r *http.Request) (sessionClaims, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, false
	}
	if !s.sieveAccessAllowed(c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sieve access is disabled"})
		return sessionClaims{}, false
	}
	return c, true
}

func decodeOptionalJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (s *Server) ownerAddressesFor(email string) []string {
	addrs := []string{email}
	seen := map[string]bool{strings.ToLower(strings.TrimSpace(email)): true}
	id, ok := s.accounts.(directory.Identifier)
	if !ok {
		return addrs
	}
	list, err := id.Identities(email)
	if err != nil {
		logError("ruleconv-identities", err, logging.Fields{"user": email})
		return addrs
	}
	for idx := range list {
		a := strings.TrimSpace(list[idx])
		norm := strings.ToLower(a)
		if a == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		addrs = append(addrs, a)
	}
	return addrs
}

func (s *Server) handleFiltersToSieve(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorizeWebmailRuleConv(w, r)
	if !ok {
		return
	}
	var req webmailRulesToSieveReq
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	st, ok := openSessionStore(w, c)
	if !ok {
		return
	}
	defer closeStore(st)

	cfg := s.sieveSettingsFor(c.Email)
	resp, err := ruleconv.ConvertMailboxRulesToSieve(st, ruleconv.MailboxRulesToSieveReq{
		ScriptName:      strings.TrimSpace(req.ScriptName),
		DryRun:          req.DryRun,
		Activate:        req.Activate,
		IncludeDisabled: req.IncludeDisabled,
		Strict:          req.Strict,
		OwnerAddrs:      s.ownerAddressesFor(c.Email),
		MaxScripts:      cfg.MaxScripts,
		MaxScriptBytes:  cfg.MaxScriptBytes,
	})
	if err != nil {
		writeWebmailConvError(w, c.Email, resp, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func buildSieveToRulesConvReq(req webmailSieveToRulesReq) ruleconv.MailboxSieveToRulesReq {
	syncWM := true
	if req.SyncWebmailFilters != nil {
		syncWM = *req.SyncWebmailFilters
	}
	return ruleconv.MailboxSieveToRulesReq{
		Script:               req.Script,
		ScriptName:           strings.TrimSpace(req.ScriptName),
		Mode:                 strings.TrimSpace(req.Mode),
		DryRun:               req.DryRun,
		Strict:               req.Strict,
		CreateMissingFolders: req.CreateMissingFolders,
		SyncWebmailFilters:   syncWM,
		RuleNamePrefix:       req.RuleNamePrefix,
	}
}

func (s *Server) handleSieveToFilters(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authorizeWebmailRuleConv(w, r)
	if !ok {
		return
	}
	var req webmailSieveToRulesReq
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode != "" && mode != ruleconv.ApplyModeReplace && mode != ruleconv.ApplyModeAppend {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be replace or append"})
		return
	}
	if !req.DryRun {
		unlock := s.lockSettings(c.Mailbox)
		defer unlock()
	}
	st, ok := openSessionStore(w, c)
	if !ok {
		return
	}
	defer closeStore(st)

	resp, err := ruleconv.ConvertMailboxSieveToRules(st, buildSieveToRulesConvReq(req))
	if err != nil {
		writeWebmailConvError(w, c.Email, resp, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeWebmailConvError(w http.ResponseWriter, email string, payload any, err error) {
	if errors.Is(err, ruleconv.ErrStrictConversion) {
		writeJSON(w, http.StatusUnprocessableEntity, payload)
		return
	}
	if errors.Is(err, ruleconv.ErrNoSourceScript) || errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sieve script not found"})
		return
	}
	var cerr *sieve.CompileError
	if errors.As(err, &cerr) || errors.Is(err, objectstore.ErrSieveQuota) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if errors.Is(err, objectstore.ErrInvalidSieveName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid script name"})
		return
	}
	logError("ruleconv", err, logging.Fields{"user": email})
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rule conversion failed"})
}
