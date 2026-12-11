package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/ruleconv"
	"hermex/internal/sieve"
)

func (s *Server) collectOwnerAddrs(email string, explicit []string) []string {
	out := make([]string, 0, len(explicit)+4)
	seen := map[string]bool{}
	appendAddr := func(addr string) {
		norm := strings.ToLower(strings.TrimSpace(addr))
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, strings.TrimSpace(addr))
	}
	appendAddr(email)
	for idx := range explicit {
		appendAddr(explicit[idx])
	}
	s.appendDirectoryOwnerAddrs(email, appendAddr)
	return out
}

func (s *Server) appendDirectoryOwnerAddrs(email string, appendAddr func(string)) {
	if s.dir == nil {
		return
	}
	if aliases, err := s.dir.ListAliasesFor(email); err == nil {
		for idx := range aliases {
			appendAddr(aliases[idx])
		}
	}
	if alts, err := s.dir.ListAltnames(email); err == nil {
		for idx := range alts {
			if strings.Contains(alts[idx], "@") {
				appendAddr(alts[idx])
			}
		}
	}
}

func (s *Server) resolvedConvLimits() (maxScripts int, maxBytes int64) {
	cfg, err := resolvedSieveSettings(s.dir)
	if err != nil {
		def := defaultSieveSettings()
		return def.MaxScripts, def.MaxScriptBytes
	}
	return cfg.MaxScripts, cfg.MaxScriptBytes
}

func (s *Server) handleUserRulesToSieve(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	var req ruleconv.MailboxRulesToSieveReq
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}
	req.OwnerAddrs = s.collectOwnerAddrs(u.Username, req.OwnerAddrs)
	req.MaxScripts, req.MaxScriptBytes = s.resolvedConvLimits()
	resp, err := s.store.ConvertRulesToSieve(u.Maildir, req)
	if err != nil {
		s.writeConvHTTPError(w, resp, err)
		return
	}
	writeJSON(w, resp)
}

func decodeSieveToRulesReq(r *http.Request) (ruleconv.MailboxSieveToRulesReq, string, int) {
	var body struct {
		Script               string `json:"script,omitempty"`
		ScriptName           string `json:"scriptName,omitempty"`
		Mode                 string `json:"mode,omitempty"`
		DryRun               bool   `json:"dryRun"`
		Strict               bool   `json:"strict"`
		CreateMissingFolders bool   `json:"createMissingFolders"`
		SyncWebmailFilters   *bool  `json:"syncWebmailFilters,omitempty"`
		RuleNamePrefix       string `json:"ruleNamePrefix,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			return ruleconv.MailboxSieveToRulesReq{}, "invalid request body", http.StatusBadRequest
		}
	}
	if body.Mode != "" && body.Mode != ruleconv.ApplyModeReplace && body.Mode != ruleconv.ApplyModeAppend {
		return ruleconv.MailboxSieveToRulesReq{}, "mode must be replace or append", http.StatusBadRequest
	}
	syncWM := true
	if body.SyncWebmailFilters != nil {
		syncWM = *body.SyncWebmailFilters
	}
	return ruleconv.MailboxSieveToRulesReq{
		Script:               body.Script,
		ScriptName:           body.ScriptName,
		Mode:                 body.Mode,
		DryRun:               body.DryRun,
		Strict:               body.Strict,
		CreateMissingFolders: body.CreateMissingFolders,
		SyncWebmailFilters:   syncWM,
		RuleNamePrefix:       body.RuleNamePrefix,
	}, "", 0
}

func (s *Server) handleUserSieveToRules(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	req, badMsg, status := decodeSieveToRulesReq(r)
	if status != 0 {
		http.Error(w, badMsg, status)
		return
	}
	resp, err := s.store.ConvertSieveToRules(u.Maildir, req)
	if err != nil {
		s.writeConvHTTPError(w, resp, err)
		return
	}
	writeJSON(w, resp)
}

func (s *Server) writeConvHTTPError(w http.ResponseWriter, payload any, err error) {
	if errors.Is(err, ruleconv.ErrStrictConversion) {
		writeJSONStatus(w, http.StatusUnprocessableEntity, payload)
		return
	}
	if errors.Is(err, objectstore.ErrNotProvisioned) || errors.Is(err, objectstore.ErrNotFound) || errors.Is(err, ruleconv.ErrNoSourceScript) {
		http.Error(w, safeRuleConvErrorText(err), http.StatusNotFound)
		return
	}
	if txt := safeRuleConvErrorText(err); txt != "" {
		http.Error(w, txt, http.StatusBadRequest)
		return
	}
	s.fail(w, "rule conversion failed", err, http.StatusInternalServerError)
}

func safeRuleConvErrorText(err error) string {
	var cerr *sieve.CompileError
	switch {
	case errors.As(err, &cerr),
		errors.Is(err, ruleconv.ErrStrictConversion),
		errors.Is(err, ruleconv.ErrNoSourceScript),
		errors.Is(err, objectstore.ErrNotFound),
		errors.Is(err, objectstore.ErrInvalidSieveName),
		errors.Is(err, objectstore.ErrSieveQuota):
		return err.Error()
	case errors.Is(err, objectstore.ErrNotProvisioned):
		return "mailbox not provisioned"
	default:
		return ""
	}
}

func (s *Server) handleUIUserRulesToSieve(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.render(w, r, "user-rule-conv-result", map[string]any{"Error": s.notice("userRuleConv.failed", err)})
		return
	}
	if !found {
		s.render(w, r, "user-rule-conv-result", map[string]any{"Error": "userDetail.noSuchUser"})
		return
	}
	apply := r.PostFormValue("apply") != ""
	maxScripts, maxBytes := s.resolvedConvLimits()
	req := ruleconv.MailboxRulesToSieveReq{
		ScriptName:      strings.TrimSpace(r.PostFormValue("script_name")),
		DryRun:          !apply,
		Activate:        apply && r.PostFormValue("activate") != "",
		IncludeDisabled: r.PostFormValue("include_disabled") != "",
		Strict:          r.PostFormValue("strict") != "",
		OwnerAddrs:      s.collectOwnerAddrs(u.Username, nil),
		MaxScripts:      maxScripts,
		MaxScriptBytes:  maxBytes,
	}
	resp, convErr := s.store.ConvertRulesToSieve(u.Maildir, req)
	s.renderRuleConvToSieve(w, r, resp, convErr)
}

func (s *Server) renderRuleConvToSieve(w http.ResponseWriter, r *http.Request, resp ruleconv.MailboxRulesToSieveResp, convErr error) {
	data := map[string]any{
		"Script":    resp.Script,
		"Warnings":  resp.Warnings,
		"Count":     resp.RuleCount,
		"Applied":   resp.Applied,
		"Direction": "toSieve",
	}
	if convErr != nil {
		data["Error"] = ruleConvUIErrKey(convErr)
		if txt := safeRuleConvErrorText(convErr); txt != "" {
			data["ErrorText"] = txt
		}
	}
	s.render(w, r, "user-rule-conv-result", data)
}

func (s *Server) handleUIUserSieveToRules(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.render(w, r, "user-rule-conv-result", map[string]any{"Error": s.notice("userRuleConv.failed", err)})
		return
	}
	if !found {
		s.render(w, r, "user-rule-conv-result", map[string]any{"Error": "userDetail.noSuchUser"})
		return
	}
	apply := r.PostFormValue("apply") != ""
	req := ruleconv.MailboxSieveToRulesReq{
		Script:               r.PostFormValue("script"),
		ScriptName:           strings.TrimSpace(r.PostFormValue("script_name")),
		Mode:                 strings.TrimSpace(r.PostFormValue("mode")),
		DryRun:               !apply,
		Strict:               r.PostFormValue("strict") != "",
		CreateMissingFolders: r.PostFormValue("create_missing_folders") != "",
		SyncWebmailFilters:   true,
	}
	resp, convErr := s.store.ConvertSieveToRules(u.Maildir, req)
	s.renderRuleConvToRules(w, r, resp, convErr)
}

func (s *Server) renderRuleConvToRules(w http.ResponseWriter, r *http.Request, resp ruleconv.MailboxSieveToRulesResp, convErr error) {
	data := map[string]any{
		"Rules":     resp.Rules,
		"Warnings":  resp.Warnings,
		"Count":     resp.RuleCount,
		"Applied":   resp.Applied,
		"Direction": "toRules",
	}
	if convErr != nil {
		data["Error"] = ruleConvUIErrKey(convErr)
		if txt := safeRuleConvErrorText(convErr); txt != "" {
			data["ErrorText"] = txt
		}
	}
	s.render(w, r, "user-rule-conv-result", data)
}

func ruleConvUIErrKey(err error) string {
	switch {
	case errors.Is(err, ruleconv.ErrStrictConversion):
		return "userRuleConv.strictFailed"
	case errors.Is(err, ruleconv.ErrNoSourceScript), errors.Is(err, objectstore.ErrNotFound):
		return "userRuleConv.noSource"
	default:
		return "userRuleConv.failed"
	}
}
