package webmailapi

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

const (
	defaultRuleTestLimit = 100
	maxRuleTestLimit     = 100
)

type filterTestRequest struct {
	Filter filterJSON `json:"filter"`
	Folder string     `json:"folder,omitempty"`
	Limit  int        `json:"limit,omitempty"`
}

type sieveTestRequest struct {
	Script string `json:"script"`
	Folder string `json:"folder,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type ruleTestMatch struct {
	MessageID    int64    `json:"messageId"`
	Subject      string   `json:"subject"`
	From         string   `json:"from"`
	Date         string   `json:"date"`
	Actions      []string `json:"actions"`
	TargetFolder string   `json:"targetFolder,omitempty"`
	WouldDiscard bool     `json:"wouldDiscard,omitempty"`
	RuntimeError string   `json:"runtimeError,omitempty"`
}

type ruleTestResponse struct {
	Folder    string          `json:"folder"`
	Evaluated int             `json:"evaluated"`
	Matched   int             `json:"matched"`
	Skipped   int             `json:"skipped"`
	Matches   []ruleTestMatch `json:"matches"`
}

func resolveRuleTestLimit(raw int) (int, error) {
	if raw == 0 {
		return defaultRuleTestLimit, nil
	}
	if raw < 0 || raw > maxRuleTestLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", maxRuleTestLimit)
	}
	return raw, nil
}

func resolveTestFolder(st *objectstore.Store, raw string) (string, int64, bool) {
	folder := strings.TrimSpace(raw)
	if folder == "" {
		folder = "inbox"
	}
	fid, ok := resolveFilterFolder(st, folder)
	return folder, fid, ok
}

func (s *Server) handleTestFilter(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	var req filterTestRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	limit, err := resolveRuleTestLimit(req.Limit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateFilterTestDraft(req.Filter); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	folder, fid, found := resolveTestFolder(st, req.Folder)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	draft := req.Filter
	draft.Enabled = true
	rule := compileDraftRuleForTest(st, draft)
	resp, runErr := runFilterDryRun(st, rule, folder, fid, limit, time.Now().Unix())
	if runErr != nil {
		logError("filter-test", runErr, logging.Fields{"folder": folder})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not test filter"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateFilterTestDraft(f filterJSON) error {
	if len(f.Conditions) == 0 && len(f.Exceptions) == 0 {
		return fmt.Errorf("at least one condition or exception is required")
	}
	for i := range f.Conditions {
		if _, ok := compileCond(f.Conditions[i]); !ok {
			return fmt.Errorf("invalid condition at position %d", i+1)
		}
	}
	for i := range f.Exceptions {
		if _, ok := compileCond(f.Exceptions[i]); !ok {
			return fmt.Errorf("invalid exception at position %d", i+1)
		}
	}
	return nil
}

func compileDraftRuleForTest(st *objectstore.Store, f filterJSON) objectstore.Rule {
	cond, ok := filterCondition(f)
	if !ok {
		return objectstore.Rule{}
	}
	blocks, stop, hasAct := filterActions(st, f)
	state := uint32(mapi.RuleStateEnabled)
	if hasAct && stop {
		state |= mapi.RuleStateExitLevel
	}
	return objectstore.Rule{
		FolderID:  mapi.PrivateFIDInbox,
		Name:      f.Name,
		State:     state,
		Condition: cond,
		Actions:   mapi.RuleActions{Blocks: blocks},
	}
}

func runFilterDryRun(st *objectstore.Store, rule objectstore.Rule, folder string, fid int64, limit int, nowUnix int64) (ruleTestResponse, error) {
	page, err := st.ListMessagesPage(fid, objectstore.ListOptions{Desc: true, Limit: limit})
	if err != nil {
		return ruleTestResponse{}, err
	}
	folderNames := st.LoadFolderNames()
	oofActive := st.IsOOFActive(nowUnix)
	resp := ruleTestResponse{
		Folder:    folder,
		Evaluated: len(page.Messages),
		Matches:   make([]ruleTestMatch, 0),
	}
	for i := range page.Messages {
		m := page.Messages[i]
		match, ok, skipped := evalOneFilterDryRun(st, rule, m, folderNames, oofActive)
		if skipped {
			resp.Skipped++
			continue
		}
		if ok {
			resp.Matched++
			resp.Matches = append(resp.Matches, match)
		}
	}
	return resp, nil
}

func evalOneFilterDryRun(
	st *objectstore.Store,
	rule objectstore.Rule,
	m objectstore.MessageInfo,
	folderNames map[int64]string,
	oofActive bool,
) (ruleTestMatch, bool, bool) {
	msg, err := st.OpenMessage(m.ID)
	if err != nil {
		return ruleTestMatch{}, false, true
	}
	props := msg.Props
	if !props.Has(mapi.PrMessageSize) {
		// #nosec G115 -- matches delivery-time 32-bit PR_MESSAGE_SIZE evaluation property.
		props.Set(mapi.PrMessageSize, int32(m.Size))
	}
	if m.Flags&objectstore.FlagFlagged != 0 && !props.Has(mapi.PrFlagStatus) {
		props.Set(mapi.PrFlagStatus, int32(2))
	}
	if oofActive {
		props.Set(mapi.PrOOFState, true)
	}
	matched, entry, deleted := st.DryRunRuleOnProps(rule, props, folderNames)
	if !matched {
		return ruleTestMatch{}, false, false
	}
	acts := entry.Actions
	if acts == nil {
		acts = []string{}
	}
	return ruleTestMatch{
		MessageID:    m.ID,
		Subject:      m.Subject,
		From:         m.Sender,
		Date:         m.InternalDate.UTC().Format(time.RFC3339),
		Actions:      acts,
		TargetFolder: entry.TargetFolder,
		WouldDiscard: deleted,
	}, true, false
}

func (s *Server) handleTestSieveScript(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openSieveStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	req, cfg, sc, limit, err := s.parseSieveTestRequest(r, c.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	folder, fid, found := resolveTestFolder(st, req.Folder)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	resp, runErr := runSieveDryRun(st, sc, folder, fid, limit, s.ownerAddressesFor(c.Email), cfg)
	if runErr != nil {
		logError("sieve-test", runErr, logging.Fields{"user": c.Email, "folder": folder})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not test sieve script"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) parseSieveTestRequest(r *http.Request, email string) (sieveTestRequest, directory.SieveSettings, *sieve.Script, int, error) {
	var req sieveTestRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, directory.SieveSettings{}, nil, 0, fmt.Errorf("invalid JSON")
	}
	limit, err := resolveRuleTestLimit(req.Limit)
	if err != nil {
		return req, directory.SieveSettings{}, nil, 0, err
	}
	cfg := s.sieveSettingsFor(email)
	if strings.TrimSpace(req.Script) == "" {
		return req, cfg, nil, 0, fmt.Errorf("script is required")
	}
	if cfg.MaxScriptBytes > 0 && int64(len(req.Script)) > cfg.MaxScriptBytes {
		return req, cfg, nil, 0, fmt.Errorf("sieve script exceeds max size")
	}
	sc, pErr := sieve.Parse(req.Script)
	if pErr != nil {
		return req, cfg, nil, 0, pErr
	}
	return req, cfg, sc, limit, nil
}

func runSieveDryRun(
	st *objectstore.Store,
	sc *sieve.Script,
	folder string,
	fid int64,
	limit int,
	ownerAddrs []string,
	cfg directory.SieveSettings,
) (ruleTestResponse, error) {
	page, err := st.ListMessagesPage(fid, objectstore.ListOptions{Desc: true, Limit: limit})
	if err != nil {
		return ruleTestResponse{}, err
	}
	now := time.Now().UTC()
	opts := sieve.Options{
		MaxActions:         cfg.MaxActions,
		MaxRedirects:       cfg.MaxRedirects,
		MinVacationSeconds: cfg.MinVacationSeconds,
		MaxVacationSeconds: cfg.MaxVacationSeconds,
	}
	resp := ruleTestResponse{
		Folder:    folder,
		Evaluated: len(page.Messages),
		Matches:   make([]ruleTestMatch, 0),
	}
	for i := range page.Messages {
		m := page.Messages[i]
		match, ok, skipped := evalOneSieveDryRun(st, sc, fid, m, ownerAddrs, now, opts)
		if skipped {
			resp.Skipped++
			continue
		}
		if ok {
			resp.Matched++
			resp.Matches = append(resp.Matches, match)
		}
	}
	return resp, nil
}

func evalOneSieveDryRun(
	st *objectstore.Store,
	sc *sieve.Script,
	fid int64,
	m objectstore.MessageInfo,
	ownerAddrs []string,
	now time.Time,
	opts sieve.Options,
) (ruleTestMatch, bool, bool) {
	raw, err := st.ReadMessageRawReadOnly(fid, m.UID)
	if err != nil {
		return ruleTestMatch{}, false, true
	}
	envTo := ""
	if len(ownerAddrs) > 0 {
		envTo = ownerAddrs[0]
	}
	out := sieve.Evaluate(sc, sieve.Input{
		Raw:          raw,
		EnvelopeFrom: m.Sender,
		EnvelopeTo:   envTo,
		OwnerAddrs:   ownerAddrs,
		Now:          now,
		Options:      opts,
	})
	if !sieveOutcomeMatched(out) {
		return ruleTestMatch{}, false, false
	}
	acts, target := summarizeSieveOutcome(out)
	match := ruleTestMatch{
		MessageID:    m.ID,
		Subject:      m.Subject,
		From:         m.Sender,
		Date:         m.InternalDate.UTC().Format(time.RFC3339),
		Actions:      acts,
		TargetFolder: target,
		WouldDiscard: out.Discard || out.Reject != "",
	}
	if out.RuntimeErr != nil {
		match.RuntimeError = out.RuntimeErr.Error()
	}
	return match, true, false
}

func sieveOutcomeMatched(out sieve.Outcome) bool {
	if out.RuntimeErr != nil || !out.ImplicitKeep || out.ExplicitKeep || out.FlagsModified {
		return true
	}
	return sieveHasDeliveryOrAlertAction(out)
}

func sieveHasDeliveryOrAlertAction(out sieve.Outcome) bool {
	return len(out.FileInto) > 0 || len(out.Redirects) > 0 || out.Discard ||
		out.Reject != "" || out.Vacation != nil || len(out.Notifications) > 0
}

func summarizeSieveOutcome(out sieve.Outcome) ([]string, string) {
	acts := make([]string, 0, 4)
	target := ""
	if len(out.FileInto) > 0 {
		acts = append(acts, "fileinto")
		target = out.FileInto[0].Mailbox
	}
	if out.Discard {
		acts = append(acts, "discard")
	}
	if len(out.Redirects) > 0 {
		acts = append(acts, "redirect")
	}
	if out.Reject != "" {
		acts = append(acts, "reject")
	}
	if out.Vacation != nil {
		acts = append(acts, "vacation")
	}
	if out.FlagsModified {
		acts = append(acts, "flags")
	}
	if len(out.Notifications) > 0 {
		acts = append(acts, "notify")
	}
	if out.ExplicitKeep {
		acts = append(acts, "keep")
	}
	return acts, target
}
