package webmailapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// filterCondJSON / filterActionJSON / filterJSON mirror the SPA's Filter shapes.
type filterCondJSON struct {
	Field      string `json:"field"`
	Operator   string `json:"operator"`
	Value      string `json:"value"`
	HeaderName string `json:"headerName,omitempty"`
}

type filterActionJSON struct {
	Type      string `json:"type"`
	Target    string `json:"target,omitempty"`
	ForwardTo string `json:"forwardTo,omitempty"`
	Message   string `json:"message,omitempty"`
}

type filterJSON struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Enabled    bool               `json:"enabled"`
	MatchAll   bool               `json:"matchAll"`
	Conditions []filterCondJSON   `json:"conditions"`
	Exceptions []filterCondJSON   `json:"exceptions,omitempty"`
	Actions    []filterActionJSON `json:"actions"`
	Priority   int                `json:"priority"`
}

// readFilters decodes the stored filters. A list that does not decode is an
// error, so an edit never saves over filters it could not read.
func readFilters(m map[string]json.RawMessage) ([]filterJSON, error) {
	var f []filterJSON
	err := decodeSetting(m, "webmailFilters", &f)
	return f, err
}

// storeFilters rebuilds the inbox rules from f and then puts f in m, so a filter
// is never reported saved while delivery runs without its rule. A rebuild that
// fails part way puts back the rules of the list still in m, so the refused
// edit leaves the stored list and the delivery rules as they were.
func storeFilters(st *objectstore.Store, m map[string]json.RawMessage, f []filterJSON) error {
	old, err := readFilters(m)
	if err != nil {
		return err
	}
	if err := rebuildInboxRules(st, f); err != nil {
		if rerr := rebuildInboxRules(st, old); rerr != nil {
			logError("filters-restore", rerr, logging.Fields{})
		}
		return err
	}
	return putSetting(m, "webmailFilters", f)
}

func (s *Server) handleGetFilters(w http.ResponseWriter, r *http.Request) {
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		f, err := readFilters(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		migrated := slugFilterTargets(st, f)
		if migrated {
			if err := putSetting(m, "webmailFilters", f); err != nil {
				return settingsUnsaved(err), false
			}
		}
		return map[string]any{"filters": f}, migrated
	})
}

// slugFilterTargets rewrites each move or copy target stored by display name,
// from before folders were addressed by id, into the slug of the folder it
// reached, reporting whether any changed. A target that is already a slug, or a
// name that reaches no folder, is left as it is.
func slugFilterTargets(st *objectstore.Store, f []filterJSON) bool {
	changed := false
	for i := range f {
		for j := range f[i].Actions {
			a := &f[i].Actions[j]
			if a.Type != "moveToFolder" && a.Type != "copyToFolder" || isSlug(a.Target) {
				continue
			}
			if fid, ok := legacyFolder(st, a.Target); ok {
				a.Target = slugOf(fid)
				changed = true
			}
		}
	}
	return changed
}

// isSlug reports whether ref is already a folder slug the server emits.
func isSlug(ref string) bool {
	if _, ok := folderFID(ref); ok {
		return true
	}
	_, ok := parseCustomSlug(ref)
	return ok
}

func (s *Server) handlePostFilter(w http.ResponseWriter, r *http.Request) {
	var in filterJSON
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		filters, err := readFilters(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		in.ID = randomHex()[:8]
		in.Priority = len(filters)
		filters = append(filters, in)
		if err := storeFilters(st, m, filters); err != nil {
			return settingsUnsaved(err), false
		}
		return in, true
	})
}

func (s *Server) handlePutFilter(w http.ResponseWriter, r *http.Request) {
	var in filterJSON
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	id := r.PathValue("id")
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		filters, err := readFilters(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		for i := range filters {
			if filters[i].ID == id {
				in.ID = id
				in.Priority = filters[i].Priority
				filters[i] = in
				break
			}
		}
		if err := storeFilters(st, m, filters); err != nil {
			return settingsUnsaved(err), false
		}
		return in, true
	})
}

func (s *Server) handleDeleteFilter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		filters, err := readFilters(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		kept := filters[:0]
		for _, f := range filters {
			if f.ID != id {
				kept = append(kept, f)
			}
		}
		if err := storeFilters(st, m, kept); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]bool{"ok": true}, true
	})
}

func (s *Server) handleReorderFilters(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FilterIDs []string `json:"filterIds"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	s.withSettings(w, r, func(st *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		filters, err := readFilters(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		byID := make(map[string]filterJSON, len(filters))
		for _, f := range filters {
			byID[f.ID] = f
		}
		ordered := make([]filterJSON, 0, len(filters))
		for i, id := range body.FilterIDs {
			if f, ok := byID[id]; ok {
				f.Priority = i
				ordered = append(ordered, f)
				delete(byID, id)
			}
		}
		// Append any ids not mentioned (defensive), preserving them.
		for _, f := range filters {
			if _, ok := byID[f.ID]; ok {
				ordered = append(ordered, f)
			}
		}
		if err := storeFilters(st, m, ordered); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]bool{"ok": true}, true
	})
}

// handleRunFilters applies the Inbox's filter rules to the messages already in
// the Inbox on demand (the old webmail's "run now"), reporting how many messages
// were examined and how many a rule acted on. Incoming mail is filtered at
// delivery; this is the manual sweep over mail that arrived before the rule
// existed. It runs the stored rules as-is and never rebuilds them, so rules set
// by other clients are left untouched.
func (s *Server) handleRunFilters(w http.ResponseWriter, r *http.Request) {
	req, err := decodeRunFilters(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	target := int64(mapi.PrivateFIDInbox)
	if req.Folder != "" {
		fid, ok := folderFID(strings.ToLower(req.Folder))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
			return
		}
		target = fid
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	opt := objectstore.RunRulesOptions{
		RuleFolderID:   mapi.PrivateFIDInbox,
		TargetFolderID: target,
	}
	if req.Filter != "" {
		id, found, err := ruleIDForFilter(st, req.Filter)
		if err != nil {
			logError("run-filters", err, logging.Fields{"filter": req.Filter})
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not run filters"})
			return
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown filter"})
			return
		}
		opt.RuleID = id
	}
	res, err := st.RunRulesIn(opt, time.Now().Unix())
	if err != nil {
		logError("run-filters", err, logging.Fields{"folder": req.Folder})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not run filters"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"affected": res.Affected, "evaluated": res.Evaluated})
}

// runFiltersRequest selects what a manual filter run covers. An empty Folder is
// the Inbox and an empty Filter is every enabled filter, so a caller that sends
// nothing gets the whole-inbox run.
type runFiltersRequest struct {
	Folder string `json:"folder,omitempty"`
	Filter string `json:"filter,omitempty"`
}

// decodeRunFilters reads a manual run's selection. An empty body is the
// whole-inbox run, which is what the button sent before either selection
// existed; a body that does not decode is refused, so a malformed selection
// never widens into a run over everything.
func decodeRunFilters(r *http.Request) (runFiltersRequest, error) {
	var req runFiltersRequest
	if r.Body == nil {
		return req, nil
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		return req, err
	}
	return req, nil
}

// ruleIDForFilter resolves a SPA filter id to the stored rule rebuildInboxRules
// wrote for it. The two are tied by position: a filter's index in the saved list is
// the Sequence of its rule. A filter with no rule (its condition or action is not
// one the engine evaluates) resolves to nothing, so a run over it does not silently
// fall back to running everything.
func ruleIDForFilter(st *objectstore.Store, filterID string) (int64, bool, error) {
	stored, loaded := sharedSettings(st)
	if !loaded {
		return 0, false, errors.New("webmail settings could not be read")
	}
	filters, err := readFilters(stored)
	if err != nil {
		return 0, false, err
	}
	seq := slices.IndexFunc(filters, func(f filterJSON) bool { return f.ID == filterID })
	if seq < 0 {
		return 0, false, nil
	}
	rules, err := st.ListRules(mapi.PrivateFIDInbox)
	if err != nil {
		return 0, false, err
	}
	for _, r := range rules {
		if int(r.Sequence) == seq {
			return r.ID, true, nil
		}
	}
	return 0, false, nil
}

// rebuildInboxRules replaces the inbox's stored rules with the evaluatable subset
// of the SPA filters, so the supported conditions/actions actually fire at
// delivery. Filters with no supported condition or action are kept in the JSON
// (for the UI) but contribute no engine rule. The first store failure is
// returned, so the caller never reports filters saved that delivery cannot run.
func rebuildInboxRules(st *objectstore.Store, filters []filterJSON) error {
	existing, err := st.ListRules(mapi.PrivateFIDInbox)
	if err != nil {
		return err
	}
	for _, r := range existing {
		if err := st.DeleteRule(r.ID); err != nil {
			return err
		}
	}
	for i, f := range filters {
		rule, ok := filterRule(st, i, f)
		if !ok {
			continue
		}
		if _, err := st.AddRule(rule); err != nil {
			return err
		}
	}
	return nil
}

// filterRule builds the engine rule for the filter at position i, or reports
// false for a disabled filter or one with no condition or action the engine
// evaluates.
func filterRule(st *objectstore.Store, i int, f filterJSON) (objectstore.Rule, bool) {
	if !f.Enabled {
		return objectstore.Rule{}, false
	}
	cond, ok := filterCondition(f)
	if !ok {
		return objectstore.Rule{}, false
	}
	blocks, stop, ok := filterActions(st, f)
	if !ok {
		return objectstore.Rule{}, false
	}
	state := uint32(mapi.RuleStateEnabled)
	if stop {
		state |= mapi.RuleStateExitLevel
	}
	return objectstore.Rule{
		FolderID: mapi.PrivateFIDInbox,
		Name:     f.Name,
		// #nosec G115 -- filter rule index i fits into signed 32-bit integer per MS-OXORULE 2.2.1.3.1.2
		Sequence:  int32(i),
		State:     state,
		Condition: cond,
		Actions:   mapi.RuleActions{Blocks: blocks},
	}, true
}

// filterCondition maps a filter's supported conditions to a MAPI restriction.
func filterCondition(f filterJSON) (mapi.Restriction, bool) {
	conds := compileConds(f.Conditions)
	exc := compileConds(f.Exceptions)
	if len(conds) == 0 && len(exc) == 0 {
		return mapi.Restriction{}, false
	}
	var parts []mapi.Restriction
	switch len(conds) {
	case 0:
		// Exceptions only: the rule applies to everything except the exceptions.
	case 1:
		parts = append(parts, conds[0])
	default:
		if f.MatchAll {
			parts = append(parts, objectstore.RuleAll(conds...))
		} else {
			parts = append(parts, objectstore.RuleAny(conds...))
		}
	}
	if len(exc) > 0 {
		// "Except when": the rule does NOT fire if ANY exception matches.
		ex := exc[0]
		if len(exc) > 1 {
			ex = objectstore.RuleAny(exc...)
		}
		parts = append(parts, objectstore.RuleNot(ex))
	}
	if len(parts) == 1 {
		return parts[0], true
	}
	return objectstore.RuleAll(parts...), true
}

// compileConds maps each supported condition to a MAPI restriction, dropping
// unsupported ones.
func compileConds(cs []filterCondJSON) []mapi.Restriction {
	var out []mapi.Restriction
	for _, c := range cs {
		if r, ok := compileCond(c); ok {
			out = append(out, r)
		}
	}
	return out
}

// compileCond maps one filter condition to a MAPI restriction. The substring
// matcher is used for text fields (mirroring the prior behavior); importance,
// sensitivity, flag, and out-of-office are equality/existence tests.
func compileCond(c filterCondJSON) (mapi.Restriction, bool) {
	build, ok := condBuilders[c.Field]
	if !ok {
		return mapi.Restriction{}, false
	}
	return build(c)
}

// condBuilders is the single source of the condition fields a filter accepts.
// A field absent from this table is not a filter condition at all, which is what
// makes compileCond reject it.
var condBuilders = map[string]func(filterCondJSON) (mapi.Restriction, bool){
	"subject": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrSubject, c.Operator, c.Value)
	},
	"from": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrSenderSmtpAddress, c.Operator, c.Value)
	},
	"address": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrSenderSmtpAddress, c.Operator, c.Value)
	},
	"to": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrDisplayTo, c.Operator, c.Value)
	},
	"cc": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrDisplayCc, c.Operator, c.Value)
	},
	"body": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleTextMatch(mapi.PrBody, c.Operator, c.Value)
	},
	"header": headerCond,
	"flag":   func(filterCondJSON) (mapi.Restriction, bool) { return objectstore.RuleFlagged(), true },
	"oof":    func(filterCondJSON) (mapi.Restriction, bool) { return objectstore.RuleOOFActive(), true },
	"importance": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleImportanceIs(importanceLevel(c.Value)), true
	},
	"sensitivity": func(c filterCondJSON) (mapi.Restriction, bool) {
		return objectstore.RuleSensitivityIs(sensitivityLevel(c.Value)), true
	},
	"size": sizeCond,
}

// headerCond matches against the raw headers. PR_TRANSPORT_MESSAGE_HEADERS holds
// them verbatim, so a value (or the header name when no value is given) is
// evaluated using the condition's match operator.
func headerCond(c filterCondJSON) (mapi.Restriction, bool) {
	v := c.Value
	if v == "" {
		v = c.HeaderName
	}
	return objectstore.RuleTextMatch(mapi.PrTransportMessageHeaders, c.Operator, v)
}

// sizeCond matches messages at least the given size; a non-numeric value is not
// a condition at all.
func sizeCond(c filterCondJSON) (mapi.Restriction, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(c.Value))
	if err != nil {
		return mapi.Restriction{}, false
	}
	return objectstore.RuleSizeAtLeast(n), true
}

// importanceLevel maps a filter's importance value (high/normal/low or 0-2) to a
// PR_IMPORTANCE level, defaulting to normal.
func importanceLevel(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "high", "2":
		return int(mapi.ImportanceHigh)
	case "low", "0":
		return int(mapi.ImportanceLow)
	default:
		return int(mapi.ImportanceNormal)
	}
}

// sensitivityLevel maps a filter's sensitivity value (normal/personal/private/
// confidential or 0-3) to a PR_SENSITIVITY level, defaulting to none/normal.
func sensitivityLevel(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "personal", "1":
		return int(mapi.SensitivityPersonal)
	case "private", "2":
		return int(mapi.SensitivityPrivate)
	case "confidential", "3":
		return int(mapi.SensitivityConfidential)
	default:
		return int(mapi.SensitivityNone)
	}
}

// filterActions maps a filter's supported actions to MAPI action blocks, plus a
// stop-processing flag.
func filterActions(st *objectstore.Store, f filterJSON) (blocks []mapi.ActionBlock, stop bool, ok bool) {
	for _, a := range f.Actions {
		if a.Type == "stop" {
			stop = true
			continue
		}
		build, known := actionBuilders[a.Type]
		if !known {
			continue
		}
		blocks = append(blocks, build(st, a)...)
	}
	return blocks, stop, len(blocks) > 0 || stop
}

// actionBuilders is the single source of the actions a filter accepts. Each
// builder returns the blocks its action contributes, or none when the action
// carries nothing usable. "stop" is not here: it sets a flag rather than adding
// a block.
var actionBuilders = map[string]func(*objectstore.Store, filterActionJSON) []mapi.ActionBlock{
	"moveToFolder": func(st *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
		return folderAction(st, a.Target, objectstore.RuleMoveAction)
	},
	"copyToFolder": func(st *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
		return folderAction(st, a.Target, objectstore.RuleCopyAction)
	},
	"delete": func(*objectstore.Store, filterActionJSON) []mapi.ActionBlock {
		return []mapi.ActionBlock{objectstore.RuleDeleteAction()}
	},
	"markRead": func(*objectstore.Store, filterActionJSON) []mapi.ActionBlock {
		return []mapi.ActionBlock{objectstore.RuleMarkReadAction()}
	},
	// All three forward flavors redirect the same bytes to the target; "as
	// attachment" is a presentation flavor the store-level forward does not
	// distinguish.
	"forward":             forwardAction,
	"redirect":            forwardAction,
	"forwardAsAttachment": forwardAction,
	"markImportant": func(*objectstore.Store, filterActionJSON) []mapi.ActionBlock {
		return []mapi.ActionBlock{objectstore.RuleSetPropAction(mapi.PrImportance, int32(mapi.ImportanceHigh))}
	},
	"flag": func(*objectstore.Store, filterActionJSON) []mapi.ActionBlock {
		return []mapi.ActionBlock{objectstore.RuleSetPropAction(mapi.PrFlagStatus, int32(2))}
	},
	"categorize": categorizeAction,
	"reject": func(_ *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
		return []mapi.ActionBlock{objectstore.RuleRejectAction(rejectReason(a))}
	},
	"vacation": vacationAction,
}

// folderAction resolves the target folder and builds the block, contributing
// nothing when the folder does not resolve.
func folderAction(st *objectstore.Store, target string, build func(int64) mapi.ActionBlock) []mapi.ActionBlock {
	fid, found := resolveFilterFolder(st, target)
	if !found {
		return nil
	}
	return []mapi.ActionBlock{build(fid)}
}

// forwardAction redirects to the explicit forward address, falling back to the
// generic target field the SPA also writes it into.
func forwardAction(_ *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
	to := a.ForwardTo
	if to == "" {
		to = a.Target
	}
	if to == "" {
		return nil
	}
	return []mapi.ActionBlock{objectstore.RuleForwardAction(to)}
}

// categorizeAction tags the message with the shared keyword list.
func categorizeAction(st *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
	tag, err := st.KeywordsPropTag()
	if err != nil {
		return nil
	}
	cats := splitCategories(a.Target)
	if len(cats) == 0 {
		return nil
	}
	return []mapi.ActionBlock{objectstore.RuleTagAction(tag, cats...)}
}

// vacationAction replies with the auto-response text, contributing nothing when
// the rule carries no message.
func vacationAction(_ *objectstore.Store, a filterActionJSON) []mapi.ActionBlock {
	msg := strings.TrimSpace(a.Message)
	if msg == "" {
		return nil
	}
	return []mapi.ActionBlock{objectstore.RuleVacationAction(msg)}
}

// splitCategories splits a comma-separated category target into trimmed,
// non-empty category names.
func splitCategories(target string) []string {
	var out []string
	for p := range strings.SplitSeq(target, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// rejectReason is the text a reject bounce returns to the sender, falling back to a
// generic refusal when the rule supplies none.
func rejectReason(a filterActionJSON) string {
	if r := strings.TrimSpace(a.Message); r != "" {
		return r
	}
	return "Message refused by a recipient rule"
}

// resolveFilterFolder resolves a filter target to a folder id: its slug, else,
// for a target stored by display name before folders had ids and not yet
// converted (slugFilterTargets runs when the filters are next read), the folder
// that name reached then.
func resolveFilterFolder(st *objectstore.Store, target string) (int64, bool) {
	if fid, ok := folderFID(strings.ToLower(target)); ok {
		return fid, true
	}
	if fid, ok := userFolderByRef(st, target); ok {
		return fid, true
	}
	return legacyFolder(st, target)
}
