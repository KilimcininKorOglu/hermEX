package ruleconv

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

// Domain error classification codes for PodBridge/HTTP transport parity.
const (
	ErrCodeStrict      = "strict"
	ErrCodeNoSource    = "no_source"
	ErrCodeNotFound    = "not_found"
	ErrCodeInvalidName = "invalid_name"
	ErrCodeQuota       = "quota"
	ErrCodeSyntax      = "syntax"
)

// ClassifyConvError maps known validation, syntax, and storage errors to a
// canonical wire error code so local and remote callers surface identical statuses.
func ClassifyConvError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrStrictConversion) {
		return ErrCodeStrict
	}
	if errors.Is(err, ErrNoSourceScript) {
		return ErrCodeNoSource
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		return ErrCodeNotFound
	}
	if errors.Is(err, objectstore.ErrInvalidSieveName) {
		return ErrCodeInvalidName
	}
	if errors.Is(err, objectstore.ErrSieveQuota) {
		return ErrCodeQuota
	}
	if _, ok := errors.AsType[*sieve.CompileError](err); ok {
		return ErrCodeSyntax
	}
	return ""
}

// ErrorFromCode reconstructs the matching typed sentinel error from a wire code.
func ErrorFromCode(code, msg string) error {
	switch code {
	case ErrCodeStrict:
		return ErrStrictConversion
	case ErrCodeNoSource:
		return ErrNoSourceScript
	case ErrCodeNotFound:
		return objectstore.ErrNotFound
	case ErrCodeInvalidName:
		return fmt.Errorf("%w: %s", objectstore.ErrInvalidSieveName, msg)
	case ErrCodeQuota:
		return objectstore.ErrSieveQuota
	case ErrCodeSyntax:
		return &sieve.CompileError{Message: msg}
	default:
		return errors.New(msg)
	}
}

const defaultConvertedScriptName = "converted"

// ConvertMailboxRulesToSieve converts the mailbox's Inbox Rules to a Sieve script,
// optionally saving and activating it inside the mailbox's objectstore.
func ConvertMailboxRulesToSieve(st *objectstore.Store, req MailboxRulesToSieveReq) (MailboxRulesToSieveResp, error) {
	if st == nil {
		return MailboxRulesToSieveResp{}, errors.New("ruleconv: nil mailbox store")
	}
	rules, err := st.ListRules(int64(mapi.PrivateFIDInbox))
	if err != nil {
		return MailboxRulesToSieveResp{}, err
	}
	opts, err := buildRulesToSieveOpts(st, req)
	if err != nil {
		return MailboxRulesToSieveResp{}, err
	}
	res, err := RulesToSieve(rules, opts)
	name := normalizedScriptName(req.ScriptName)
	resp := MailboxRulesToSieveResp{
		Script:       res.Script,
		Requires:     res.Requires,
		ScriptName:   name,
		RuleCount:    res.RuleCount,
		SkippedCount: res.SkippedCount,
		Warnings:     res.Warnings,
	}
	if err != nil {
		return resp, err
	}
	if req.DryRun {
		return resp, nil
	}
	if err := saveAndMaybeActivateSieve(st, name, res.Script, req); err != nil {
		return resp, err
	}
	resp.Applied = true
	resp.Activated = req.Activate
	return resp, nil
}

func buildRulesToSieveOpts(st *objectstore.Store, req MailboxRulesToSieveReq) (RulesToSieveOptions, error) {
	folders, err := NewFolderResolverFromStore(st)
	if err != nil {
		return RulesToSieveOptions{}, err
	}
	kwTag, hasKw, err := st.KeywordsPropTagExisting()
	if err != nil {
		return RulesToSieveOptions{}, err
	}
	flagTag, hasFlag, err := st.FlagRequestPropTagExisting()
	if err != nil {
		return RulesToSieveOptions{}, err
	}
	return RulesToSieveOptions{
		Folders:         folders,
		KeywordsTag:     kwTag,
		HasKeywordsTag:  hasKw,
		FlagReqTag:      flagTag,
		HasFlagReqTag:   hasFlag,
		OwnerAddrs:      req.OwnerAddrs,
		IncludeDisabled: req.IncludeDisabled,
		Strict:          req.Strict,
		ReadTemplate: func(mid int64) (TemplateContent, bool, error) {
			msg, oerr := st.OpenMessage(mid)
			if oerr != nil {
				return TemplateContent{}, false, oerr
			}
			subj := stringProp(msg.Props, mapi.PrSubject)
			body := stringProp(msg.Props, mapi.PrBody)
			return TemplateContent{Subject: subj, Body: body}, true, nil
		},
	}, nil
}

func stringProp(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.GetAnyCharset(tag)
	if !ok {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		return ""
	}
	return s
}

func normalizedScriptName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultConvertedScriptName
	}
	return trimmed
}

func saveAndMaybeActivateSieve(st *objectstore.Store, name, script string, req MailboxRulesToSieveReq) error {
	if _, err := st.PutSieveScript(name, script, req.MaxScripts, req.MaxScriptBytes); err != nil {
		return err
	}
	if req.Activate {
		return st.SetActiveSieveScript(name)
	}
	return nil
}

// ConvertMailboxSieveToRules converts either inline Sieve source or a stored Sieve
// script into Exchange Inbox Rules and optionally persists them and syncs webmailFilters.
func ConvertMailboxSieveToRules(st *objectstore.Store, req MailboxSieveToRulesReq) (MailboxSieveToRulesResp, error) {
	if st == nil {
		return MailboxSieveToRulesResp{}, errors.New("ruleconv: nil mailbox store")
	}
	mode := normalizeApplyMode(req.Mode)
	src, sourceLabel, err := resolveSourceScript(st, req)
	if err != nil {
		return MailboxSieveToRulesResp{}, err
	}
	opts, err := buildSieveToRulesOpts(st, mode, req)
	if err != nil {
		return MailboxSieveToRulesResp{}, err
	}
	res, err := SieveToRules(src, opts)
	resp := MailboxSieveToRulesResp{
		SourceScript: sourceLabel,
		Mode:         mode,
		Rules:        res.Summaries,
		RuleCount:    res.RuleCount,
		Warnings:     res.Warnings,
	}
	if err != nil {
		return resp, err
	}
	if req.DryRun {
		return resp, nil
	}
	if err := applyConvertedInboxRules(st, mode, res.Rules); err != nil {
		return resp, err
	}
	resp.Applied = true
	if req.SyncWebmailFilters {
		if err := SyncWebmailFilters(st, res.WebmailFilters, mode); err != nil {
			return resp, err
		}
		resp.WebmailSynced = true
	}
	return resp, nil
}

func normalizeApplyMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), ApplyModeAppend) {
		return ApplyModeAppend
	}
	return ApplyModeReplace
}

func resolveSourceScript(st *objectstore.Store, req MailboxSieveToRulesReq) (src, label string, err error) {
	if strings.TrimSpace(req.Script) != "" {
		name := strings.TrimSpace(req.ScriptName)
		if name == "" {
			name = "inline"
		}
		return req.Script, name, nil
	}
	if name := strings.TrimSpace(req.ScriptName); name != "" {
		sc, gerr := st.GetSieveScript(name)
		if gerr != nil {
			return "", "", gerr
		}
		return sc.Script, sc.Name, nil
	}
	sc, ok, gerr := st.GetActiveSieveScript()
	if gerr != nil {
		return "", "", gerr
	}
	if !ok {
		return "", "", ErrNoSourceScript
	}
	return sc.Script, sc.Name, nil
}

func buildSieveToRulesOpts(st *objectstore.Store, mode string, req MailboxSieveToRulesReq) (SieveToRulesOptions, error) {
	folders, err := NewFolderResolverFromStore(st)
	if err != nil {
		return SieveToRulesOptions{}, err
	}
	startSeq := int32(1)
	if mode == ApplyModeAppend {
		startSeq, err = nextRuleSequence(st)
		if err != nil {
			return SieveToRulesOptions{}, err
		}
	}
	var ensureFn func(string) (int64, error)
	if req.CreateMissingFolders && !req.DryRun {
		ensureFn = st.EnsureFolderPath
	}
	return SieveToRulesOptions{
		Folders:              folders,
		CreateMissingFolders: req.CreateMissingFolders && !req.DryRun,
		EnsureFolder:         ensureFn,
		RuleNamePrefix:       req.RuleNamePrefix,
		StartSequence:        startSeq,
		Strict:               req.Strict,
	}, nil
}

func nextRuleSequence(st *objectstore.Store) (int32, error) {
	existing, err := st.ListRules(int64(mapi.PrivateFIDInbox))
	if err != nil {
		return 1, err
	}
	var maxSeq int32
	for _, r := range existing {
		if r.Sequence > maxSeq {
			maxSeq = r.Sequence
		}
	}
	return maxSeq + 1, nil
}

func applyConvertedInboxRules(st *objectstore.Store, mode string, rules []objectstore.Rule) error {
	changes := make([]objectstore.RuleChange, 0, len(rules))
	for i := range rules {
		r := rules[i]
		name := r.Name
		seq := r.Sequence
		state := r.State
		cond := r.Condition
		acts := r.Actions
		changes = append(changes, objectstore.RuleChange{
			Op: objectstore.RuleAdd,
			Patch: objectstore.RulePatch{
				Name:      &name,
				Sequence:  &seq,
				State:     &state,
				Condition: &cond,
				Actions:   &acts,
			},
		})
	}
	replace := mode == ApplyModeReplace
	return st.ModifyRules(int64(mapi.PrivateFIDInbox), replace, changes)
}

// SyncWebmailFilters updates PrWebmailSettings["webmailFilters"] with the
// Webmail-compatible subset of converted rules without touching other user settings.
func SyncWebmailFilters(st *objectstore.Store, filters []WebmailFilter, mode string) error {
	settings, err := readWebmailSettingsMap(st)
	if err != nil {
		return err
	}
	var merged []WebmailFilter
	if mode == ApplyModeAppend {
		existing, rerr := decodeExistingWebmailFilters(settings)
		if rerr != nil {
			return rerr
		}
		merged = append(merged, existing...)
	}
	merged = append(merged, filters...)
	for i := range merged {
		merged[i].Priority = i
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	settings["webmailFilters"] = raw
	blob, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	var pv mapi.PropertyValues
	pv.Set(mapi.PrWebmailSettings, string(blob))
	return st.SetStoreProperties(pv)
}

func readWebmailSettingsMap(st *objectstore.Store) (map[string]json.RawMessage, error) {
	props, err := st.GetStoreProperties(mapi.PrWebmailSettings)
	if err != nil {
		return nil, err
	}
	v, ok := props.Get(mapi.PrWebmailSettings)
	if !ok {
		return map[string]json.RawMessage{}, nil
	}
	str, isStr := v.(string)
	if !isStr {
		return nil, fmt.Errorf("ruleconv: unexpected webmail settings type %T", v)
	}
	if strings.TrimSpace(str) == "" {
		return map[string]json.RawMessage{}, nil
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(str), &m); err != nil {
		return nil, err
	}
	return m, nil
}

func decodeExistingWebmailFilters(settings map[string]json.RawMessage) ([]WebmailFilter, error) {
	raw, ok := settings["webmailFilters"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var out []WebmailFilter
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}
