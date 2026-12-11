package ruleconv

import (
	"errors"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Warning severity levels returned alongside converted rules or Sieve scripts.
const (
	SeverityInfo        = "info"
	SeverityWarning     = "warning"
	SeverityUnsupported = "unsupported"
)

// Rule conversion modes for applying generated rules to the Inbox store.
const (
	ApplyModeReplace = "replace"
	ApplyModeAppend  = "append"
)

// ErrStrictConversion indicates conversion failed because Strict mode rejected
// one or more warning or unsupported constructs.
var ErrStrictConversion = errors.New("ruleconv: conversion aborted in strict mode due to unsupported or lossy constructs")

// ErrNoSourceScript indicates neither an inline script nor a stored Sieve script existed.
var ErrNoSourceScript = errors.New("ruleconv: no source sieve script found")

// Warning describes one non-trivial mapping, limitation, or unsupported item.
type Warning struct {
	Code      string `json:"code"`
	Severity  string `json:"severity"`
	Line      int    `json:"line,omitempty"`
	RuleName  string `json:"ruleName,omitempty"`
	Construct string `json:"construct,omitempty"`
	Message   string `json:"message"`
}

// HasBlockingWarnings reports whether any warning has warning or unsupported severity.
func HasBlockingWarnings(warnings []Warning) bool {
	for _, w := range warnings {
		if w.Severity == SeverityUnsupported || w.Severity == SeverityWarning {
			return true
		}
	}
	return false
}

// FolderResolver maps between objectstore folder IDs, hierarchy paths, and SPECIAL-USE tags.
type FolderResolver struct {
	ByID      map[int64]string
	ByPath    map[string]int64
	BySpecial map[string]int64
}

// NewFolderResolver builds a bidirectional lookup index from folder path metadata.
func NewFolderResolver(folders []objectstore.FolderPathInfo) FolderResolver {
	res := FolderResolver{
		ByID:      make(map[int64]string, len(folders)+6),
		ByPath:    make(map[string]int64, len(folders)+6),
		BySpecial: make(map[string]int64, 8),
	}
	for _, f := range folders {
		res.ByID[f.ID] = f.Path
		res.ByPath[strings.ToLower(f.Path)] = f.ID
		if f.SpecialUse != "" {
			res.BySpecial[strings.ToLower(f.SpecialUse)] = f.ID
		}
	}
	seedBuiltinFolderFallbacks(&res)
	return res
}

// NewFolderResolverFromStore loads all mailbox folder paths from st.
func NewFolderResolverFromStore(st *objectstore.Store) (FolderResolver, error) {
	paths, err := st.FolderPaths()
	if err != nil {
		return FolderResolver{}, err
	}
	return NewFolderResolver(paths), nil
}

func seedBuiltinFolderFallbacks(res *FolderResolver) {
	defaults := []struct {
		id      int64
		path    string
		special string
		aliases []string
	}{
		{int64(mapi.PrivateFIDInbox), "INBOX", "", []string{"inbox"}},
		{int64(mapi.PrivateFIDSentItems), "Sent Items", `\Sent`, []string{"sent", "sent items"}},
		{int64(mapi.PrivateFIDDeletedItems), "Deleted Items", `\Trash`, []string{"trash", "deleted items"}},
		{int64(mapi.PrivateFIDDraft), "Drafts", `\Drafts`, []string{"drafts", "draft"}},
		{int64(mapi.PrivateFIDJunk), "Junk Email", `\Junk`, []string{"junk", "spam", "junk email", "junk e-mail"}},
		{int64(mapi.PrivateFIDArchive), "Archive", `\Archive`, []string{"archive"}},
		{int64(mapi.PrivateFIDSnoozed), "Snoozed", `\Snoozed`, []string{"snoozed"}},
	}
	for _, d := range defaults {
		if _, ok := res.ByID[d.id]; !ok {
			res.ByID[d.id] = d.path
		}
		for _, al := range d.aliases {
			if _, ok := res.ByPath[al]; !ok {
				res.ByPath[al] = d.id
			}
		}
		if d.special != "" {
			low := strings.ToLower(d.special)
			if _, ok := res.BySpecial[low]; !ok {
				res.BySpecial[low] = d.id
			}
		}
	}
}

// TemplateContent holds subject and plain body text read from a MAPI reply template.
type TemplateContent struct {
	Subject string
	Body    string
}

// RulesToSieveOptions configures Exchange Inbox Rules -> Sieve conversion.
type RulesToSieveOptions struct {
	Folders         FolderResolver
	KeywordsTag     mapi.PropTag
	HasKeywordsTag  bool
	FlagReqTag      mapi.PropTag
	HasFlagReqTag   bool
	OwnerAddrs      []string
	IncludeDisabled bool
	Strict          bool
	ReadTemplate    func(messageID int64) (TemplateContent, bool, error)
}

// RulesToSieveResult holds the generated Sieve script and diagnostics.
type RulesToSieveResult struct {
	Script       string    `json:"script"`
	Requires     []string  `json:"requires"`
	RuleCount    int       `json:"ruleCount"`
	SkippedCount int       `json:"skippedCount"`
	Warnings     []Warning `json:"warnings,omitempty"`
}

// SieveToRulesOptions configures Sieve -> Exchange Inbox Rules conversion.
type SieveToRulesOptions struct {
	Folders              FolderResolver
	KeywordsTag          mapi.PropTag
	HasKeywordsTag       bool
	CreateMissingFolders bool
	EnsureFolder         func(path string) (int64, error)
	RuleNamePrefix       string
	StartSequence        int32
	Strict               bool
}

// RuleSummary summarizes one converted objectstore.Rule without binary blobs.
type RuleSummary struct {
	Name          string   `json:"name"`
	Sequence      int32    `json:"sequence"`
	Enabled       bool     `json:"enabled"`
	StopAfter     bool     `json:"stopAfter"`
	Actions       []string `json:"actions"`
	EWSCompatible bool     `json:"ewsCompatible"`
}

// WebmailFilterCond mirrors webmailapi's filter condition JSON contract.
type WebmailFilterCond struct {
	Field      string `json:"field"`
	Operator   string `json:"operator"`
	Value      string `json:"value"`
	HeaderName string `json:"headerName,omitempty"`
}

// WebmailFilterAction mirrors webmailapi's filter action JSON contract.
type WebmailFilterAction struct {
	Type      string `json:"type"`
	Target    string `json:"target,omitempty"`
	ForwardTo string `json:"forwardTo,omitempty"`
	Message   string `json:"message,omitempty"`
}

// WebmailFilter mirrors webmailapi's PrWebmailSettings webmailFilters entry.
type WebmailFilter struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Enabled    bool                  `json:"enabled"`
	MatchAll   bool                  `json:"matchAll"`
	Conditions []WebmailFilterCond   `json:"conditions"`
	Exceptions []WebmailFilterCond   `json:"exceptions,omitempty"`
	Actions    []WebmailFilterAction `json:"actions"`
	Priority   int                   `json:"priority"`
}

// SieveToRulesResult holds converted Exchange rules, Webmail filter projections, and warnings.
type SieveToRulesResult struct {
	Rules          []objectstore.Rule `json:"-"`
	Summaries      []RuleSummary      `json:"rules"`
	WebmailFilters []WebmailFilter    `json:"filters,omitempty"`
	RuleCount      int                `json:"ruleCount"`
	Warnings       []Warning          `json:"warnings,omitempty"`
}

// MailboxRulesToSieveReq configures a mailbox-level Rules -> Sieve conversion.
type MailboxRulesToSieveReq struct {
	ScriptName      string   `json:"scriptName,omitempty"`
	DryRun          bool     `json:"dryRun"`
	Activate        bool     `json:"activate"`
	IncludeDisabled bool     `json:"includeDisabled"`
	Strict          bool     `json:"strict"`
	OwnerAddrs      []string `json:"ownerAddrs,omitempty"`
	MaxScripts      int      `json:"maxScripts,omitempty"`
	MaxScriptBytes  int64    `json:"maxScriptBytes,omitempty"`
}

// MailboxRulesToSieveResp returns conversion output and persistence status.
type MailboxRulesToSieveResp struct {
	Script       string    `json:"script"`
	Requires     []string  `json:"requires"`
	ScriptName   string    `json:"scriptName"`
	RuleCount    int       `json:"ruleCount"`
	SkippedCount int       `json:"skippedCount"`
	Applied      bool      `json:"applied"`
	Activated    bool      `json:"activated"`
	Warnings     []Warning `json:"warnings,omitempty"`
}

// MailboxSieveToRulesReq configures a mailbox-level Sieve -> Rules conversion.
type MailboxSieveToRulesReq struct {
	Script               string `json:"script,omitempty"`
	ScriptName           string `json:"scriptName,omitempty"`
	Mode                 string `json:"mode,omitempty"` // "replace" or "append"
	DryRun               bool   `json:"dryRun"`
	Strict               bool   `json:"strict"`
	CreateMissingFolders bool   `json:"createMissingFolders"`
	SyncWebmailFilters   bool   `json:"syncWebmailFilters"`
	RuleNamePrefix       string `json:"ruleNamePrefix,omitempty"`
}

// MailboxSieveToRulesResp returns converted Inbox Rules summary and persistence status.
type MailboxSieveToRulesResp struct {
	SourceScript  string        `json:"sourceScript,omitempty"`
	Mode          string        `json:"mode"`
	Rules         []RuleSummary `json:"rules"`
	RuleCount     int           `json:"ruleCount"`
	Applied       bool          `json:"applied"`
	WebmailSynced bool          `json:"webmailSynced"`
	Warnings      []Warning     `json:"warnings,omitempty"`
}
