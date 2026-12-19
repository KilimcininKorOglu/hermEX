package ruleconv

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

type sieveConvCtx struct {
	opts     SieveToRulesOptions
	warnings []Warning
}

func (c *sieveConvCtx) addWarn(code, severity string, line int, ruleName, construct, msg string) {
	c.warnings = append(c.warnings, Warning{
		Code:      code,
		Severity:  severity,
		Line:      line,
		RuleName:  ruleName,
		Construct: construct,
		Message:   msg,
	})
}

type sieveBranch struct {
	line     int
	cond     mapi.Restriction
	condOK   bool
	commands []sieve.Command
}

// SieveToRules translates a valid RFC 5228 Sieve script into Exchange Inbox Rules
// (objectstore.Rule), Webmail filter projections, and explicit diagnostics.
func SieveToRules(src string, opts SieveToRulesOptions) (SieveToRulesResult, error) {
	sc, err := sieve.Parse(src)
	if err != nil {
		return SieveToRulesResult{}, err
	}
	ctx := &sieveConvCtx{opts: opts}
	branches := ctx.flattenCommands(sc.Commands, nil)
	res := ctx.buildRulesFromBranches(branches)
	res.Warnings = ctx.warnings
	if opts.Strict && HasBlockingWarnings(ctx.warnings) {
		return res, ErrStrictConversion
	}
	return res, nil
}

func (c *sieveConvCtx) buildRulesFromBranches(branches []sieveBranch) SieveToRulesResult {
	prefix := strings.TrimSpace(c.opts.RuleNamePrefix)
	if prefix == "" {
		prefix = "Sieve Rule"
	}
	seq := c.opts.StartSequence
	if seq <= 0 {
		seq = 1
	}
	var out SieveToRulesResult
	for i, br := range branches {
		name := fmt.Sprintf("%s %d", prefix, i+1)
		rule, summary, wf, ok := c.compileBranch(name, seq, br)
		if !ok {
			continue
		}
		out.Rules = append(out.Rules, rule)
		out.Summaries = append(out.Summaries, summary)
		if wf != nil {
			out.WebmailFilters = append(out.WebmailFilters, *wf)
		}
		seq++
	}
	out.RuleCount = len(out.Rules)
	return out
}

func (c *sieveConvCtx) flattenCommands(cmds []sieve.Command, parentCond *mapi.Restriction) []sieveBranch {
	var branches []sieveBranch
	var prevConds []mapi.Restriction
	var uncond []sieve.Command
	flushUncond := func(line int) {
		if len(uncond) == 0 {
			return
		}
		cond := matchAllOrParent(parentCond)
		branches = append(branches, sieveBranch{line: line, cond: cond, condOK: true, commands: uncond})
		uncond = nil
	}
	for _, cmd := range cmds {
		if cmd.Name == "require" {
			continue
		}
		if cmd.Name == "if" || cmd.Name == "elsif" || cmd.Name == "else" {
			flushUncond(cmd.Line)
			sub := c.flattenBranchCmd(cmd, parentCond, &prevConds)
			branches = append(branches, sub...)
			continue
		}
		prevConds = nil
		uncond = append(uncond, cmd)
	}
	if len(uncond) > 0 {
		flushUncond(uncond[0].Line)
	}
	return branches
}

func matchAllOrParent(parentCond *mapi.Restriction) mapi.Restriction {
	if parentCond != nil {
		return *parentCond
	}
	return mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{}}
}

func (c *sieveConvCtx) flattenBranchCmd(cmd sieve.Command, parentCond *mapi.Restriction, prevConds *[]mapi.Restriction) []sieveBranch {
	if cmd.Name == "if" {
		*prevConds = nil
	}
	branchCond, ok := c.resolveBranchCondition(cmd, *prevConds)
	if !ok {
		c.drainUnsupportedBranch(cmd)
		return nil
	}
	if cmd.Test != nil {
		// Compile once to track the branch condition even if inner blocks recurse.
		if rawCond, rawOK := c.compileTest("Branch", *cmd.Test); rawOK {
			*prevConds = append(*prevConds, rawCond)
		}
	}
	effective := combineParentCond(parentCond, branchCond)
	return c.flattenCommands(cmd.Block, &effective)
}

func (c *sieveConvCtx) drainUnsupportedBranch(cmd sieve.Command) {
	// Evaluate actions only to surface all unsupported action warnings with line numbers.
	c.compileBlockActions("Skipped Branch", cmd.Block)
}

func (c *sieveConvCtx) resolveBranchCondition(cmd sieve.Command, prevConds []mapi.Restriction) (mapi.Restriction, bool) {
	if cmd.Name == "else" {
		return negatePriorBranches(prevConds), true
	}
	if cmd.Test == nil {
		return mapi.Restriction{}, false
	}
	compiled, ok := c.compileTest("Condition", *cmd.Test)
	if !ok {
		return mapi.Restriction{}, false
	}
	if cmd.Name == "elsif" && len(prevConds) > 0 {
		neg := negatePriorBranches(prevConds)
		return objectstore.RuleAll(neg, compiled), true
	}
	return compiled, true
}

func negatePriorBranches(prevConds []mapi.Restriction) mapi.Restriction {
	if len(prevConds) == 0 {
		return mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{}}
	}
	if len(prevConds) == 1 {
		return objectstore.RuleNot(prevConds[0])
	}
	return objectstore.RuleNot(objectstore.RuleAny(prevConds...))
}

func combineParentCond(parent *mapi.Restriction, child mapi.Restriction) mapi.Restriction {
	if parent == nil {
		return child
	}
	if isMatchAllRes(*parent) {
		return child
	}
	if isMatchAllRes(child) {
		return *parent
	}
	return objectstore.RuleAll(*parent, child)
}

func isMatchAllRes(r mapi.Restriction) bool {
	if r.Type != mapi.ResAnd {
		return false
	}
	kids, ok := r.Value.([]mapi.Restriction)
	return ok && len(kids) == 0
}

type blockActionPlan struct {
	blocks     []mapi.ActionBlock
	names      []string
	stopAfter  bool
	hasNonCopy bool
	hasKeep    bool
	redirects  int
	ewsCompat  bool
}

func (c *sieveConvCtx) compileBranch(name string, seq int32, br sieveBranch) (objectstore.Rule, RuleSummary, *WebmailFilter, bool) {
	if !br.condOK {
		return objectstore.Rule{}, RuleSummary{}, nil, false
	}
	plan := c.compileBlockActions(name, br.commands)
	if len(plan.blocks) == 0 && !plan.stopAfter && !plan.hasKeep {
		c.addWarn("empty_converted_rule", SeverityWarning, br.line, name, "rule", "Branch yielded no translatable Exchange rule actions and was skipped.")
		return objectstore.Rule{}, RuleSummary{}, nil, false
	}
	if len(plan.blocks) == 0 {
		plan.blocks = append(plan.blocks, objectstore.RuleNoopAction())
	}
	state := uint32(mapi.RuleStateEnabled)
	if plan.stopAfter {
		state |= mapi.RuleStateExitLevel
	}
	rule := objectstore.Rule{
		FolderID:  int64(mapi.PrivateFIDInbox),
		Name:      name,
		Sequence:  seq,
		State:     state,
		Condition: br.cond,
		Actions:   mapi.RuleActions{Blocks: plan.blocks},
	}
	ewsOK := plan.ewsCompat && restrictionEWSCompatible(br.cond)
	summary := RuleSummary{
		Name:          name,
		Sequence:      seq,
		Enabled:       true,
		StopAfter:     plan.stopAfter,
		Actions:       plan.names,
		EWSCompatible: ewsOK,
	}
	wf := buildWebmailFilter(name, int(seq-1), br.cond, plan.blocks, plan.stopAfter)
	return rule, summary, wf, true
}

func (c *sieveConvCtx) compileBlockActions(ruleName string, cmds []sieve.Command) blockActionPlan {
	plan := blockActionPlan{ewsCompat: true}
	var bareRedirectIdxs []int
	for _, cmd := range cmds {
		c.compileOneCommand(ruleName, cmd, &plan, &bareRedirectIdxs)
	}
	if len(bareRedirectIdxs) > 0 && !plan.hasNonCopy && !plan.hasKeep {
		plan.blocks = append(plan.blocks, objectstore.RulePermanentDeleteAction())
		plan.names = append(plan.names, "PermanentDelete")
		c.addWarn("bare_redirect_cancels_keep", SeverityInfo, cmds[bareRedirectIdxs[0]].Line, ruleName, "redirect", "Sieve redirect without :copy cancels implicit keep; added PermanentDelete after redirect to preserve behavior.")
	}
	return plan
}

func (c *sieveConvCtx) compileOneCommand(ruleName string, cmd sieve.Command, plan *blockActionPlan, bareRedirIdxs *[]int) {
	if argsContainVar(cmd.Args) {
		c.addWarn("variable_interpolation_unsupported", SeverityUnsupported, cmd.Line, ruleName, cmd.Name, "Sieve variable expansion (${...}) is not supported in Inbox Rules.")
		return
	}
	switch cmd.Name {
	case "fileinto":
		c.compileFileInto(ruleName, cmd, plan)
	case "discard":
		plan.blocks = append(plan.blocks, objectstore.RulePermanentDeleteAction())
		plan.names = append(plan.names, "PermanentDelete")
		plan.hasNonCopy = true
	case "redirect":
		c.compileRedirect(ruleName, cmd, plan, bareRedirIdxs)
	case "reject", "ereject":
		c.compileReject(ruleName, cmd, plan)
	case "vacation":
		c.compileVacation(ruleName, cmd, plan)
	case "addflag", "setflag":
		c.compileFlagCmd(ruleName, cmd, plan)
	case "keep":
		plan.hasKeep = true
		c.applyExplicitKeepFlags(ruleName, cmd, plan)
	case "stop":
		plan.stopAfter = true
		plan.names = append(plan.names, "StopProcessing")
	default:
		c.addWarn("sieve_action_unsupported", SeverityUnsupported, cmd.Line, ruleName, cmd.Name, fmt.Sprintf("Sieve action %q cannot be represented in Exchange Inbox Rules.", cmd.Name))
	}
}

func argsContainVar(args []sieve.Arg) bool {
	for _, a := range args {
		if !a.IsConst && (a.Kind == sieve.ArgString || a.Kind == sieve.ArgStringList) {
			return true
		}
	}
	return false
}

type parsedFileInto struct {
	isCopy     bool
	create     bool
	specialUse string
	flags      []string
	mailbox    string
}

func parseFileIntoArgs(args []sieve.Arg) parsedFileInto {
	var res parsedFileInto
	i := 0
	for i < len(args) && args[i].Kind == sieve.ArgTag {
		tag := args[i].Text
		switch tag {
		case "copy":
			res.isCopy = true
			i++
		case "create":
			res.create = true
			i++
		case "flags":
			res.flags = argStringVals(args[i+1])
			i += 2
		case "specialuse":
			res.specialUse = args[i+1].Text
			i += 2
		default:
			i++
		}
	}
	if i < len(args) {
		res.mailbox = args[i].Text
	}
	return res
}

func (c *sieveConvCtx) compileFileInto(ruleName string, cmd sieve.Command, plan *blockActionPlan) {
	fi := parseFileIntoArgs(cmd.Args)
	fid, ok := c.resolveTargetFolder(ruleName, cmd.Line, fi)
	if !ok {
		return
	}
	for _, flg := range fi.flags {
		c.applySingleIMAPFlag(ruleName, cmd.Line, flg, plan)
	}
	if fi.isCopy {
		plan.blocks = append(plan.blocks, objectstore.RuleCopyAction(fid))
		plan.names = append(plan.names, "Copy:"+fi.mailbox)
		return
	}
	plan.blocks = append(plan.blocks, objectstore.RuleMoveAction(fid))
	plan.names = append(plan.names, "Move:"+fi.mailbox)
	plan.hasNonCopy = true
}

func (c *sieveConvCtx) resolveTargetFolder(ruleName string, line int, fi parsedFileInto) (int64, bool) {
	if fi.specialUse != "" {
		if fid, ok := c.opts.Folders.BySpecial[strings.ToLower(strings.TrimSpace(fi.specialUse))]; ok {
			return fid, true
		}
	}
	low := strings.ToLower(strings.TrimSpace(fi.mailbox))
	if fid, ok := c.opts.Folders.ByPath[low]; ok {
		return fid, true
	}
	if (fi.create || c.opts.CreateMissingFolders) && c.opts.EnsureFolder != nil {
		fid, err := c.opts.EnsureFolder(fi.mailbox)
		if err == nil {
			c.opts.Folders.ByPath[low] = fid
			c.opts.Folders.ByID[fid] = fi.mailbox
			return fid, true
		}
	}
	c.addWarn("target_folder_missing", SeverityUnsupported, line, ruleName, "fileinto "+fi.mailbox, fmt.Sprintf("Target folder %q does not exist in the mailbox.", fi.mailbox))
	return 0, false
}

func (c *sieveConvCtx) compileRedirect(ruleName string, cmd sieve.Command, plan *blockActionPlan, bareIdxs *[]int) {
	isCopy := len(cmd.Args) == 2 && cmd.Args[0].Kind == sieve.ArgTag && cmd.Args[0].Text == "copy"
	addr := strings.TrimSpace(cmd.Args[len(cmd.Args)-1].Text)
	if addr == "" {
		return
	}
	recips := []mapi.RecipientBlock{{PropVals: []mapi.TaggedPropVal{{Tag: mapi.PrSmtpAddress, Value: addr}}}}
	plan.blocks = append(plan.blocks, objectstore.RuleForwardWithFlavorAction(mapi.ForwardFlavorRedirect, recips))
	plan.names = append(plan.names, "Redirect:"+addr)
	plan.redirects++
	if !isCopy {
		*bareIdxs = append(*bareIdxs, plan.redirects-1)
	}
}

func (c *sieveConvCtx) compileReject(ruleName string, cmd sieve.Command, plan *blockActionPlan) {
	reason := strings.TrimSpace(cmd.Args[0].Text)
	plan.blocks = append(plan.blocks, objectstore.RuleRejectAction(reason))
	plan.names = append(plan.names, "Reject")
	plan.hasNonCopy = true
	plan.ewsCompat = false
	c.addWarn("reject_ews_notsupported", SeverityWarning, cmd.Line, ruleName, cmd.Name, "hermEX enforces Reject via OpDeferAction at SMTP delivery, but EWS GetInboxRules reports IsNotSupported=true.")
}

func (c *sieveConvCtx) compileVacation(ruleName string, cmd sieve.Command, plan *blockActionPlan) {
	args := cmd.Args
	i := 0
	var extraTags []string
	for i < len(args) && args[i].Kind == sieve.ArgTag {
		tag := args[i].Text
		extraTags = append(extraTags, ":"+tag)
		if tag == "mime" {
			i++
		} else {
			i += 2
		}
	}
	reason := ""
	if i < len(args) {
		reason = args[i].Text
	}
	plan.blocks = append(plan.blocks, objectstore.RuleVacationAction(reason))
	plan.names = append(plan.names, "Vacation")
	plan.ewsCompat = false
	msg := "Exchange Inbox Rules evaluate Vacation via hermEX OpDeferAction (EWS reports IsNotSupported=true)."
	if len(extraTags) > 0 {
		msg = fmt.Sprintf("Vacation tags (%s) collapse to per-rule auto-reply history; EWS reports IsNotSupported=true.", strings.Join(extraTags, ", "))
	}
	c.addWarn("vacation_ews_notsupported", SeverityWarning, cmd.Line, ruleName, "vacation", msg)
}

func (c *sieveConvCtx) compileFlagCmd(ruleName string, cmd sieve.Command, plan *blockActionPlan) {
	if cmd.Name == "setflag" {
		c.addWarn("setflag_additive", SeverityWarning, cmd.Line, ruleName, "setflag", "Translated setflag additively; Exchange rules cannot overwrite existing non-rule IMAP flags.")
	}
	flagArg := cmd.Args[0]
	if len(cmd.Args) == 2 {
		c.addWarn("flag_var_unsupported", SeverityUnsupported, cmd.Line, ruleName, cmd.Name, "Variable-scoped imap4flags storage is not supported in Exchange Inbox Rules.")
		return
	}
	for _, raw := range argStringVals(flagArg) {
		for token := range strings.FieldsSeq(raw) {
			c.applySingleIMAPFlag(ruleName, cmd.Line, token, plan)
		}
	}
}

func (c *sieveConvCtx) applyExplicitKeepFlags(ruleName string, cmd sieve.Command, plan *blockActionPlan) {
	for i := 0; i+1 < len(cmd.Args); i++ {
		if cmd.Args[i].Kind == sieve.ArgTag && cmd.Args[i].Text == "flags" {
			for _, raw := range argStringVals(cmd.Args[i+1]) {
				for flg := range strings.FieldsSeq(raw) {
					c.applySingleIMAPFlag(ruleName, cmd.Line, flg, plan)
				}
			}
		}
	}
}

func (c *sieveConvCtx) applySingleIMAPFlag(ruleName string, line int, flg string, plan *blockActionPlan) {
	switch strings.ToLower(strings.TrimSpace(flg)) {
	case `\seen`:
		plan.blocks = append(plan.blocks, objectstore.RuleMarkReadAction())
		plan.names = append(plan.names, "MarkAsRead")
	case `\flagged`:
		plan.blocks = append(plan.blocks, objectstore.RuleSetPropAction(mapi.PrFlagStatus, int32(2)))
		plan.names = append(plan.names, "Flag")
		plan.ewsCompat = false
	default:
		c.addWarn("imap_flag_unsupported", SeverityUnsupported, line, ruleName, flg, fmt.Sprintf("IMAP flag %q cannot be applied via Exchange Inbox Rules.", flg))
	}
}

func (c *sieveConvCtx) compileTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	if argsContainVar(t.Args) {
		c.addWarn("variable_interpolation_unsupported", SeverityUnsupported, t.Line, ruleName, t.Name, "Sieve variable expansion (${...}) inside test arguments is not supported in Exchange rules.")
		return mapi.Restriction{}, false
	}
	switch t.Name {
	case "true":
		return mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{}}, true
	case "false":
		c.addWarn("false_condition", SeverityWarning, t.Line, ruleName, "false", "Literal false test never matches and was omitted from rule evaluation.")
		return mapi.Restriction{}, false
	case "not":
		if t.Child == nil {
			return mapi.Restriction{}, false
		}
		sub, ok := c.compileTest(ruleName, *t.Child)
		if !ok {
			return mapi.Restriction{}, false
		}
		return objectstore.RuleNot(sub), true
	case "allof":
		return c.compileTestList(ruleName, t.List, true)
	case "anyof":
		return c.compileTestList(ruleName, t.List, false)
	default:
		return c.compileLeafTest(ruleName, t)
	}
}

func (c *sieveConvCtx) compileTestList(ruleName string, list []sieve.Test, isAll bool) (mapi.Restriction, bool) {
	parts := make([]mapi.Restriction, 0, len(list))
	for _, item := range list {
		sub, ok := c.compileTest(ruleName, item)
		if !ok {
			if isAll {
				return mapi.Restriction{}, false
			}
			continue
		}
		parts = append(parts, sub)
	}
	if len(parts) == 0 {
		return mapi.Restriction{}, false
	}
	if len(parts) == 1 {
		return parts[0], true
	}
	if isAll {
		return objectstore.RuleAll(parts...), true
	}
	return objectstore.RuleAny(parts...), true
}

func (c *sieveConvCtx) compileLeafTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	switch t.Name {
	case "header":
		return c.compileHeaderTest(ruleName, t)
	case "address":
		return c.compileAddressTest(ruleName, t)
	case "body":
		return c.compileBodyTest(ruleName, t)
	case "size":
		return compileSizeTest(t)
	case "date", "currentdate":
		return c.compileDateTest(ruleName, t)
	case "exists":
		return c.compileExistsTest(ruleName, t)
	default:
		c.addWarn("sieve_test_unsupported", SeverityUnsupported, t.Line, ruleName, t.Name, fmt.Sprintf("Sieve test %q cannot be represented in Exchange Inbox Rules.", t.Name))
		return mapi.Restriction{}, false
	}
}

type testTags struct {
	matchType   string
	comparator  string
	addrPart    string
	relOp       string
	unsupported string
}

func scanTestMatchTags(args []sieve.Arg) (int, testTags) {
	st := testTags{matchType: "is", comparator: "i;ascii-casemap", addrPart: "all"}
	i := 0
	for i < len(args) && args[i].Kind == sieve.ArgTag {
		tag := args[i].Text
		step, bad := applyScannedTestTag(&st, args, i, tag)
		if bad != "" && st.unsupported == "" {
			st.unsupported = bad
		}
		i += step
	}
	return i, st
}

var simpleMatchTags = map[string]bool{"is": true, "contains": true, "matches": true, "regex": true}
var supportedAddrParts = map[string]bool{"all": true, "localpart": true, "domain": true}

func applyScannedTestTag(st *testTags, args []sieve.Arg, i int, tag string) (int, string) {
	if simpleMatchTags[tag] {
		st.matchType = tag
		return 1, ""
	}
	if supportedAddrParts[tag] {
		st.addrPart = tag
		return 1, ""
	}
	if tag == "user" || tag == "detail" {
		st.addrPart = tag
		return 1, ":" + tag
	}
	if tag == "last" {
		return 1, ":last"
	}
	return applyTwoArgTestTag(st, args, i, tag)
}

func applyTwoArgTestTag(st *testTags, args []sieve.Arg, i int, tag string) (int, string) {
	switch tag {
	case "comparator":
		st.comparator = strings.ToLower(args[i+1].Text)
		if st.comparator == "i;octet" || st.comparator == "i;ascii-numeric" {
			return 2, ":comparator " + st.comparator
		}
		return 2, ""
	case "value", "count":
		st.matchType = tag
		st.relOp = strings.ToLower(args[i+1].Text)
		if tag == "count" {
			return 2, ":count"
		}
		return 2, ""
	case "index":
		return 2, ":index"
	default:
		return 1, ""
	}
}

func (c *sieveConvCtx) compileHeaderTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	i, tags := scanTestMatchTags(t.Args)
	if tags.unsupported != "" {
		c.addWarn("sieve_tag_unsupported", SeverityUnsupported, t.Line, ruleName, tags.unsupported, fmt.Sprintf("Sieve option %s cannot be faithfully represented in Exchange rules.", tags.unsupported))
		return mapi.Restriction{}, false
	}
	if i+2 != len(t.Args) {
		return mapi.Restriction{}, false
	}
	headers := argStringVals(t.Args[i])
	keys := argStringVals(t.Args[i+1])
	return c.buildHeaderRestrictions(ruleName, t.Line, headers, keys, tags)
}

func (c *sieveConvCtx) buildHeaderRestrictions(ruleName string, line int, headers, keys []string, tags testTags) (mapi.Restriction, bool) {
	var parts []mapi.Restriction
	for _, h := range headers {
		for _, k := range keys {
			if r, ok := c.singleHeaderRestriction(ruleName, line, h, k, tags); ok {
				parts = append(parts, r)
			}
		}
	}
	return combineAnyRestrictions(parts)
}

func (c *sieveConvCtx) singleHeaderRestriction(ruleName string, line int, header, key string, tags testTags) (mapi.Restriction, bool) {
	low := strings.ToLower(strings.TrimSpace(header))
	if low == "importance" && tags.matchType == "is" {
		return importanceRestrictionFromText(key)
	}
	if low == "sensitivity" && tags.matchType == "is" {
		return sensitivityRestrictionFromText(key)
	}
	tag, ok := headerPropTag(low)
	if !ok {
		tag = mapi.PrTransportMessageHeaders
		if tags.matchType == "contains" || tags.matchType == "is" {
			return objectstore.RuleHeaderContains(header + ": " + key), true
		}
	}
	return c.textMatchRestriction(ruleName, line, tag, key, tags.matchType, low == "from")
}

func headerPropTag(low string) (mapi.PropTag, bool) {
	switch low {
	case "subject":
		return mapi.PrSubject, true
	case "from":
		return mapi.PrSenderSmtpAddress, true
	case "to":
		return mapi.PrDisplayTo, true
	case "cc":
		return mapi.PrDisplayCc, true
	default:
		return 0, false
	}
}

func (c *sieveConvCtx) textMatchRestriction(ruleName string, line int, tag mapi.PropTag, val, matchType string, isFrom bool) (mapi.Restriction, bool) {
	switch matchType {
	case "contains":
		return contentWithFuzzy(tag, 0x00010001, val), true
	case "is":
		if isFrom {
			return objectstore.RuleSenderAddress(val), true
		}
		if tag == mapi.PrSubject {
			c.addWarn("subject_is_ews_contains", SeverityInfo, line, ruleName, `header :is "Subject"`, "Translated exact Subject match (EWS GetInboxRules projects exact Subject matches as ContainsSubjectStrings).")
		}
		return contentWithFuzzy(tag, 0x00010000, val), true
	case "matches":
		c.addWarn("matches_regex_ews_notsupported", SeverityWarning, line, ruleName, ":matches", "Sieve :matches glob was compiled to MAPI RelopRE (evaluated by hermEX delivery; EWS marks IsNotSupported=true).")
		return regexPropRestriction(tag, globToRegex(val)), true
	case "regex":
		c.addWarn("regex_ews_notsupported", SeverityWarning, line, ruleName, ":regex", "Sieve :regex was compiled to MAPI RelopRE (evaluated by hermEX delivery; EWS marks IsNotSupported=true).")
		return regexPropRestriction(tag, "(?i:"+val+")"), true
	default:
		return mapi.Restriction{}, false
	}
}

func (c *sieveConvCtx) compileAddressTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	i, tags := scanTestMatchTags(t.Args)
	if tags.unsupported != "" {
		c.addWarn("address_part_unsupported", SeverityUnsupported, t.Line, ruleName, tags.unsupported, fmt.Sprintf("Sieve address option %s is not supported in Exchange rules.", tags.unsupported))
		return mapi.Restriction{}, false
	}
	if i+2 != len(t.Args) {
		return mapi.Restriction{}, false
	}
	fields := argStringVals(t.Args[i])
	keys := argStringVals(t.Args[i+1])
	var parts []mapi.Restriction
	for _, f := range fields {
		for _, k := range keys {
			if r, ok := c.singleAddressRestriction(ruleName, t.Line, f, k, tags); ok {
				parts = append(parts, r)
			}
		}
	}
	return combineAnyRestrictions(parts)
}

func (c *sieveConvCtx) singleAddressRestriction(ruleName string, line int, field, key string, tags testTags) (mapi.Restriction, bool) {
	tag, isToOrCc, ok := addressFieldPropTag(field)
	if !ok {
		c.addWarn("address_field_unsupported", SeverityUnsupported, line, ruleName, field, fmt.Sprintf("Address field %q has no Exchange Inbox Rule target.", field))
		return mapi.Restriction{}, false
	}
	switch tags.addrPart {
	case "domain":
		return contentWithFuzzy(tag, 0x00010001, "@"+strings.TrimPrefix(key, "@")), true
	case "localpart":
		c.addWarn("localpart_regex_approx", SeverityWarning, line, ruleName, ":localpart", "Sieve :localpart address match compiled to MAPI RelopRE regex.")
		return regexPropRestriction(tag, `(?i)(?:^|<)`+regexp.QuoteMeta(key)+`@`), true
	default:
		if isToOrCc && tags.matchType == "is" {
			return objectstore.RuleRecipientAddress(key), true
		}
		return c.textMatchRestriction(ruleName, line, tag, key, tags.matchType, tag == mapi.PrSenderSmtpAddress)
	}
}

func addressFieldPropTag(field string) (mapi.PropTag, bool, bool) {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "from":
		return mapi.PrSenderSmtpAddress, false, true
	case "to":
		return mapi.PrDisplayTo, true, true
	case "cc":
		return mapi.PrDisplayCc, true, true
	default:
		return 0, false, false
	}
}

func (c *sieveConvCtx) compileBodyTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	spec := testTags{matchType: "contains"}
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == sieve.ArgTag {
		tag := t.Args[i].Text
		if tag == "raw" || tag == "content" {
			c.addWarn("body_transform_unsupported", SeverityUnsupported, t.Line, ruleName, ":"+tag, fmt.Sprintf("Sieve body transform :%s is not supported in Exchange rules (use :text).", tag))
			return mapi.Restriction{}, false
		}
		if tag == "text" {
			i++
			continue
		}
		step, bad := applyScannedTestTag(&spec, t.Args, i, tag)
		if bad != "" {
			c.addWarn("sieve_tag_unsupported", SeverityUnsupported, t.Line, ruleName, bad, "Unsupported option in Sieve body test.")
			return mapi.Restriction{}, false
		}
		i += step
	}
	if i >= len(t.Args) {
		return mapi.Restriction{}, false
	}
	var parts []mapi.Restriction
	for _, k := range argStringVals(t.Args[i]) {
		if r, ok := c.textMatchRestriction(ruleName, t.Line, mapi.PrBody, k, spec.matchType, false); ok {
			parts = append(parts, r)
		}
	}
	return combineAnyRestrictions(parts)
}

func compileSizeTest(t sieve.Test) (mapi.Restriction, bool) {
	if len(t.Args) != 2 {
		return mapi.Restriction{}, false
	}
	n := int(t.Args[1].Num)
	if t.Args[0].Text == "over" {
		return objectstore.RuleSizeAtLeast(n + 1), true
	}
	limit := max(0, n-1)
	return objectstore.RuleSizeAtMost(limit), true
}

func (c *sieveConvCtx) compileDateTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	i, tags := scanTestMatchTags(t.Args)
	if tags.unsupported != "" || tags.matchType != "value" {
		c.addWarn("date_test_unsupported", SeverityUnsupported, t.Line, ruleName, t.Name, "Only :value date comparisons on date/iso8601 convert to Exchange WithinDateRange rules.")
		return mapi.Restriction{}, false
	}
	partIdx := i + 1
	if t.Name == "currentdate" {
		partIdx = i
	}
	if partIdx+1 >= len(t.Args) {
		return mapi.Restriction{}, false
	}
	part := strings.ToLower(t.Args[partIdx].Text)
	if part != "iso8601" && part != "date" {
		c.addWarn("date_part_unsupported", SeverityUnsupported, t.Line, ruleName, t.Name+":"+part, fmt.Sprintf("Sieve date part %q cannot map to Exchange WithinDateRange.", part))
		return mapi.Restriction{}, false
	}
	return c.compileDateComparisons(ruleName, t.Line, tags.relOp, argStringVals(t.Args[partIdx+1]))
}

func (c *sieveConvCtx) compileDateComparisons(ruleName string, line int, relOp string, keys []string) (mapi.Restriction, bool) {
	var parts []mapi.Restriction
	for _, k := range keys {
		tm, ok := parseSieveDateKey(k)
		if !ok {
			continue
		}
		switch relOp {
		case "ge", "gt":
			parts = append(parts, objectstore.RuleDateFrom(tm))
		case "le", "lt":
			parts = append(parts, objectstore.RuleDateTo(tm))
		default:
			c.addWarn("date_relop_unsupported", SeverityUnsupported, line, ruleName, relOp, "Unsupported date relational operator for Exchange rules.")
		}
	}
	return combineAnyRestrictions(parts)
}

func parseSieveDateKey(raw string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if tm, err := time.Parse(layout, strings.TrimSpace(raw)); err == nil {
			return tm.UTC(), true
		}
	}
	return time.Time{}, false
}

func (c *sieveConvCtx) compileExistsTest(ruleName string, t sieve.Test) (mapi.Restriction, bool) {
	names := argStringVals(t.Args[0])
	var parts []mapi.Restriction
	for _, name := range names {
		parts = append(parts, objectstore.RuleHeaderContains(name+":"))
	}
	c.addWarn("exists_via_header_contains", SeverityInfo, t.Line, ruleName, "exists", "Sieve exists test mapped to ContainsHeaderStrings on the header prefix.")
	if len(parts) == 1 {
		return parts[0], true
	}
	return objectstore.RuleAll(parts...), len(parts) > 0
}

func combineAnyRestrictions(parts []mapi.Restriction) (mapi.Restriction, bool) {
	switch len(parts) {
	case 0:
		return mapi.Restriction{}, false
	case 1:
		return parts[0], true
	default:
		return objectstore.RuleAny(parts...), true
	}
}

func importanceRestrictionFromText(v string) (mapi.Restriction, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "high":
		return objectstore.RuleImportanceIs(mapi.ImportanceHigh), true
	case "low":
		return objectstore.RuleImportanceIs(mapi.ImportanceLow), true
	case "normal":
		return objectstore.RuleImportanceIs(mapi.ImportanceNormal), true
	default:
		return mapi.Restriction{}, false
	}
}

func sensitivityRestrictionFromText(v string) (mapi.Restriction, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "personal":
		return objectstore.RuleSensitivityIs(mapi.SensitivityPersonal), true
	case "private":
		return objectstore.RuleSensitivityIs(mapi.SensitivityPrivate), true
	case "company-confidential", "confidential":
		return objectstore.RuleSensitivityIs(mapi.SensitivityConfidential), true
	case "normal", "none":
		return objectstore.RuleSensitivityIs(mapi.SensitivityNone), true
	default:
		return mapi.Restriction{}, false
	}
}

func contentWithFuzzy(tag mapi.PropTag, fuzzy uint32, val string) mapi.Restriction {
	return mapi.Restriction{
		Type: mapi.ResContent,
		Value: mapi.ContentRestriction{
			FuzzyLevel: fuzzy,
			PropTag:    tag,
			PropVal:    mapi.TaggedPropVal{Tag: tag, Value: val},
		},
	}
}

func regexPropRestriction(tag mapi.PropTag, pat string) mapi.Restriction {
	return mapi.Restriction{
		Type: mapi.ResProperty,
		Value: mapi.PropertyRestriction{
			Relop:   mapi.RelopRE,
			PropTag: tag,
			PropVal: mapi.TaggedPropVal{Tag: tag, Value: pat},
		},
	}
}

func globToRegex(glob string) string {
	var b []byte
	b = append(b, "(?is:^"...)
	esc := false
	for _, r := range glob {
		if esc {
			b = append(b, regexp.QuoteMeta(string(r))...)
			esc = false
			continue
		}
		if r == '\\' {
			esc = true
			continue
		}
		if r == '*' {
			b = append(b, '.', '*')
			continue
		}
		if r == '?' {
			b = append(b, '.')
			continue
		}
		b = append(b, regexp.QuoteMeta(string(r))...)
	}
	return string(append(b, '$', ')'))
}

func argStringVals(a sieve.Arg) []string {
	if a.Kind == sieve.ArgString {
		return []string{a.Text}
	}
	if a.Kind == sieve.ArgStringList {
		return a.List
	}
	return nil
}

func restrictionEWSCompatible(r mapi.Restriction) bool {
	switch r.Type {
	case mapi.ResAnd, mapi.ResOr:
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && allKidsEWSCompat(kids)
	case mapi.ResNot:
		inner, ok := r.Value.(mapi.Restriction)
		return ok && restrictionEWSCompatible(inner)
	case mapi.ResProperty:
		pr, ok := r.Value.(mapi.PropertyRestriction)
		return ok && pr.Relop != mapi.RelopRE
	case mapi.ResContent, mapi.ResNull:
		return true
	default:
		return false
	}
}

func allKidsEWSCompat(kids []mapi.Restriction) bool {
	for _, k := range kids {
		if !restrictionEWSCompatible(k) {
			return false
		}
	}
	return true
}
