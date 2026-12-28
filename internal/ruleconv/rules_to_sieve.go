package ruleconv

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

type ruleConvCtx struct {
	opts     RulesToSieveOptions
	requires map[string]bool
	warnings []Warning
}

func newRuleConvCtx(opts RulesToSieveOptions) *ruleConvCtx {
	return &ruleConvCtx{
		opts:     opts,
		requires: map[string]bool{},
	}
}

func (c *ruleConvCtx) addWarn(code, severity, ruleName, construct, msg string) {
	c.warnings = append(c.warnings, Warning{
		Code:      code,
		Severity:  severity,
		RuleName:  ruleName,
		Construct: construct,
		Message:   msg,
	})
}

// RulesToSieve converts Exchange Inbox Rules into a validated RFC 5228 Sieve script
// along with explicit warnings for unsupported or approximate constructs.
func RulesToSieve(rules []objectstore.Rule, opts RulesToSieveOptions) (RulesToSieveResult, error) {
	ctx := newRuleConvCtx(opts)
	sorted := sortRulesBySequence(rules)
	var body []byte
	var activeCount, skippedCount int
	for _, r := range sorted {
		next, included, skipped := ctx.appendConvertedRule(r, body)
		body = next
		if included {
			activeCount++
		}
		if skipped {
			skippedCount++
		}
	}
	script := assembleSieveScript(ctx.requires, string(body))
	if _, err := sieve.Parse(script); err != nil {
		return RulesToSieveResult{}, fmt.Errorf("ruleconv: generated invalid sieve script: %w", err)
	}
	reqs := orderedRequires(ctx.requires)
	if opts.Strict && HasBlockingWarnings(ctx.warnings) {
		return RulesToSieveResult{
			Script:       script,
			Requires:     reqs,
			RuleCount:    activeCount,
			SkippedCount: skippedCount,
			Warnings:     ctx.warnings,
		}, ErrStrictConversion
	}
	return RulesToSieveResult{
		Script:       script,
		Requires:     reqs,
		RuleCount:    activeCount,
		SkippedCount: skippedCount,
		Warnings:     ctx.warnings,
	}, nil
}

func sortRulesBySequence(rules []objectstore.Rule) []objectstore.Rule {
	out := make([]objectstore.Rule, len(rules))
	copy(out, rules)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Sequence != out[j].Sequence {
			return out[i].Sequence < out[j].Sequence
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (c *ruleConvCtx) appendConvertedRule(r objectstore.Rule, body []byte) (out []byte, included, skipped bool) {
	if !r.Enabled() {
		c.addWarn("disabled_rule_skipped", SeverityInfo, r.Name, "RuleStateEnabled=0", "Disabled Inbox Rule was skipped (pass includeDisabled to preserve as comments).")
		if c.opts.IncludeDisabled {
			body = fmt.Appendf(body, "# Disabled rule: %s\n", sanitizeComment(r.Name))
		}
		return body, false, true
	}
	if r.State&mapi.RuleStateError != 0 {
		c.addWarn("errored_rule_skipped", SeverityWarning, r.Name, "ST_ERROR", "Rule marked ST_ERROR is inactive in Exchange and was skipped.")
		return body, false, true
	}
	if r.State&mapi.RuleStateOnlyWhenOOF != 0 {
		c.addWarn("oof_only_rule_unsupported", SeverityUnsupported, r.Name, "ST_ONLY_WHEN_OOF", "Sieve has no dynamic OOF-state gate; ST_ONLY_WHEN_OOF cannot be enforced automatically.")
	}
	condExpr, condOK := c.renderCondition(r.Name, r.Condition)
	actLines := c.renderActions(r)
	if len(actLines) == 0 && !condOK {
		return body, false, true
	}
	return appendSieveRuleBlock(body, r.Name, condExpr, actLines), true, false
}

func appendSieveRuleBlock(body []byte, name, condExpr string, actLines []string) []byte {
	body = fmt.Appendf(body, "# Rule: %s\n", sanitizeComment(name))
	if condExpr == "" || condExpr == "true" {
		for _, ln := range actLines {
			body = append(body, ln...)
			body = append(body, '\n')
		}
		return append(body, '\n')
	}
	body = fmt.Appendf(body, "if %s {\n", condExpr)
	for _, ln := range actLines {
		body = append(body, ' ', ' ')
		body = append(body, ln...)
		body = append(body, '\n')
	}
	return append(body, "}\n\n"...)
}

func (c *ruleConvCtx) renderCondition(ruleName string, res mapi.Restriction) (string, bool) {
	if res.Type == mapi.ResNull {
		return "true", true
	}
	switch res.Type {
	case mapi.ResAnd:
		return c.renderLogicalKids(ruleName, res.Value, "allof", true)
	case mapi.ResOr:
		return c.renderLogicalKids(ruleName, res.Value, "anyof", false)
	case mapi.ResNot:
		inner, ok := res.Value.(mapi.Restriction)
		if !ok {
			return "", false
		}
		expr, ok := c.renderCondition(ruleName, inner)
		if !ok {
			return "", false
		}
		return "not " + expr, true
	default:
		return c.renderLeafRestriction(ruleName, res)
	}
}

func (c *ruleConvCtx) renderLogicalKids(ruleName string, raw any, joiner string, isAnd bool) (string, bool) {
	kids, ok := raw.([]mapi.Restriction)
	if !ok {
		return "", false
	}
	if len(kids) == 0 {
		if isAnd {
			return "true", true
		}
		return "false", true
	}
	parts := make([]string, 0, len(kids))
	for _, k := range kids {
		expr, ok := c.renderCondition(ruleName, k)
		if !ok {
			if !isAnd {
				continue
			}
			continue
		}
		parts = append(parts, expr)
	}
	if len(parts) == 0 {
		return "", false
	}
	if len(parts) == 1 {
		return parts[0], true
	}
	return fmt.Sprintf("%s (%s)", joiner, strings.Join(parts, ", ")), true
}

func (c *ruleConvCtx) renderLeafRestriction(ruleName string, res mapi.Restriction) (string, bool) {
	switch res.Type {
	case mapi.ResContent:
		cr, ok := res.Value.(mapi.ContentRestriction)
		return c.renderContentRestriction(ruleName, cr, ok)
	case mapi.ResProperty:
		pr, ok := res.Value.(mapi.PropertyRestriction)
		return c.renderPropertyRestriction(ruleName, pr, ok)
	case mapi.ResExist:
		er, ok := res.Value.(mapi.ExistRestriction)
		if ok && er.PropTag == mapi.PrOOFState {
			c.addWarn("oof_condition_unsupported", SeverityUnsupported, ruleName, "PrOOFState", "Out-of-office state predicate has no equivalent in RFC 5228 Sieve.")
			return "false", false
		}
		c.addWarn("exist_condition_unsupported", SeverityUnsupported, ruleName, "ResExist", fmt.Sprintf("Exist restriction on tag 0x%08X has no Sieve mapping.", uint32(er.PropTag)))
		return "", false
	case mapi.ResComment, mapi.ResAnnotation:
		cm, ok := res.Value.(mapi.CommentRestriction)
		if ok && cm.Res != nil {
			return c.renderCondition(ruleName, *cm.Res)
		}
		return "true", true
	default:
		c.addWarn("restriction_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("ResType(0x%02X)", res.Type), "MAPI restriction node cannot be translated to Sieve.")
		return "", false
	}
}

func (c *ruleConvCtx) renderContentRestriction(ruleName string, cr mapi.ContentRestriction, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	val, isStr := cr.PropVal.Value.(string)
	if !isStr {
		c.addWarn("binary_content_unsupported", SeverityUnsupported, ruleName, "ContentRestriction", "Non-string content restriction cannot be translated to Sieve.")
		return "", false
	}
	if expr, handled := c.renderNamedContent(ruleName, cr.PropTag, val); handled {
		return expr, expr != ""
	}
	matchTag, val := contentMatchExpr(cr.FuzzyLevel, val)
	return c.renderStandardContentTag(ruleName, cr.PropTag, matchTag, val)
}

func contentMatchExpr(fuzzy uint32, val string) (string, string) {
	switch fuzzy & 0x0000FFFF {
	case 0:
		return ":is", val
	case 2:
		return ":matches", escapeSieveGlob(val) + "*"
	default:
		return ":contains", val
	}
}

func escapeSieveGlob(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '*' || s[i] == '?' || s[i] == '\\' {
			out = append(out, '\\')
		}
		out = append(out, s[i])
	}
	return string(out)
}

func (c *ruleConvCtx) renderStandardContentTag(ruleName string, tag mapi.PropTag, matchTag, val string) (string, bool) {
	switch tag {
	case mapi.PrSubject:
		return fmt.Sprintf(`header %s "Subject" %s`, matchTag, sieveQuote(val)), true
	case mapi.PrSenderSmtpAddress:
		return fmt.Sprintf(`address :all %s "From" %s`, matchTag, sieveQuote(val)), true
	case mapi.PrDisplayTo:
		return fmt.Sprintf(`header %s "To" %s`, matchTag, sieveQuote(val)), true
	case mapi.PrDisplayCc:
		return fmt.Sprintf(`header %s "Cc" %s`, matchTag, sieveQuote(val)), true
	case mapi.PrRecipientSmtpAddrs:
		return fmt.Sprintf(`address :all %s ["To", "Cc"] %s`, matchTag, sieveQuote(val)), true
	case mapi.PrBody:
		c.requires["body"] = true
		return fmt.Sprintf(`body :text %s %s`, matchTag, sieveQuote(val)), true
	case mapi.PrTransportMessageHeaders:
		return fmt.Sprintf(`header %s ["Subject", "From", "To", "Cc", "Reply-To", "List-Id", "X-Mailer", "Auto-Submitted"] %s`, matchTag, sieveQuote(val)), true
	case mapi.PrMessageClass:
		c.addWarn("message_class_unsupported", SeverityUnsupported, ruleName, "PrMessageClass="+val, "MAPI message class condition does not exist directly in SMTP headers.")
		return "", false
	default:
		c.addWarn("content_prop_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("0x%08X", uint32(tag)), "Property content restriction has no standard Sieve equivalent.")
		return "", false
	}
}

func (c *ruleConvCtx) renderNamedContent(ruleName string, tag mapi.PropTag, val string) (string, bool) {
	if c.opts.HasKeywordsTag && (tag == c.opts.KeywordsTag || tag == c.opts.KeywordsTag.WithType(mapi.PtUnicode)) {
		c.addWarn("category_condition_unsupported", SeverityUnsupported, ruleName, "Categories:"+val, "Outlook category condition is MAPI metadata and cannot be matched in pre-filing Sieve.")
		return "", true
	}
	if c.opts.HasFlagReqTag && tag == c.opts.FlagReqTag {
		c.addWarn("flag_condition_unsupported", SeverityUnsupported, ruleName, "FlagRequest:"+val, "Follow-up flag condition is MAPI metadata and cannot be matched in Sieve.")
		return "", true
	}
	return "", false
}

func (c *ruleConvCtx) renderPropertyRestriction(ruleName string, pr mapi.PropertyRestriction, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	if pr.Relop == mapi.RelopRE {
		return c.renderRegexPropRestriction(ruleName, pr)
	}
	switch pr.PropTag {
	case mapi.PrMessageSize:
		return renderSizeProp(pr)
	case mapi.PrMessageDeliveryTime:
		return c.renderDateProp(ruleName, pr)
	case mapi.PrImportance:
		return renderImportanceProp(pr)
	case mapi.PrSensitivity:
		return renderSensitivityProp(pr)
	case mapi.PrMessageToMe, mapi.PrMessageCcMe, mapi.PrMessageRecipMe, mapi.PrMessageOnlyToMe:
		return c.renderRecipientMeProp(ruleName, pr)
	case mapi.PrHasAttachments:
		c.addWarn("has_attachments_unsupported", SeverityUnsupported, ruleName, "HasAttachments", "Attachment presence cannot be reliably tested in standard Sieve predicates.")
		return "", false
	case mapi.PrAutoForwarded, mapi.PrAutoReply:
		return renderAutoSubmitProp(pr)
	default:
		c.addWarn("prop_condition_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("0x%08X", uint32(pr.PropTag)), "Property restriction has no direct Sieve equivalent.")
		return "", false
	}
}

func (c *ruleConvCtx) renderRegexPropRestriction(ruleName string, pr mapi.PropertyRestriction) (string, bool) {
	pat, ok := pr.PropVal.Value.(string)
	if !ok {
		return "", false
	}
	c.requires["regex"] = true
	switch pr.PropTag {
	case mapi.PrSubject:
		return fmt.Sprintf(`header :regex "Subject" %s`, sieveQuote(pat)), true
	case mapi.PrSenderSmtpAddress:
		return fmt.Sprintf(`address :all :regex "From" %s`, sieveQuote(pat)), true
	case mapi.PrDisplayTo:
		return fmt.Sprintf(`header :regex "To" %s`, sieveQuote(pat)), true
	case mapi.PrDisplayCc:
		return fmt.Sprintf(`header :regex "Cc" %s`, sieveQuote(pat)), true
	case mapi.PrBody:
		c.requires["body"] = true
		return fmt.Sprintf(`body :text :regex %s`, sieveQuote(pat)), true
	case mapi.PrTransportMessageHeaders:
		return fmt.Sprintf(`header :regex ["Subject", "From", "To", "Cc", "Reply-To", "List-Id", "X-Mailer", "Auto-Submitted"] %s`, sieveQuote(pat)), true
	default:
		c.addWarn("regex_prop_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("RelopRE(0x%08X)", uint32(pr.PropTag)), "Regex restriction on this MAPI property cannot be mapped to Sieve.")
		return "", false
	}
}

func renderSizeProp(pr mapi.PropertyRestriction) (string, bool) {
	sz, ok := toInt64Val(pr.PropVal.Value)
	if !ok || sz < 0 {
		return "", false
	}
	switch pr.Relop {
	case mapi.RelopGE:
		if sz > 0 {
			sz--
		}
		return fmt.Sprintf("size :over %d", sz), true
	case mapi.RelopGT:
		return fmt.Sprintf("size :over %d", sz), true
	case mapi.RelopLE:
		return fmt.Sprintf("size :under %d", sz+1), true
	case mapi.RelopLT:
		return fmt.Sprintf("size :under %d", sz), true
	default:
		return "", false
	}
}

func (c *ruleConvCtx) renderDateProp(ruleName string, pr mapi.PropertyRestriction) (string, bool) {
	nt, ok := pr.PropVal.Value.(uint64)
	if !ok {
		return "", false
	}
	c.requires["date"] = true
	c.requires["relational"] = true
	ts := mapi.NTTimeToUnix(nt).UTC().Format("2006-01-02T15:04:05Z")
	relop := mapiRelopToSieve(pr.Relop)
	if relop == "" {
		c.addWarn("date_relop_unsupported", SeverityUnsupported, ruleName, "WithinDateRange", "Date comparison operator has no Sieve relational equivalent.")
		return "", false
	}
	return fmt.Sprintf(`currentdate :zone "+0000" :value %s "iso8601" %s`, sieveQuote(relop), sieveQuote(ts)), true
}

func renderImportanceProp(pr mapi.PropertyRestriction) (string, bool) {
	lvl, ok := toInt64Val(pr.PropVal.Value)
	if !ok || pr.Relop != mapi.RelopEQ {
		return "", false
	}
	switch int(lvl) {
	case mapi.ImportanceHigh:
		return `header :is "Importance" "high"`, true
	case mapi.ImportanceLow:
		return `header :is "Importance" "low"`, true
	default:
		return `header :is "Importance" "normal"`, true
	}
}

func renderSensitivityProp(pr mapi.PropertyRestriction) (string, bool) {
	lvl, ok := toInt64Val(pr.PropVal.Value)
	if !ok || pr.Relop != mapi.RelopEQ {
		return "", false
	}
	switch int(lvl) {
	case mapi.SensitivityPersonal:
		return `header :is "Sensitivity" "Personal"`, true
	case mapi.SensitivityPrivate:
		return `header :is "Sensitivity" "Private"`, true
	case mapi.SensitivityConfidential:
		return `header :is "Sensitivity" "Company-Confidential"`, true
	default:
		return `not exists "Sensitivity"`, true
	}
}

func renderAutoSubmitProp(pr mapi.PropertyRestriction) (string, bool) {
	b, ok := pr.PropVal.Value.(bool)
	if !ok || pr.Relop != mapi.RelopEQ || !b {
		return "", false
	}
	if pr.PropTag == mapi.PrAutoForwarded {
		return `anyof (header :contains "Auto-Submitted" "auto-forwarded", exists "X-HermEX-Forwarded")`, true
	}
	return `header :is "Auto-Submitted" "auto-replied"`, true
}

func (c *ruleConvCtx) renderRecipientMeProp(ruleName string, pr mapi.PropertyRestriction) (string, bool) {
	want, ok := pr.PropVal.Value.(bool)
	if !ok || pr.Relop != mapi.RelopEQ {
		return "", false
	}
	if len(c.opts.OwnerAddrs) == 0 {
		c.addWarn("owner_addrs_missing", SeverityUnsupported, ruleName, "SentToMe", "No owner SMTP addresses were supplied to expand SentToMe/SentCcMe predicates.")
		return "", false
	}
	list := stringListLiteral(c.opts.OwnerAddrs)
	switch pr.PropTag {
	case mapi.PrMessageToMe:
		expr := fmt.Sprintf(`address :all :is "To" %s`, list)
		if !want {
			return "not " + expr, true
		}
		return expr, true
	case mapi.PrMessageCcMe:
		return fmt.Sprintf(`address :all :is "Cc" %s`, list), true
	case mapi.PrMessageRecipMe:
		return fmt.Sprintf(`address :all :is ["To", "Cc"] %s`, list), true
	case mapi.PrMessageOnlyToMe:
		return fmt.Sprintf(`allof (address :all :is "To" %s, address :count "eq" :comparator "i;ascii-numeric" "To" "1")`, list), true
	}
	return "", false
}

func mapiRelopToSieve(op mapi.Relop) string {
	switch op {
	case mapi.RelopGE:
		return "ge"
	case mapi.RelopGT:
		return "gt"
	case mapi.RelopLE:
		return "le"
	case mapi.RelopLT:
		return "lt"
	case mapi.RelopEQ:
		return "eq"
	case mapi.RelopNE:
		return "ne"
	default:
		return ""
	}
}

type actionRenderState struct {
	flagLines []string
	mainLines []string
	keptAdded bool
}

func (c *ruleConvCtx) renderActions(r objectstore.Rule) []string {
	var st actionRenderState
	hasFolderMoveOrDelete := actionsCancelImplicitKeep(r.Actions.Blocks)
	for _, blk := range r.Actions.Blocks {
		c.renderOneActionBlock(r.Name, blk, &st)
	}
	lines := make([]string, 0, len(st.flagLines)+len(st.mainLines)+2)
	lines = append(lines, st.flagLines...)
	lines = append(lines, st.mainLines...)
	if len(st.flagLines) > 0 && !hasFolderMoveOrDelete && !st.keptAdded {
		lines = append(lines, "keep;")
	}
	if r.State&mapi.RuleStateExitLevel != 0 && !containsExactLine(lines, "stop;") {
		lines = append(lines, "stop;")
	}
	return lines
}

func actionsCancelImplicitKeep(blocks []mapi.ActionBlock) bool {
	for _, b := range blocks {
		if b.Type == mapi.OpMove || b.Type == mapi.OpDelete {
			return true
		}
		if b.Type == mapi.OpDeferAction {
			if p, ok := b.Data.([]byte); ok && len(p) > 0 && p[0] == 'R' {
				return true
			}
		}
	}
	return false
}

func (c *ruleConvCtx) renderOneActionBlock(ruleName string, b mapi.ActionBlock, st *actionRenderState) {
	switch b.Type {
	case mapi.OpMove, mapi.OpCopy:
		c.renderMoveOrCopy(ruleName, b, st)
	case mapi.OpDelete:
		c.renderDeleteAction(b.Flags, st)
	case mapi.OpMarkAsRead:
		c.requires["imap4flags"] = true
		st.flagLines = append(st.flagLines, `addflag "\\Seen";`)
	case mapi.OpTag:
		c.renderTagAction(ruleName, b.Data, st)
	case mapi.OpForward:
		c.renderForwardAction(ruleName, b, st)
	case mapi.OpReply, mapi.OpOOFReply:
		c.renderReplyAction(ruleName, b.Data, st)
	case mapi.OpDeferAction:
		c.renderDeferAction(ruleName, b.Data, st)
	case mapi.OpBounce:
		c.requires["reject"] = true
		c.addWarn("bounce_reason_default", SeverityWarning, ruleName, "OpBounce", "MAPI OpBounce has no text reason; generic refusal text used.")
		st.mainLines = append(st.mainLines, `reject "Message refused by recipient rule.";`)
	default:
		c.addWarn("action_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("Action(0x%02X)", b.Type), "MAPI rule action cannot be translated to Sieve.")
	}
}

func (c *ruleConvCtx) renderMoveOrCopy(ruleName string, b mapi.ActionBlock, st *actionRenderState) {
	mc, ok := b.Data.(mapi.MoveCopyAction)
	if !ok {
		return
	}
	svr, ok := mc.FolderEID.(mapi.SVREID)
	if !ok {
		c.addWarn("cross_store_move_unsupported", SeverityUnsupported, ruleName, "MoveCopyAction", "Cross-store folder move/copy is not supported in Sieve.")
		return
	}
	// #nosec G115 -- SQLite folder_id fits in signed int64
	fid := int64(svr.FolderID)
	path, found := c.opts.Folders.ByID[fid]
	if !found {
		c.addWarn("folder_not_found", SeverityUnsupported, ruleName, fmt.Sprintf("FolderID=%d", fid), "Target folder could not be resolved to an IMAP mailbox path.")
		return
	}
	c.requires["fileinto"] = true
	if b.Type == mapi.OpCopy {
		c.requires["copy"] = true
		st.mainLines = append(st.mainLines, fmt.Sprintf(`fileinto :copy %s;`, sieveQuote(path)))
		return
	}
	st.mainLines = append(st.mainLines, fmt.Sprintf(`fileinto %s;`, sieveQuote(path)))
}

func (c *ruleConvCtx) renderDeleteAction(flags uint32, st *actionRenderState) {
	if flags&mapi.DeleteFlagPermanent != 0 {
		st.mainLines = append(st.mainLines, "discard;")
		return
	}
	c.requires["fileinto"] = true
	trash := "Deleted Items"
	if p, ok := c.opts.Folders.ByID[int64(mapi.PrivateFIDDeletedItems)]; ok && p != "" {
		trash = p
	}
	st.mainLines = append(st.mainLines, fmt.Sprintf(`fileinto %s;`, sieveQuote(trash)))
}

func (c *ruleConvCtx) renderTagAction(ruleName string, data any, st *actionRenderState) {
	tv, ok := data.(mapi.TaggedPropVal)
	if !ok {
		return
	}
	if tv.Tag == mapi.PrFlagStatus {
		c.requires["imap4flags"] = true
		st.flagLines = append(st.flagLines, `addflag "\\Flagged";`)
		return
	}
	if tv.Tag == mapi.PrImportance {
		lvl, ok := toInt64Val(tv.Value)
		if !ok {
			return
		}
		c.requires["editheader"] = true
		c.addWarn("importance_via_editheader", SeverityInfo, ruleName, "MarkImportance", "Translated MarkImportance to Sieve editheader addheader \"Importance\".")
		st.mainLines = append(st.mainLines, fmt.Sprintf(`addheader "Importance" %s;`, sieveQuote(importanceName(int(lvl)))))
		return
	}
	if c.opts.HasKeywordsTag && tv.Tag == c.opts.KeywordsTag {
		c.addWarn("assign_categories_unsupported", SeverityUnsupported, ruleName, "AssignCategories", "Outlook message categories cannot be assigned via standard Sieve actions.")
		return
	}
	c.addWarn("tag_prop_unsupported", SeverityUnsupported, ruleName, fmt.Sprintf("OpTag(0x%08X)", uint32(tv.Tag)), "MAPI property tag action has no standard Sieve equivalent.")
}

func (c *ruleConvCtx) renderForwardAction(ruleName string, b mapi.ActionBlock, st *actionRenderState) {
	if b.Flavor&mapi.ForwardFlavorSMS != 0 {
		c.addWarn("sms_alert_unsupported", SeverityUnsupported, ruleName, "SendSMSAlertToRecipients", "SMS alert rule action has no Sieve equivalent.")
		return
	}
	fd, ok := b.Data.(mapi.ForwardDelegateAction)
	if !ok {
		return
	}
	if b.Flavor&mapi.ForwardFlavorAttachment != 0 {
		c.addWarn("forward_attachment_approx", SeverityWarning, ruleName, "ForwardAsAttachment", "Sieve redirect forwards messages inline rather than wrapped as an RFC 822 attachment.")
	}
	c.requires["copy"] = true
	for _, rb := range fd.Recipients {
		addr := extractSMTPRecipient(rb)
		if addr != "" {
			st.mainLines = append(st.mainLines, fmt.Sprintf(`redirect :copy %s;`, sieveQuote(addr)))
		}
	}
}

func (c *ruleConvCtx) renderReplyAction(ruleName string, data any, st *actionRenderState) {
	ra, ok := data.(mapi.ReplyAction)
	if !ok || c.opts.ReadTemplate == nil {
		c.addWarn("reply_template_unsupported", SeverityUnsupported, ruleName, "ServerReplyWithMessage", "Server reply template could not be read for vacation generation.")
		return
	}
	// #nosec G115 -- SQLite message_id fits in signed int64
	tpl, found, err := c.opts.ReadTemplate(int64(ra.TemplateMessageID))
	if err != nil || !found || strings.TrimSpace(tpl.Body) == "" {
		c.addWarn("reply_template_unsupported", SeverityUnsupported, ruleName, "ServerReplyWithMessage", "Reply template content was missing or empty.")
		return
	}
	c.requires["vacation"] = true
	c.addWarn("server_reply_to_vacation", SeverityWarning, ruleName, "ServerReplyWithMessage", "Translated Exchange reply template to Sieve vacation (:days 1 per-sender rate limit applies).")
	if strings.TrimSpace(tpl.Subject) != "" {
		st.mainLines = append(st.mainLines, fmt.Sprintf(`vacation :days 1 :subject %s %s;`, sieveQuote(tpl.Subject), sieveQuote(tpl.Body)))
		return
	}
	st.mainLines = append(st.mainLines, fmt.Sprintf(`vacation :days 1 %s;`, sieveQuote(tpl.Body)))
}

func (c *ruleConvCtx) renderDeferAction(ruleName string, data any, st *actionRenderState) {
	payload, ok := data.([]byte)
	if !ok || len(payload) == 0 {
		c.addWarn("defer_action_unsupported", SeverityUnsupported, ruleName, "OpDeferAction", "Client-side Outlook deferred rule action cannot be translated to Sieve.")
		return
	}
	text := string(payload[1:])
	switch payload[0] {
	case 'R':
		c.requires["reject"] = true
		st.mainLines = append(st.mainLines, fmt.Sprintf(`reject %s;`, sieveQuote(text)))
	case 'V':
		c.requires["vacation"] = true
		st.mainLines = append(st.mainLines, fmt.Sprintf(`vacation :days 7 %s;`, sieveQuote(text)))
	case 'N':
		st.mainLines = append(st.mainLines, "stop;")
	default:
		c.addWarn("defer_action_unsupported", SeverityUnsupported, ruleName, "OpDeferAction", "Client-side Outlook deferred rule action cannot be translated to Sieve.")
	}
}

func extractSMTPRecipient(rb mapi.RecipientBlock) string {
	for _, pv := range rb.PropVals {
		if pv.Tag == mapi.PrSmtpAddress {
			if s, ok := pv.Value.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func importanceName(lvl int) string {
	switch lvl {
	case mapi.ImportanceHigh:
		return "high"
	case mapi.ImportanceLow:
		return "low"
	default:
		return "normal"
	}
}

func toInt64Val(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint32:
		return int64(n), true
	default:
		return 0, false
	}
}

func assembleSieveScript(reqs map[string]bool, body string) string {
	list := orderedRequires(reqs)
	var out []byte
	out = append(out, "# Converted from Exchange Inbox Rules by hermEX\n"...)
	if len(list) > 0 {
		out = append(out, "require "...)
		out = append(out, stringListLiteral(list)...)
		out = append(out, ";\n\n"...)
	}
	out = append(out, strings.TrimSpace(body)...)
	if len(out) > 0 {
		out = append(out, '\n')
	}
	return string(out)
}

func orderedRequires(reqs map[string]bool) []string {
	var out []string
	for _, capName := range sieve.Capabilities {
		if reqs[capName] {
			out = append(out, capName)
		}
	}
	return out
}

func sieveQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func stringListLiteral(vals []string) string {
	if len(vals) == 1 {
		return sieveQuote(vals[0])
	}
	quoted := make([]string, len(vals))
	for i, v := range vals {
		quoted[i] = sieveQuote(v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func sanitizeComment(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func containsExactLine(lines []string, target string) bool {
	return slices.Contains(lines, target)
}
