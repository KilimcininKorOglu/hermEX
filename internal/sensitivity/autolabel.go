package sensitivity

import (
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
)

// HeaderAutoLabel records the winning auto-label rule name and mode on a message.
const HeaderAutoLabel = "X-Hermex-Sensitivity-Auto"

// AutoLabelProvider extends Provider with live automatic classification rules.
type AutoLabelProvider interface {
	Provider
	ListActiveSensitivityAutoLabelRules() ([]directory.SensitivityAutoLabelRule, error)
}

// AutoLabelInput provides message content, direction hint, and manual label context.
type AutoLabelInput struct {
	Sender           string
	Recipients       []string
	Raw              []byte
	ManualLabelUUID  string
	AttachmentLabels []string
	Direction        string
	IncludeDraft     bool
	Resolver         dlp.DomainResolver
}

// AutoLabelMatch describes one matched classification rule and its masked hits.
type AutoLabelMatch struct {
	RuleID         int64                        `json:"rule_id"`
	RuleName       string                       `json:"rule_name"`
	Mode           string                       `json:"mode"`
	LabelUUID      string                       `json:"label_uuid"`
	LabelName      string                       `json:"label_name"`
	LabelLevel     int                          `json:"label_level"`
	PolicyTip      string                       `json:"policy_tip,omitempty"`
	NotifyUser     bool                         `json:"notify_user"`
	AllowDowngrade bool                         `json:"allow_downgrade"`
	OverrideManual bool                         `json:"override_manual"`
	Matches        []directory.DLPIncidentMatch `json:"matches"`
	TotalMatches   int                          `json:"total_matches"`
}

// AutoLabelResult reports the winning auto-applied or recommended label and rule hits.
type AutoLabelResult struct {
	Action           string           `json:"action"`
	AppliedLabel     *Effective       `json:"applied_label,omitempty"`
	RecommendedLabel *Effective       `json:"recommended_label,omitempty"`
	ManualLabel      *Effective       `json:"manual_label,omitempty"`
	AppliedRule      *AutoLabelMatch  `json:"applied_rule,omitempty"`
	RecommendedRule  *AutoLabelMatch  `json:"recommended_rule,omitempty"`
	Matched          []AutoLabelMatch `json:"matched"`
}

type autoEvalContext struct {
	rules     []directory.SensitivityAutoLabelRule
	labels    map[string]directory.SensitivityLabel
	actualDir string
	senderDom autoDomainMeta
	rcptDoms  []autoDomainMeta
	segsPlain []dlp.TextSegment
	segsFull  []dlp.TextSegment
	attMeta   []dlp.AttachmentMeta
	attLoaded bool
	manualLbl directory.SensitivityLabel
	hasManual bool
	now       time.Time
}

type autoDomainMeta struct {
	domainID int64
	orgID    int64
	local    bool
}

// EvaluateAutoLabel evaluates active automatic classification rules against in.
// Rules follow monotonic upgrade precedence: higher level labels win unless an
// apply rule explicitly enables both override_manual and allow_downgrade.
func EvaluateAutoLabel(prov AutoLabelProvider, in AutoLabelInput) (AutoLabelResult, error) {
	res := AutoLabelResult{Matched: []AutoLabelMatch{}}
	if prov == nil {
		return res, nil
	}
	cfg, _, err := prov.GetSensitivityLabelSettings()
	if err != nil || !cfg.Enabled {
		return res, err
	}
	rules, err := prov.ListActiveSensitivityAutoLabelRules()
	if err != nil || len(rules) == 0 {
		return res, err
	}
	ctx, err := buildAutoEvalContext(prov, rules, in)
	if err != nil {
		return res, err
	}
	if ctx.hasManual {
		eff := BuildEffective(ctx.manualLbl, in.Sender, ctx.now)
		res.ManualLabel = &eff
	}
	evalAutoRules(&ctx, in, &res)
	return res, nil
}

// EvaluateAutoLabelWithRules evaluates an explicit rule slice (used by Admin dry-run tests).
func EvaluateAutoLabelWithRules(prov Provider, rules []directory.SensitivityAutoLabelRule, in AutoLabelInput) (AutoLabelResult, error) {
	res := AutoLabelResult{Matched: []AutoLabelMatch{}}
	if prov == nil || len(rules) == 0 {
		return res, nil
	}
	ctx, err := buildAutoEvalContext(prov, rules, in)
	if err != nil {
		return res, err
	}
	if ctx.hasManual {
		eff := BuildEffective(ctx.manualLbl, in.Sender, ctx.now)
		res.ManualLabel = &eff
	}
	evalAutoRules(&ctx, in, &res)
	return res, nil
}

func buildAutoEvalContext(prov Provider, rules []directory.SensitivityAutoLabelRule, in AutoLabelInput) (autoEvalContext, error) {
	ctx := autoEvalContext{
		rules:  rules,
		labels: make(map[string]directory.SensitivityLabel),
		now:    time.Now().UTC(),
	}
	allLabels, err := prov.ListEnabledSensitivityLabels()
	if err != nil {
		return ctx, err
	}
	for i := range allLabels {
		ctx.labels[strings.ToLower(allLabels[i].LabelUUID)] = allLabels[i]
	}
	ctx.manualLbl, ctx.hasManual = pickHighestFromMap(ctx.labels, append([]string{in.ManualLabelUUID}, in.AttachmentLabels...)...)
	if err := resolveAutoDomains(&ctx, in); err != nil {
		return ctx, err
	}
	ctx.segsPlain = dlp.Extract(in.Raw, false)
	return ctx, nil
}

func pickHighestFromMap(labels map[string]directory.SensitivityLabel, uuids ...string) (directory.SensitivityLabel, bool) {
	var best directory.SensitivityLabel
	found := false
	for i := range uuids {
		key := strings.ToLower(strings.TrimSpace(uuids[i]))
		if key == "" {
			continue
		}
		lbl, ok := labels[key]
		if !ok || !lbl.Enabled {
			continue
		}
		if !found || lbl.Level > best.Level {
			best = lbl
			found = true
		}
	}
	return best, found
}

func resolveAutoDomains(ctx *autoEvalContext, in AutoLabelInput) error {
	cache := make(map[string]autoDomainMeta)
	sDom, err := lookupAutoDomain(in.Resolver, cache, domainOfAddr(in.Sender))
	if err != nil {
		return err
	}
	ctx.senderDom = sDom
	ctx.rcptDoms = make([]autoDomainMeta, len(in.Recipients))
	for i := range in.Recipients {
		dm, rErr := lookupAutoDomain(in.Resolver, cache, domainOfAddr(in.Recipients[i]))
		if rErr != nil {
			return rErr
		}
		ctx.rcptDoms[i] = dm
	}
	ctx.actualDir = computeAutoDirection(in.Direction, ctx.senderDom, ctx.rcptDoms)
	return nil
}

func lookupAutoDomain(res dlp.DomainResolver, cache map[string]autoDomainMeta, dom string) (autoDomainMeta, error) {
	if dom == "" || res == nil {
		return autoDomainMeta{}, nil
	}
	if m, ok := cache[dom]; ok {
		return m, nil
	}
	did, oid, local, err := res.ResolveDomain(dom)
	if err != nil {
		return autoDomainMeta{}, err
	}
	m := autoDomainMeta{domainID: did, orgID: oid, local: local}
	cache[dom] = m
	return m, nil
}

func computeAutoDirection(explicit string, sender autoDomainMeta, rcpts []autoDomainMeta) string {
	dir := strings.ToLower(strings.TrimSpace(explicit))
	if dir != "" {
		return dir
	}
	if len(rcpts) == 0 {
		return directory.RuleDirDraft
	}
	if sender.local {
		for i := range rcpts {
			if !rcpts[i].local {
				return directory.RuleDirOutbound
			}
		}
		return directory.RuleDirInternal
	}
	for i := range rcpts {
		if rcpts[i].local {
			return directory.RuleDirInbound
		}
	}
	return directory.RuleDirAny
}

func evalAutoRules(ctx *autoEvalContext, in AutoLabelInput, res *AutoLabelResult) {
	var bestApply, bestRec *AutoLabelMatch
	for i := range ctx.rules {
		r := ctx.rules[i]
		lbl, ok := ctx.labels[strings.ToLower(strings.TrimSpace(r.LabelUUID))]
		if !r.Enabled || !ok || !autoRuleApplies(r, ctx, in) {
			continue
		}
		matches, total, hit := matchAutoDetectors(ctx, in.Raw, r.Detectors)
		if !hit {
			continue
		}
		m := AutoLabelMatch{
			RuleID: r.ID, RuleName: r.Name, Mode: r.Mode,
			LabelUUID: lbl.LabelUUID, LabelName: lbl.Name, LabelLevel: lbl.Level,
			PolicyTip: r.PolicyTip, NotifyUser: r.NotifyUser,
			AllowDowngrade: r.AllowDowngrade, OverrideManual: r.OverrideManual,
			Matches: matches, TotalMatches: total,
		}
		res.Matched = append(res.Matched, m)
		pickWinningAutoMatch(&res.Matched[len(res.Matched)-1], ctx.manualLbl, ctx.hasManual, &bestApply, &bestRec)
		if r.StopProcessing {
			break
		}
	}
	finalizeAutoResult(ctx, in.Sender, bestApply, bestRec, res)
}

func autoRuleApplies(r directory.SensitivityAutoLabelRule, ctx *autoEvalContext, in AutoLabelInput) bool {
	if !autoDirectionMatches(r.Direction, ctx.actualDir, in.IncludeDraft) {
		return false
	}
	if addrListMatches(r.Exceptions.Senders, in.Sender) || domListMatches(r.Exceptions.SenderDomains, domainOfAddr(in.Sender)) {
		return false
	}
	if len(in.Recipients) == 0 {
		return autoScopeMatches(r, ctx.senderDom, autoDomainMeta{})
	}
	for i := range in.Recipients {
		if addrListMatches(r.Exceptions.Recipients, in.Recipients[i]) || domListMatches(r.Exceptions.RecipientDomains, domainOfAddr(in.Recipients[i])) {
			continue
		}
		if autoScopeMatches(r, ctx.senderDom, ctx.rcptDoms[i]) {
			return true
		}
	}
	return false
}

func autoDirectionMatches(ruleDir, actual string, includeDraft bool) bool {
	switch ruleDir {
	case "", directory.RuleDirAny:
		return true
	case directory.RuleDirDraft:
		return actual == directory.RuleDirDraft || includeDraft
	default:
		return ruleDir == actual
	}
}

func autoScopeMatches(r directory.SensitivityAutoLabelRule, sender, rcpt autoDomainMeta) bool {
	switch r.ScopeType {
	case directory.RuleScopeGlobal:
		return true
	case directory.RuleScopeOrg:
		return r.ScopeID > 0 && (sender.orgID == r.ScopeID || rcpt.orgID == r.ScopeID)
	case directory.RuleScopeDomain:
		return r.ScopeID > 0 && (sender.domainID == r.ScopeID || rcpt.domainID == r.ScopeID)
	default:
		return false
	}
}

func matchAutoDetectors(ctx *autoEvalContext, raw []byte, det directory.AutoLabelDetectors) ([]directory.DLPIncidentMatch, int, bool) {
	attMatches, attCount, attOK := matchAttachmentFilters(ctx, raw, det)
	if !attOK {
		return nil, 0, false
	}
	hasContent := len(det.Builtin) > 0 || len(det.Keywords) > 0 || len(det.Regexes) > 0
	if !hasContent {
		return attMatches, attCount, attCount > 0
	}
	segs := autoPickSegments(ctx, raw, det.ScanAttachments)
	dlpDet := directory.DLPDetectors{
		Builtin:         det.Builtin,
		Keywords:        det.Keywords,
		Regexes:         det.Regexes,
		MinMatches:      det.MinMatches,
		ScanAttachments: det.ScanAttachments,
	}
	matches, total := dlp.ScanSegments(dlpDet, segs)
	if total < max(det.MinMatches, 1) {
		return nil, 0, false
	}
	if len(attMatches) > 0 {
		matches = append(matches, attMatches...)
		total += attCount
	}
	return matches, total, true
}

func autoPickSegments(ctx *autoEvalContext, raw []byte, scanAtt bool) []dlp.TextSegment {
	if !scanAtt {
		return ctx.segsPlain
	}
	if ctx.segsFull == nil {
		ctx.segsFull = dlp.Extract(raw, true)
	}
	return ctx.segsFull
}

func matchAttachmentFilters(ctx *autoEvalContext, raw []byte, det directory.AutoLabelDetectors) ([]directory.DLPIncidentMatch, int, bool) {
	if len(det.AttachmentExtensions) == 0 && len(det.AttachmentMIMETypes) == 0 {
		return nil, 0, true
	}
	if !ctx.attLoaded {
		ctx.attMeta = dlp.ExtractAttachmentsMeta(raw)
		ctx.attLoaded = true
	}
	var hits []directory.DLPIncidentMatch
	total := 0
	for i := range ctx.attMeta {
		m := ctx.attMeta[i]
		if attMatchesFilter(m, det.AttachmentExtensions, det.AttachmentMIMETypes) {
			hits = append(hits, directory.DLPIncidentMatch{
				Type:          "attachment",
				Source:        "attachment:" + m.Filename,
				MaskedPreview: m.ContentType,
				Count:         1,
			})
			total++
		}
	}
	return hits, total, total > 0
}

func attMatchesFilter(m dlp.AttachmentMeta, exts, mimes []string) bool {
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(m.Filename)), ".")
	for i := range exts {
		if ext != "" && ext == strings.TrimPrefix(strings.ToLower(exts[i]), ".") {
			return true
		}
	}
	ct := strings.ToLower(strings.TrimSpace(m.ContentType))
	for i := range mimes {
		pat := strings.ToLower(strings.TrimSpace(mimes[i]))
		if pat == ct || (strings.HasSuffix(pat, "/*") && strings.HasPrefix(ct, strings.TrimSuffix(pat, "*"))) {
			return true
		}
	}
	return false
}

func pickWinningAutoMatch(cand *AutoLabelMatch, manual directory.SensitivityLabel, hasManual bool, bestApply, bestRec **AutoLabelMatch) {
	if cand.Mode == directory.AutoLabelModeApply {
		if autoBeatsBaseline(cand, manual, hasManual, *bestApply) {
			*bestApply = cand
		}
		return
	}
	if autoBeatsBaseline(cand, manual, hasManual, *bestRec) {
		*bestRec = cand
	}
}

func autoBeatsBaseline(cand *AutoLabelMatch, manual directory.SensitivityLabel, hasManual bool, current *AutoLabelMatch) bool {
	if current != nil {
		return cand.LabelLevel > current.LabelLevel ||
			(cand.LabelLevel < current.LabelLevel && cand.OverrideManual && cand.AllowDowngrade)
	}
	if !hasManual {
		return true
	}
	if cand.LabelLevel > manual.Level {
		return true
	}
	return cand.LabelLevel < manual.Level && cand.OverrideManual && cand.AllowDowngrade
}

func finalizeAutoResult(ctx *autoEvalContext, viewer string, bestApply, bestRec *AutoLabelMatch, res *AutoLabelResult) {
	if bestApply != nil {
		lbl := ctx.labels[strings.ToLower(bestApply.LabelUUID)]
		eff := BuildEffective(lbl, viewer, ctx.now)
		res.AppliedLabel = &eff
		res.AppliedRule = bestApply
		res.Action = directory.AutoLabelModeApply
	}
	if bestRec != nil && (bestApply == nil || bestRec.LabelLevel > bestApply.LabelLevel) {
		lbl := ctx.labels[strings.ToLower(bestRec.LabelUUID)]
		eff := BuildEffective(lbl, viewer, ctx.now)
		res.RecommendedLabel = &eff
		res.RecommendedRule = bestRec
		if res.Action == "" {
			res.Action = directory.AutoLabelModeRecommend
		}
	}
}

// StampAutoHeader prepends X-Hermex-Sensitivity-Auto recording the winning rule and mode.
func StampAutoHeader(raw []byte, ruleName, mode string) []byte {
	name := stripCtl(strings.ReplaceAll(ruleName, ";", ","))
	m := stripCtl(mode)
	if name == "" || m == "" {
		return raw
	}
	sep := "\r\n"
	if !containsCRLF(raw) && containsLF(raw) {
		sep = "\n"
	}
	var b []byte
	writeHdr(&b, HeaderAutoLabel, "rule="+name+";mode="+m, sep)
	return append(b, raw...)
}

func containsCRLF(raw []byte) bool {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] == '\r' && raw[i+1] == '\n' {
			return true
		}
	}
	return false
}

func containsLF(raw []byte) bool {
	for i := range raw {
		if raw[i] == '\n' {
			return true
		}
	}
	return false
}

func addrListMatches(patterns []string, addr string) bool {
	low := strings.ToLower(strings.TrimSpace(addr))
	if low == "" {
		return false
	}
	for i := range patterns {
		if matchAutoPattern(patterns[i], low) {
			return true
		}
	}
	return false
}

func domListMatches(patterns []string, dom string) bool {
	low := strings.ToLower(strings.TrimSpace(dom))
	if low == "" {
		return false
	}
	for i := range patterns {
		if matchAutoPattern(patterns[i], low) {
			return true
		}
	}
	return false
}

func matchAutoPattern(pattern, target string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		return target == p[2:] || strings.HasSuffix(target, p[1:])
	}
	return p == target
}

func domainOfAddr(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[at+1:]))
}
