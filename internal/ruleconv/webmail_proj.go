package ruleconv

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

var builtinWebmailSlugs = map[int64]string{
	mapi.PrivateFIDInbox:        "inbox",
	mapi.PrivateFIDSentItems:    "sent",
	mapi.PrivateFIDDraft:        "drafts",
	mapi.PrivateFIDDeletedItems: "trash",
	mapi.PrivateFIDJunk:         "spam",
	mapi.PrivateFIDArchive:      "archive",
	mapi.PrivateFIDSnoozed:      "snoozed",
}

func webmailFolderSlug(fid int64) string {
	if s, ok := builtinWebmailSlugs[fid]; ok {
		return s
	}
	return "f" + strconv.FormatInt(fid, 10)
}

func randomFilterID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "sieve001"
	}
	return hex.EncodeToString(b[:])
}

func buildWebmailFilter(name string, priority int, cond mapi.Restriction, blocks []mapi.ActionBlock, stopAfter bool) *WebmailFilter {
	matchAll, conds, exc, condOK := extractWebmailConditions(cond)
	if !condOK {
		return nil
	}
	acts := extractWebmailActions(blocks, stopAfter)
	if len(acts) == 0 {
		return nil
	}
	if len(conds) == 0 && len(exc) == 0 {
		conds = []WebmailFilterCond{{Field: "subject", Operator: "contains", Value: ""}}
	}
	return &WebmailFilter{
		ID:         randomFilterID(),
		Name:       name,
		Enabled:    true,
		MatchAll:   matchAll,
		Conditions: conds,
		Exceptions: exc,
		Actions:    acts,
		Priority:   priority,
	}
}

func extractWebmailConditions(r mapi.Restriction) (matchAll bool, conds, exc []WebmailFilterCond, ok bool) {
	if isMatchAllRes(r) || r.Type == mapi.ResNull {
		return true, nil, nil, true
	}
	if r.Type == mapi.ResNot {
		inner, isRes := r.Value.(mapi.Restriction)
		ok = isRes && appendWebmailLeaves(inner, &exc)
		return true, nil, exc, ok
	}
	if r.Type == mapi.ResAnd {
		return extractWebmailAndGroup(r.Value)
	}
	if r.Type == mapi.ResOr {
		return extractWebmailOrGroup(r.Value)
	}
	ok = appendWebmailLeaves(r, &conds)
	return true, conds, nil, ok
}

func extractWebmailAndGroup(raw any) (matchAll bool, conds, exc []WebmailFilterCond, ok bool) {
	kids, isKids := raw.([]mapi.Restriction)
	if !isKids {
		return true, nil, nil, false
	}
	return extractAndGroupConditions(kids)
}

func extractWebmailOrGroup(raw any) (matchAll bool, conds, exc []WebmailFilterCond, ok bool) {
	kids, isKids := raw.([]mapi.Restriction)
	if !isKids || !appendWebmailKidList(kids, &conds) {
		return false, nil, nil, false
	}
	return false, conds, nil, true
}

func extractAndGroupConditions(kids []mapi.Restriction) (matchAll bool, conds, exc []WebmailFilterCond, ok bool) {
	matchAll = true
	for _, k := range kids {
		if k.Type == mapi.ResNot {
			inner, isRes := k.Value.(mapi.Restriction)
			if !isRes || !appendWebmailLeaves(inner, &exc) {
				return true, nil, nil, false
			}
			continue
		}
		if k.Type == mapi.ResOr && len(conds) == 0 {
			orKids, isKids := k.Value.([]mapi.Restriction)
			if !isKids || !appendWebmailKidList(orKids, &conds) {
				return false, nil, nil, false
			}
			matchAll = false
			continue
		}
		if !appendWebmailLeaves(k, &conds) {
			return true, nil, nil, false
		}
	}
	return matchAll, conds, exc, true
}

func appendWebmailKidList(kids []mapi.Restriction, dst *[]WebmailFilterCond) bool {
	for _, k := range kids {
		if !appendWebmailLeaves(k, dst) {
			return false
		}
	}
	return true
}

func appendWebmailLeaves(r mapi.Restriction, dst *[]WebmailFilterCond) bool {
	switch r.Type {
	case mapi.ResContent:
		cr, ok := r.Value.(mapi.ContentRestriction)
		return ok && appendWebmailContentCond(cr, dst)
	case mapi.ResProperty:
		pr, ok := r.Value.(mapi.PropertyRestriction)
		return ok && appendWebmailPropCond(pr, dst)
	case mapi.ResAnd:
		kids, ok := r.Value.([]mapi.Restriction)
		return ok && appendWebmailKidList(kids, dst)
	default:
		return false
	}
}

func appendWebmailContentCond(cr mapi.ContentRestriction, dst *[]WebmailFilterCond) bool {
	val, ok := cr.PropVal.Value.(string)
	if !ok {
		return false
	}
	op := "contains"
	if cr.FuzzyLevel&0x0000FFFF == 0 {
		op = "equals"
	}
	switch cr.PropTag {
	case mapi.PrSubject:
		*dst = append(*dst, WebmailFilterCond{Field: "subject", Operator: op, Value: val})
		return true
	case mapi.PrSenderSmtpAddress:
		*dst = append(*dst, WebmailFilterCond{Field: "from", Operator: op, Value: val})
		return true
	case mapi.PrDisplayTo:
		*dst = append(*dst, WebmailFilterCond{Field: "to", Operator: op, Value: val})
		return true
	case mapi.PrDisplayCc:
		*dst = append(*dst, WebmailFilterCond{Field: "cc", Operator: op, Value: val})
		return true
	case mapi.PrBody:
		*dst = append(*dst, WebmailFilterCond{Field: "body", Operator: op, Value: val})
		return true
	case mapi.PrTransportMessageHeaders:
		*dst = append(*dst, WebmailFilterCond{Field: "header", Operator: op, Value: val})
		return true
	}
	return false
}

func appendWebmailPropCond(pr mapi.PropertyRestriction, dst *[]WebmailFilterCond) bool {
	if pr.Relop == mapi.RelopRE {
		return false
	}
	switch pr.PropTag {
	case mapi.PrImportance:
		return appendWebmailEnumCond(pr, "importance", importanceName, dst)
	case mapi.PrSensitivity:
		return appendWebmailEnumCond(pr, "sensitivity", sensitivityWebmailName, dst)
	case mapi.PrMessageSize:
		return appendWebmailSizeCond(pr, dst)
	case mapi.PrFlagStatus:
		*dst = append(*dst, WebmailFilterCond{Field: "flag", Operator: "equals", Value: "1"})
		return true
	}
	return false
}

func appendWebmailEnumCond(pr mapi.PropertyRestriction, field string, mapName func(int) string, dst *[]WebmailFilterCond) bool {
	lvl, ok := toInt64Val(pr.PropVal.Value)
	if !ok || pr.Relop != mapi.RelopEQ {
		return false
	}
	*dst = append(*dst, WebmailFilterCond{Field: field, Operator: "equals", Value: mapName(int(lvl))})
	return true
}

func appendWebmailSizeCond(pr mapi.PropertyRestriction, dst *[]WebmailFilterCond) bool {
	sz, ok := toInt64Val(pr.PropVal.Value)
	if !ok || (pr.Relop != mapi.RelopGE && pr.Relop != mapi.RelopGT) {
		return false
	}
	*dst = append(*dst, WebmailFilterCond{Field: "size", Operator: "contains", Value: strconv.FormatInt(sz, 10)})
	return true
}

func sensitivityWebmailName(lvl int) string {
	switch lvl {
	case mapi.SensitivityPersonal:
		return "personal"
	case mapi.SensitivityPrivate:
		return "private"
	case mapi.SensitivityConfidential:
		return "confidential"
	default:
		return "normal"
	}
}

func extractWebmailActions(blocks []mapi.ActionBlock, stopAfter bool) []WebmailFilterAction {
	var acts []WebmailFilterAction
	for i := range blocks {
		appendWebmailActionBlock(blocks[i], &acts)
	}
	if stopAfter {
		acts = append(acts, WebmailFilterAction{Type: "stop"})
	}
	return acts
}

func appendWebmailActionBlock(b mapi.ActionBlock, dst *[]WebmailFilterAction) {
	switch b.Type {
	case mapi.OpMove, mapi.OpCopy:
		appendMoveCopyWebmailAction(b, dst)
	case mapi.OpDelete:
		*dst = append(*dst, WebmailFilterAction{Type: "delete"})
	case mapi.OpMarkAsRead:
		*dst = append(*dst, WebmailFilterAction{Type: "markRead"})
	case mapi.OpForward:
		appendForwardWebmailAction(b, dst)
	case mapi.OpTag:
		appendTagWebmailAction(b.Data, dst)
	case mapi.OpDeferAction:
		appendDeferWebmailAction(b.Data, dst)
	}
}

func appendMoveCopyWebmailAction(b mapi.ActionBlock, dst *[]WebmailFilterAction) {
	mc, ok := b.Data.(mapi.MoveCopyAction)
	if !ok {
		return
	}
	svr, ok := mc.FolderEID.(mapi.SVREID)
	if !ok {
		return
	}
	// #nosec G115 -- SQLite folder_id fits in signed int64
	slug := webmailFolderSlug(int64(svr.FolderID))
	kind := "moveToFolder"
	if b.Type == mapi.OpCopy {
		kind = "copyToFolder"
	}
	*dst = append(*dst, WebmailFilterAction{Type: kind, Target: slug})
}

func appendForwardWebmailAction(b mapi.ActionBlock, dst *[]WebmailFilterAction) {
	fd, ok := b.Data.(mapi.ForwardDelegateAction)
	if !ok {
		return
	}
	kind := "redirect"
	if b.Flavor&mapi.ForwardFlavorAttachment != 0 {
		kind = "forwardAsAttachment"
	}
	for _, rb := range fd.Recipients {
		if addr := extractSMTPRecipient(rb); addr != "" {
			*dst = append(*dst, WebmailFilterAction{Type: kind, ForwardTo: addr})
		}
	}
}

func appendTagWebmailAction(data any, dst *[]WebmailFilterAction) {
	tv, ok := data.(mapi.TaggedPropVal)
	if !ok {
		return
	}
	if tv.Tag == mapi.PrFlagStatus {
		*dst = append(*dst, WebmailFilterAction{Type: "flag"})
		return
	}
	if tv.Tag == mapi.PrImportance {
		*dst = append(*dst, WebmailFilterAction{Type: "markImportant"})
		return
	}
	if cats, isCats := tv.Value.([]string); isCats && len(cats) > 0 {
		*dst = append(*dst, WebmailFilterAction{Type: "categorize", Target: strings.Join(cats, ", ")})
	}
}

func appendDeferWebmailAction(data any, dst *[]WebmailFilterAction) {
	p, ok := data.([]byte)
	if !ok || len(p) == 0 {
		return
	}
	switch p[0] {
	case 'R':
		*dst = append(*dst, WebmailFilterAction{Type: "reject", Message: string(p[1:])})
	case 'V':
		*dst = append(*dst, WebmailFilterAction{Type: "vacation", Message: string(p[1:])})
	}
}

// ProjectRulesToWebmailFilters builds Webmail UI filter projections from existing
// objectstore.Rule rows so SyncWebmailFilters stays consistent across callers.
func ProjectRulesToWebmailFilters(rules []objectstore.Rule) []WebmailFilter {
	sorted := sortRulesBySequence(rules)
	out := make([]WebmailFilter, 0, len(sorted))
	for i := range sorted {
		r := sorted[i]
		wf := buildWebmailFilter(r.Name, i, r.Condition, r.Actions.Blocks, r.State&mapi.RuleStateExitLevel != 0)
		if wf != nil {
			out = append(out, *wf)
		}
	}
	return out
}
