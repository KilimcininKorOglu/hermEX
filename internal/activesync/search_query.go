package activesync

import (
	"bytes"
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

type mailboxQuerySpec struct {
	folders []int64
	classes []string
	terms   []string
	after   *time.Time
	before  *time.Time
	read    *bool
	convID  []byte
}

func runStructuredMailboxSearch(st *objectstore.Store, query *wbxml.Node, deep bool) ([]searchHit, int) {
	if query == nil {
		return nil, srStoreReqInvalid
	}
	root := firstSearchExpr(query)
	if root == nil {
		return nil, srStoreOK
	}
	return evalSearchExpr(st, root, deep)
}

func firstSearchExpr(query *wbxml.Node) *wbxml.Node {
	for _, ch := range query.Children {
		if ch != nil {
			return ch
		}
	}
	return nil
}

func evalSearchExpr(st *objectstore.Store, node *wbxml.Node, deep bool) ([]searchHit, int) {
	switch node.Tag {
	case wbxml.SRAnd:
		return evalSearchAnd(st, node, deep)
	case wbxml.SROr:
		return evalSearchOr(st, node, deep)
	default:
		wrapped := wbxml.Elem(wbxml.SRAnd, node)
		return evalSearchAnd(st, wrapped, deep)
	}
}

func evalSearchOr(st *objectstore.Store, orNode *wbxml.Node, deep bool) ([]searchHit, int) {
	seen := map[string]searchHit{}
	for _, ch := range orNode.Children {
		hits, status := evalSearchExpr(st, ch, deep)
		if status != srStoreOK {
			return nil, status
		}
		for _, h := range hits {
			key := strconv.FormatInt(h.fid, 10) + ":" + strconv.FormatInt(h.m.ID, 10)
			seen[key] = h
		}
	}
	out := make([]searchHit, 0, len(seen))
	for _, h := range seen {
		out = append(out, h)
	}
	sortSearchHitsDesc(out)
	return out, srStoreOK
}

func evalSearchAnd(st *objectstore.Store, andNode *wbxml.Node, deep bool) ([]searchHit, int) {
	var spec mailboxQuerySpec
	var nested []*wbxml.Node
	for _, ch := range andNode.Children {
		if ch.Tag == wbxml.SRAnd || ch.Tag == wbxml.SROr {
			nested = append(nested, ch)
			continue
		}
		if status := collectAndCriterion(st, ch, deep, &spec); status != srStoreOK {
			return nil, status
		}
	}
	if !allowsMailSearchClass(spec.classes) {
		return nil, srStoreOK
	}
	hits := executeMailboxQuerySpec(st, spec)
	for _, sub := range nested {
		subHits, status := evalSearchExpr(st, sub, deep)
		if status != srStoreOK {
			return nil, status
		}
		hits = intersectSearchHits(hits, subHits)
	}
	sortSearchHitsDesc(hits)
	return hits, srStoreOK
}

func collectAndCriterion(st *objectstore.Store, ch *wbxml.Node, deep bool, spec *mailboxQuerySpec) int {
	switch ch.Tag {
	case wbxml.ASCollectionID:
		fids, ok := resolveASFolderIDs(st, strings.TrimSpace(ch.Text), deep)
		if !ok {
			return srStoreReqInvalid
		}
		spec.folders = mergeUniqueIDs(spec.folders, fids)
	case wbxml.ASClass:
		if cls := strings.TrimSpace(ch.Text); cls != "" {
			spec.classes = append(spec.classes, cls)
		}
	case wbxml.SRFreeText:
		spec.terms = append(spec.terms, strings.Fields(strings.ToLower(strings.TrimSpace(ch.Text)))...)
	case wbxml.SRGreaterThan, wbxml.SRLessThan:
		return applyDateRangeCriterion(ch, spec)
	case wbxml.SREqualTo:
		return applyEqualCriterion(ch, spec)
	case wbxml.SRConversationId:
		if len(ch.Opaque) > 0 {
			spec.convID = ch.Opaque
		}
	}
	return srStoreOK
}

func applyDateRangeCriterion(node *wbxml.Node, spec *mailboxQuerySpec) int {
	if node.Child(wbxml.EMDateReceived) == nil {
		return srStoreOK
	}
	tm, ok := parseEASISO(node.ChildText(wbxml.SRValue))
	if !ok {
		return srStoreReqInvalid
	}
	if node.Tag == wbxml.SRGreaterThan {
		next := tm.Add(time.Second)
		spec.after = &next
	} else {
		spec.before = &tm
	}
	return srStoreOK
}

func applyEqualCriterion(node *wbxml.Node, spec *mailboxQuerySpec) int {
	val := strings.TrimSpace(node.ChildText(wbxml.SRValue))
	if node.Child(wbxml.EMRead) != nil {
		b := val == "1"
		spec.read = &b
	}
	if cid := node.Child(wbxml.SRConversationId); cid != nil && len(cid.Opaque) > 0 {
		spec.convID = cid.Opaque
	}
	return srStoreOK
}

func allowsMailSearchClass(classes []string) bool {
	if len(classes) == 0 {
		return true
	}
	for _, c := range classes {
		if strings.EqualFold(c, syncClassEmail) || strings.EqualFold(c, syncClassSMS) {
			return true
		}
	}
	return false
}

func matchesSearchClasses(st *objectstore.Store, msgID int64, classes []string) bool {
	if len(classes) == 0 {
		return true
	}
	msgClass := messageSyncClass(st, msgID)
	for _, c := range classes {
		if strings.EqualFold(c, msgClass) {
			return true
		}
	}
	return false
}

func executeMailboxQuerySpec(st *objectstore.Store, spec mailboxQuerySpec) []searchHit {
	folders := spec.folders
	if len(folders) == 0 {
		all, ok := allASMailFolderIDs(st)
		if !ok || len(all) == 0 {
			return nil
		}
		folders = all
	}
	q := objectstore.SearchQuery{
		FolderIDs: folders,
		General:   spec.terms,
		Read:      spec.read,
		After:     spec.after,
		Before:    spec.before,
	}
	res, err := st.SearchMessages(context.Background(), q)
	if err != nil {
		return nil
	}
	hits := make([]searchHit, 0, len(res.Hits))
	for _, h := range res.Hits {
		if !matchesSearchClasses(st, h.Message.ID, spec.classes) {
			continue
		}
		if len(spec.convID) > 0 && !messageMatchesConvID(st, h, spec.convID) {
			continue
		}
		hits = append(hits, searchHit{fid: h.FolderID, m: h.Message})
	}
	return hits
}

func messageMatchesConvID(st *objectstore.Store, h objectstore.SearchHit, want []byte) bool {
	raw, err := st.GetMessageRaw(h.FolderID, h.Message.UID)
	if err != nil {
		return false
	}
	gotID, gotIdx := messageConversation(st, h.Message.ID, raw, h.Message.InternalDate)
	return len(gotIdx) >= 22 && bytes.Equal(gotID, want)
}

func mergeUniqueIDs(dst, add []int64) []int64 {
	seen := make(map[int64]bool, len(dst)+len(add))
	out := make([]int64, 0, len(dst)+len(add))
	for _, id := range dst {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range add {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func intersectSearchHits(a, b []searchHit) []searchHit {
	inB := make(map[string]bool, len(b))
	for _, h := range b {
		inB[strconv.FormatInt(h.fid, 10)+":"+strconv.FormatInt(h.m.ID, 10)] = true
	}
	var out []searchHit
	for _, h := range a {
		if inB[strconv.FormatInt(h.fid, 10)+":"+strconv.FormatInt(h.m.ID, 10)] {
			out = append(out, h)
		}
	}
	return out
}

func sortSearchHitsDesc(hits []searchHit) {
	sort.Slice(hits, func(i, j int) bool {
		if !hits[i].m.InternalDate.Equal(hits[j].m.InternalDate) {
			return hits[i].m.InternalDate.After(hits[j].m.InternalDate)
		}
		return hits[i].m.UID > hits[j].m.UID
	})
}
