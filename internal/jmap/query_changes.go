package jmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"hermex/internal/objectstore"
)

type queryAddedItem struct {
	ID    string `json:"id"`
	Index int    `json:"index"`
}

func computeQueryHash(entityType string, args map[string]any) string {
	canonical := map[string]any{
		"entityType":         entityType,
		"filter":             args["filter"],
		"sort":               args["sort"],
		"collapseThreads":    args["collapseThreads"],
		"collapseDuplicates": args["collapseDuplicates"],
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return entityType
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func saveQuerySnapshot(st *objectstore.Store, entityType string, args map[string]any, queryState string, allIDs []string) {
	if st == nil || queryState == "" {
		return
	}
	if err := saveQuerySnapshotStrict(st, entityType, args, queryState, allIDs); err != nil {
		return
	}
}

func saveQuerySnapshotStrict(st *objectstore.Store, entityType string, args map[string]any, queryState string, allIDs []string) error {
	return st.SaveJMAPQuerySnapshot(objectstore.JMAPQuerySnapshot{
		EntityType: entityType,
		QueryHash:  computeQueryHash(entityType, args),
		QueryState: queryState,
		IDs:        nonNilStrings(allIDs),
		Total:      len(allIDs),
	})
}

func runQueryChanges(
	ctx *methodCtx,
	st *objectstore.Store,
	reqAcct, entityType string,
	args map[string]any,
	currentIDs []string,
) (string, any, *SetError) {
	sinceQS := asString(args["sinceQueryState"])
	if sinceQS == "" {
		return "", nil, &SetError{Type: "invalidArguments", Description: "sinceQueryState is required"}
	}
	qHash := computeQueryHash(entityType, args)
	snap, found, err := st.GetJMAPQuerySnapshot(entityType, qHash, sinceQS)
	if err != nil || !found {
		return "", nil, &SetError{Type: "cannotCalculateChanges", Description: "query snapshot unavailable"}
	}
	removed, added := computeQueryDelta(snap.IDs, currentIDs)
	removed, added = applyUpToIDFilter(removed, added, snap.IDs, currentIDs, asString(args["upToId"]))
	maxChanges := asInt(args["maxChanges"], 0)
	if maxChanges > 0 && len(removed)+len(added) > maxChanges {
		return "", nil, &SetError{Type: "tooManyChanges", Description: "query changes exceed maxChanges"}
	}
	newQS := stateToken(st, entityType)
	if err := saveQuerySnapshotStrict(st, entityType, args, newQS, currentIDs); err != nil {
		ctx.srv.logErr("jmap.query_snapshot", err)
	}
	res := map[string]any{
		"accountId":     resolvedAccountID(ctx.caller, reqAcct),
		"oldQueryState": sinceQS,
		"newQueryState": newQS,
		"removed":       nonNilStrings(removed),
		"added":         nonNilAddedItems(added),
	}
	if calcTotal, _ := asBool(args["calculateTotal"]); calcTotal {
		res["total"] = len(currentIDs)
	} else {
		res["total"] = len(currentIDs)
	}
	return entityType + "/queryChanges", res, nil
}

func computeQueryDelta(oldIDs, newIDs []string) ([]string, []queryAddedItem) {
	keep := longestCommonOrderKeepSet(oldIDs, newIDs)
	var removed []string
	for i := range oldIDs {
		if !keep[oldIDs[i]] {
			removed = append(removed, oldIDs[i])
		}
	}
	var added []queryAddedItem
	for i := range newIDs {
		if !keep[newIDs[i]] {
			added = append(added, queryAddedItem{ID: newIDs[i], Index: i})
		}
	}
	return removed, added
}

// longestCommonOrderKeepSet selects a strictly increasing subsequence of oldIDs
// inside newIDs so removing everything not in keep and splicing everything in
// newIDs not in keep reproduces newIDs identically.
func longestCommonOrderKeepSet(oldIDs, newIDs []string) map[string]bool {
	newPos := make(map[string]int, len(newIDs))
	for i := range newIDs {
		newPos[newIDs[i]] = i
	}
	type pair struct {
		id  string
		pos int
	}
	var common []pair
	for i := range oldIDs {
		if p, ok := newPos[oldIDs[i]]; ok {
			common = append(common, pair{id: oldIDs[i], pos: p})
		}
	}
	if len(common) == 0 {
		return map[string]bool{}
	}
	posSeq := make([]int, len(common))
	for i := range common {
		posSeq[i] = common[i].pos
	}
	lisIndices := longestIncreasingIndices(posSeq)
	keep := make(map[string]bool, len(lisIndices))
	for i := range lisIndices {
		keep[common[lisIndices[i]].id] = true
	}
	return keep
}

func longestIncreasingIndices(nums []int) []int {
	n := len(nums)
	if n == 0 {
		return nil
	}
	tails := make([]int, 0, n)
	prev := make([]int, n)
	for i := range prev {
		prev[i] = -1
	}
	for i, v := range nums {
		idx := lowerBoundTailIndex(tails, nums, v)
		if idx > 0 {
			prev[i] = tails[idx-1]
		}
		if idx == len(tails) {
			tails = append(tails, i)
		} else {
			tails[idx] = i
		}
	}
	res := make([]int, 0, len(tails))
	for cur := tails[len(tails)-1]; cur != -1; cur = prev[cur] {
		res = append(res, cur)
	}
	slices.Reverse(res)
	return res
}

func lowerBoundTailIndex(tails, nums []int, target int) int {
	lo, hi := 0, len(tails)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if nums[tails[mid]] < target {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

func applyUpToIDFilter(
	removed []string,
	added []queryAddedItem,
	oldIDs, newIDs []string,
	upToID string,
) ([]string, []queryAddedItem) {
	if upToID == "" {
		return removed, added
	}
	maxNewIdx := slices.Index(newIDs, upToID)
	if maxNewIdx < 0 {
		return removed, added
	}
	oldPos := make(map[string]int, len(oldIDs))
	for i := range oldIDs {
		oldPos[oldIDs[i]] = i
	}
	maxOldIdx, ok := oldPos[upToID]
	var keptRemoved []string
	for i := range removed {
		if !ok || oldPos[removed[i]] <= maxOldIdx {
			keptRemoved = append(keptRemoved, removed[i])
		}
	}
	var keptAdded []queryAddedItem
	for i := range added {
		if added[i].Index <= maxNewIdx {
			keptAdded = append(keptAdded, added[i])
		}
	}
	return keptRemoved, keptAdded
}

func nonNilAddedItems(in []queryAddedItem) []queryAddedItem {
	if in == nil {
		return []queryAddedItem{}
	}
	return in
}
