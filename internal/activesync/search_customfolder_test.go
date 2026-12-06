package activesync

import (
	"strconv"
	"testing"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func seedNestedASFolder(t *testing.T, dir string) (string, string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	proj, err := st.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := st.CreateFolder(&proj, "Q4")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: lead@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Nested Project Brief\r\n\r\nActiveSyncDeepNeedle text.\r\n")
	if _, err := st.AppendMessage(sub, raw, time.Date(2026, 6, 20, 10, 0, 0, 0, time.UTC), 0); err != nil {
		t.Fatal(err)
	}
	return strconv.FormatInt(proj, 10), strconv.FormatInt(sub, 10)
}

func mailboxScopedSearchReq(freetext, collID string, deep bool) *wbxml.Node {
	andKids := []*wbxml.Node{wbxml.Str(wbxml.SRFreeText, freetext)}
	if collID != "" {
		andKids = append(andKids, wbxml.Str(wbxml.ASCollectionID, collID))
	}
	storeKids := []*wbxml.Node{
		wbxml.Str(wbxml.SRName, "Mailbox"),
		wbxml.Elem(wbxml.SRQuery, wbxml.Elem(wbxml.SRAnd, andKids...)),
	}
	if deep {
		storeKids = append(storeKids, wbxml.Elem(wbxml.SROptions, wbxml.Elem(wbxml.SRDeepTraversal)))
	}
	return wbxml.Elem(wbxml.SRSearch, wbxml.Elem(wbxml.SRStore, storeKids...))
}

func findScopedReq(freetext, collID string, deep bool) *wbxml.Node {
	queryKids := []*wbxml.Node{wbxml.Str(wbxml.FNDFreeText, freetext)}
	if collID != "" {
		queryKids = append(queryKids, wbxml.Str(wbxml.ASCollectionID, collID))
	}
	mbxKids := []*wbxml.Node{wbxml.Elem(wbxml.FNDQuery, queryKids...)}
	if deep {
		mbxKids = append(mbxKids, wbxml.Elem(wbxml.FNDOptions, wbxml.Elem(wbxml.FNDDeepTraversal)))
	}
	return wbxml.Elem(wbxml.FNDFind,
		wbxml.Elem(wbxml.FNDExecuteSearch,
			wbxml.Elem(wbxml.FNDMailboxSearchCriterion, mbxKids...)))
}

func TestActiveSyncSearchAndFindCustomFoldersAndDeepTraversal(t *testing.T) {
	ts, dir := seededServer(t)
	projID, subID := seedNestedASFolder(t, dir)

	// Mailbox-wide search without CollectionId scans nested custom folders.
	_, allRoot := postCommand(t, ts, "Search", mailboxSearchReq("ActiveSyncDeepNeedle"))
	allStore := searchStore(t, allRoot)
	wantEq(t, "unscoped nested search Total", allStore.ChildText(wbxml.SRTotal), "1")
	wantEq(t, "unscoped nested search CollectionId", allStore.Child(wbxml.SRResult).ChildText(wbxml.ASCollectionID), subID)

	// Scoped to parent without DeepTraversal misses nested child folder.
	_, shallowRoot := postCommand(t, ts, "Search", mailboxScopedSearchReq("ActiveSyncDeepNeedle", projID, false))
	wantEq(t, "shallow Search Total", searchStore(t, shallowRoot).ChildText(wbxml.SRTotal), "")

	// Scoped to parent WITH DeepTraversal finds nested child folder.
	_, deepRoot := postCommand(t, ts, "Search", mailboxScopedSearchReq("ActiveSyncDeepNeedle", projID, true))
	wantEq(t, "deep Search Total", searchStore(t, deepRoot).ChildText(wbxml.SRTotal), "1")

	// Find mirrors the same DeepTraversal behavior.
	_, shallowFind := postCommand(t, ts, "Find", findScopedReq("ActiveSyncDeepNeedle", projID, false))
	wantEq(t, "shallow Find Total", findResponse(t, shallowFind).ChildText(wbxml.FNDTotal), "")

	_, deepFind := postCommand(t, ts, "Find", findScopedReq("ActiveSyncDeepNeedle", projID, true))
	wantEq(t, "deep Find Total", findResponse(t, deepFind).ChildText(wbxml.FNDTotal), "1")
}
