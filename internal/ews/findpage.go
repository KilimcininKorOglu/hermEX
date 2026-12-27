package ews

import (
	"slices"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

// maxFindItems is the most items one FindItem returns, Exchange's
// EWSFindCountLimit default. A larger view is answered with its first page and
// IncludesLastItemInRange false, so the client pages on.
const maxFindItems = 1000

// indexedPageView is the IndexedPageItemView of a FindItem request
// ([MS-OXWSSRCH] 2.2.4.6): MaxEntriesReturned items starting Offset items from
// the BasePoint (Beginning or End).
type indexedPageView struct {
	MaxEntries int    `xml:"MaxEntriesReturned,attr"`
	Offset     int    `xml:"Offset,attr"`
	BasePoint  string `xml:"BasePoint,attr"`
}

type fractionalPageView struct {
	MaxEntries  int `xml:"MaxEntriesReturned,attr"`
	Numerator   int `xml:"Numerator,attr"`
	Denominator int `xml:"Denominator,attr"`
}

type seekToPageView struct {
	MaxEntries int               `xml:"MaxEntriesReturned,attr"`
	BasePoint  string            `xml:"BasePoint,attr"`
	Condition  oxews.Restriction `xml:"Condition"`
}

// window returns the half-open range [from, to) of a total-item view that the
// page selects, clamped to the view and to maxFindItems. A nil view is the
// first maxFindItems items.
func (v *indexedPageView) window(total int) (from, to int) {
	size := maxFindItems
	if v == nil {
		return 0, min(total, size)
	}
	if v.MaxEntries > 0 {
		size = min(v.MaxEntries, maxFindItems)
	}
	offset := max(v.Offset, 0)
	if v.BasePoint == "End" {
		to = max(total-offset, 0)
		return max(to-size, 0), to
	}
	from = min(offset, total)
	return from, min(from+size, total)
}

// pageFindRoot slices a FindItem answer sequentially across all item slices
// to the requested page window and sets the paging attributes.
func pageFindRoot(root *findItemRoot, view *indexedPageView) {
	if root.Items == nil {
		root.Items = &itemsWrap{}
	}
	it := root.Items
	total := countItemsWrap(it)
	from, to := view.window(total)
	cursor := pageCursor{from: from, to: to}
	it.Messages = cutWindow(&cursor, it.Messages)
	it.MeetingRequests = cutWindow(&cursor, it.MeetingRequests)
	it.Tasks = cutWindow(&cursor, it.Tasks)
	it.CalendarItems = cutWindow(&cursor, it.CalendarItems)
	it.Contacts = cutWindow(&cursor, it.Contacts)
	it.DistributionLists = cutWindow(&cursor, it.DistributionLists)
	it.BaseItems = cutWindow(&cursor, it.BaseItems)
	root.TotalItemsInView = total
	root.IncludesLastItemInRange = to == total
	if view != nil {
		if view.BasePoint == "End" {
			root.IncludesLastItemInRange = from == 0
		}
		// The next page starts past this one, counted from the same base point.
		next := min(max(view.Offset, 0), total) + to - from
		root.IndexedPagingOffset = &next
	}
}

func applyFractionalPaging(root *findItemRoot, items []flatFindItem, v *fractionalPageView) string {
	if v.Denominator <= 0 || v.Numerator < 0 || v.Numerator > v.Denominator {
		return "ErrorInvalidFractionalPagingParameters"
	}
	total := len(items)
	size := clampedPageSize(v.MaxEntries)
	offset := 0
	if total > 0 && v.Denominator > 0 {
		offset = min((total*v.Numerator)/v.Denominator, total)
	}
	to := min(offset+size, total)
	wrapped := unflattenItemsWrap(items[offset:to])
	root.Items = &wrapped
	root.NumeratorOffset = &offset
	root.AbsoluteDenominator = &total
	root.TotalItemsInView = total
	root.IncludesLastItemInRange = to == total
	return ""
}

func applySeekPaging(st *objectstore.Store, root *findItemRoot, items []flatFindItem, v *seekToPageView) string {
	filter, code := restrictionReader{st: st}.read(&v.Condition)
	if code != "" {
		return code
	}
	ids := make([]int64, 0, len(items))
	idByToken := make(map[string]int64, len(items))
	for i := range items {
		tok := items[i].itemIDToken()
		if dec, err := oxews.DecodeAnyItemID(tok); err == nil {
			ids = append(ids, dec.MessageID)
			idByToken[tok] = dec.MessageID
		}
	}
	matched, err := st.MatchMessages(ids, *filter)
	if err != nil {
		return "ErrorInternalServerError"
	}
	from, to, last := seekSliceBounds(items, idByToken, matched, v)
	wrapped := unflattenItemsWrap(items[from:to])
	root.Items = &wrapped
	root.TotalItemsInView = len(items)
	root.IncludesLastItemInRange = last
	next := to
	root.IndexedPagingOffset = &next
	return ""
}

func seekSliceBounds(items []flatFindItem, idByToken map[string]int64, matched map[int64]bool, v *seekToPageView) (from, to int, last bool) {
	size := clampedPageSize(v.MaxEntries)
	if strings.EqualFold(v.BasePoint, "End") {
		lastIdx := -1
		for i, it := range slices.Backward(items) {
			if matched[idByToken[it.itemIDToken()]] {
				lastIdx = i
				break
			}
		}
		if lastIdx < 0 {
			return 0, 0, true
		}
		to = lastIdx + 1
		from = max(to-size, 0)
		return from, to, from == 0
	}
	firstIdx := -1
	for i := range items {
		if matched[idByToken[items[i].itemIDToken()]] {
			firstIdx = i
			break
		}
	}
	if firstIdx < 0 {
		return 0, 0, true
	}
	from = firstIdx
	to = min(from+size, len(items))
	return from, to, to == len(items)
}

func clampedPageSize(maxEntries int) int {
	if maxEntries > 0 {
		return min(maxEntries, maxFindItems)
	}
	return maxFindItems
}

type pageCursor struct {
	pos  int
	from int
	to   int
}

// cutWindow returns the portion of s overlapping [c.from, c.to) starting at
// c.pos, advancing c.pos by len(s). Empty slices are returned unchanged.
func cutWindow[T any](c *pageCursor, s []T) []T {
	n := len(s)
	if n == 0 {
		return s
	}
	start := min(max(c.from-c.pos, 0), n)
	end := min(max(c.to-c.pos, 0), n)
	c.pos += n
	if start >= end {
		return nil
	}
	return s[start:end]
}
