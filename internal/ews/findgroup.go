package ews

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/conversation"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

type sortOrderSpec struct {
	FieldOrders []fieldOrderSpec `xml:"FieldOrder"`
}

type fieldOrderSpec struct {
	Order    string                  `xml:"Order,attr"`
	FieldURI *oxews.PathToField      `xml:"FieldURI"`
	Extended *oxews.ExtendedFieldURI `xml:"ExtendedFieldURI"`
}

type groupBySpec struct {
	Order       string                  `xml:"Order,attr"`
	FieldURI    *oxews.PathToField      `xml:"FieldURI"`
	Extended    *oxews.ExtendedFieldURI `xml:"ExtendedFieldURI"`
	AggregateOn *aggregateOnSpec        `xml:"AggregateOn"`
}

type aggregateOnSpec struct {
	Aggregate string                  `xml:"Aggregate,attr"`
	FieldURI  *oxews.PathToField      `xml:"FieldURI"`
	Extended  *oxews.ExtendedFieldURI `xml:"ExtendedFieldURI"`
}

type distGroupBySpec struct {
	Order           string `xml:"Order,attr"`
	StandardGroupBy string `xml:"StandardGroupBy"`
}

type findGroupsWrap struct {
	GroupedItems []groupedItemsXML `xml:"http://schemas.microsoft.com/exchange/services/2006/types GroupedItems"`
}

type groupedItemsXML struct {
	GroupIndex string    `xml:"GroupIndex"`
	Items      itemsWrap `xml:"Items"`
}

type flatFindItem struct {
	msg  *oxews.Message
	mreq *oxews.MeetingRequest
	task *oxews.Task
	cal  *oxews.CalendarItem
	con  *oxews.Contact
	dl   *oxews.DistributionList
	base *oxews.Item
}

func flattenItemsWrap(w *itemsWrap) []flatFindItem {
	if w == nil {
		return nil
	}
	out := make([]flatFindItem, 0, countItemsWrap(w))
	for i := range w.Messages {
		out = append(out, flatFindItem{msg: &w.Messages[i]})
	}
	for i := range w.MeetingRequests {
		out = append(out, flatFindItem{mreq: &w.MeetingRequests[i]})
	}
	for i := range w.Tasks {
		out = append(out, flatFindItem{task: &w.Tasks[i]})
	}
	for i := range w.CalendarItems {
		out = append(out, flatFindItem{cal: &w.CalendarItems[i]})
	}
	for i := range w.Contacts {
		out = append(out, flatFindItem{con: &w.Contacts[i]})
	}
	for i := range w.DistributionLists {
		out = append(out, flatFindItem{dl: &w.DistributionLists[i]})
	}
	for i := range w.BaseItems {
		out = append(out, flatFindItem{base: &w.BaseItems[i]})
	}
	return out
}

func unflattenItemsWrap(items []flatFindItem) itemsWrap {
	var w itemsWrap
	for i := range items {
		it := items[i]
		switch {
		case it.msg != nil:
			w.Messages = append(w.Messages, *it.msg)
		case it.mreq != nil:
			w.MeetingRequests = append(w.MeetingRequests, *it.mreq)
		case it.task != nil:
			w.Tasks = append(w.Tasks, *it.task)
		case it.cal != nil:
			w.CalendarItems = append(w.CalendarItems, *it.cal)
		case it.con != nil:
			w.Contacts = append(w.Contacts, *it.con)
		case it.dl != nil:
			w.DistributionLists = append(w.DistributionLists, *it.dl)
		case it.base != nil:
			w.BaseItems = append(w.BaseItems, *it.base)
		}
	}
	return w
}

func countItemsWrap(w *itemsWrap) int {
	if w == nil {
		return 0
	}
	return len(w.Messages) + len(w.MeetingRequests) + len(w.Tasks) +
		len(w.CalendarItems) + len(w.Contacts) + len(w.DistributionLists) + len(w.BaseItems)
}

func (f flatFindItem) itemIDToken() string {
	switch {
	case f.msg != nil:
		return f.msg.ItemID.ID
	case f.mreq != nil:
		return f.mreq.ItemID.ID
	case f.task != nil:
		return f.task.ItemID.ID
	case f.cal != nil:
		return f.cal.ItemID.ID
	case f.con != nil:
		return f.con.ItemID.ID
	case f.dl != nil:
		return f.dl.ItemID.ID
	case f.base != nil:
		return f.base.ItemID.ID
	}
	return ""
}

func (f flatFindItem) fieldSortVal(uri string, ext *oxews.ExtendedFieldURI) (string, bool) {
	if ext != nil {
		return f.extSortVal(ext), false
	}
	switch {
	case f.msg != nil:
		return msgSortVal(*f.msg, uri)
	case f.mreq != nil:
		return mreqSortVal(*f.mreq, uri)
	case f.task != nil:
		return taskSortVal(*f.task, uri)
	case f.cal != nil:
		return calSortVal(*f.cal, uri)
	case f.con != nil:
		return contactSortVal(*f.con, uri)
	case f.dl != nil:
		return f.dl.Subject, false
	case f.base != nil:
		return f.base.Subject, false
	}
	return "", false
}

func msgSortVal(m oxews.Message, uri string) (string, bool) {
	return commonMsgSortVal(uri, m.Subject, m.DateTimeReceived, m.DateTimeSent, m.Importance, m.Sensitivity, m.ItemClass, m.Size, m.IsRead, m.HasAttachments, m.From)
}

func mreqSortVal(m oxews.MeetingRequest, uri string) (string, bool) {
	return commonMsgSortVal(uri, m.Subject, m.DateTimeReceived, m.DateTimeSent, m.Importance, m.Sensitivity, m.ItemClass, m.Size, m.IsRead, m.HasAttachments, m.From)
}

func commonMsgSortVal(uri, subj, recv, sent, imp, sens, class string, size int, read, hasAtt bool, from *oxews.Recipient) (string, bool) {
	switch uri {
	case fieldSubject:
		return subj, false
	case "conversation:ConversationTopic":
		return conversation.NormalizeSubject(subj), false
	case "item:DateTimeReceived":
		return recv, false
	case "item:DateTimeSent":
		return sent, false
	case "item:Size":
		return strconv.Itoa(size), true
	default:
		return commonMsgFlagSortVal(uri, imp, sens, class, read, hasAtt, from)
	}
}

func commonMsgFlagSortVal(uri, imp, sens, class string, read, hasAtt bool, from *oxews.Recipient) (string, bool) {
	switch uri {
	case fieldImportance:
		return strconv.Itoa(int(importanceValues[imp])), true
	case fieldSensitivity:
		return strconv.Itoa(int(sensitivityValues[sens])), true
	case fieldIsRead:
		return boolSortStr(read), false
	case "item:HasAttachments":
		return boolSortStr(hasAtt), false
	case "message:From", "message:Sender":
		if from != nil {
			return firstNonEmpty(from.Mailbox.EmailAddress, from.Mailbox.Name), false
		}
		return "", false
	}
	return class, false
}

func taskSortVal(t oxews.Task, uri string) (string, bool) {
	switch uri {
	case fieldSubject:
		return t.Subject, false
	case "task:DueDate":
		return t.DueDate, false
	case "task:StartDate":
		return t.StartDate, false
	case fieldImportance:
		return strconv.Itoa(int(importanceValues[t.Importance])), true
	}
	return t.Status, false
}

func calSortVal(c oxews.CalendarItem, uri string) (string, bool) {
	switch uri {
	case fieldSubject:
		return c.Subject, false
	case fieldStart:
		return c.Start, false
	case fieldEnd:
		return c.End, false
	case fieldLocation:
		return c.Location, false
	}
	return c.LegacyFreeBusyStatus, false
}

func contactSortVal(c oxews.Contact, uri string) (string, bool) {
	switch uri {
	case "contacts:FileAs":
		return c.FileAs, false
	case "contacts:DisplayName":
		return c.DisplayName, false
	case fieldSubject:
		return c.Subject, false
	}
	return firstNonEmpty(c.FileAs, c.DisplayName), false
}

func boolSortStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func (f flatFindItem) extSortVal(ext *oxews.ExtendedFieldURI) string {
	want, err := ext.Target()
	if err != nil {
		return ""
	}
	wantKey := want.Key()
	eps := f.extProps()
	for i := range eps {
		if t, tErr := eps[i].FieldURI.Target(); tErr == nil && t.Key() == wantKey {
			if eps[i].Values != nil && len(eps[i].Values.Value) > 0 {
				return eps[i].Values.Value[0]
			}
			if eps[i].Value != nil {
				return *eps[i].Value
			}
		}
	}
	return ""
}

func (f flatFindItem) extProps() []oxews.ExtendedProperty {
	switch {
	case f.msg != nil:
		return f.msg.ExtendedProperties
	case f.mreq != nil:
		return f.mreq.ExtendedProperties
	case f.task != nil:
		return f.task.ExtendedProperties
	case f.cal != nil:
		return f.cal.ExtendedProperties
	case f.con != nil:
		return f.con.ExtendedProperties
	case f.dl != nil:
		return f.dl.ExtendedProperties
	case f.base != nil:
		return f.base.ExtendedProperties
	}
	return nil
}

func applyFindSortAndGroup(st *objectstore.Store, root *findItemRoot, req findItemRequest) string {
	if root == nil {
		return ""
	}
	items := flattenItemsWrap(root.Items)
	if len(req.SortOrder.FieldOrdersSafe()) > 0 {
		sortFlatItems(items, req.SortOrder.FieldOrders)
	}
	if req.GroupBy != nil || req.DistinguishedGroupBy != nil {
		return applyFindGrouping(root, items, req)
	}
	if req.SeekToConditionPage != nil {
		return applySeekPaging(st, root, items, req.SeekToConditionPage)
	}
	if req.FractionalPage != nil {
		return applyFractionalPaging(root, items, req.FractionalPage)
	}
	wrapped := unflattenItemsWrap(items)
	root.Items = &wrapped
	pageFindRoot(root, req.IndexedPage)
	return ""
}

func (s *sortOrderSpec) FieldOrdersSafe() []fieldOrderSpec {
	if s == nil {
		return nil
	}
	return s.FieldOrders
}

func sortFlatItems(items []flatFindItem, orders []fieldOrderSpec) {
	slices.SortStableFunc(items, func(a, b flatFindItem) int {
		for i := range orders {
			ord := orders[i]
			uri := ""
			if ord.FieldURI != nil {
				uri = ord.FieldURI.URI
			}
			va, numA := a.fieldSortVal(uri, ord.Extended)
			vb, numB := b.fieldSortVal(uri, ord.Extended)
			res := compareFindVals(va, vb, numA && numB)
			if res == 0 {
				continue
			}
			if strings.EqualFold(ord.Order, "Descending") {
				return -res
			}
			return res
		}
		return 0
	})
}

func compareFindVals(a, b string, numeric bool) int {
	if numeric {
		na, e1 := strconv.ParseInt(a, 10, 64)
		nb, e2 := strconv.ParseInt(b, 10, 64)
		if e1 == nil && e2 == nil {
			return cmp.Compare(na, nb)
		}
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func applyFindGrouping(root *findItemRoot, items []flatFindItem, req findItemRequest) string {
	if req.GroupBy != nil && req.DistinguishedGroupBy != nil {
		return "ErrorInvalidArgument"
	}
	uri, ext, order := resolveGroupingKey(req.GroupBy, req.DistinguishedGroupBy)
	if uri == "" && ext == nil {
		return "ErrorInvalidArgument"
	}
	groups := buildItemGroups(items, uri, ext, order)
	totalItems := len(items)
	pagedGroups, totalGroups, from, to := pageGroupList(groups, req.IndexedPage)
	root.Groups = &findGroupsWrap{GroupedItems: pagedGroups}
	root.Items = nil
	root.TotalItemsInView = totalItems
	root.IncludesLastItemInRange = to == totalGroups
	if req.IndexedPage != nil {
		next := min(max(req.IndexedPage.Offset, 0), totalGroups) + to - from
		root.IndexedPagingOffset = &next
	}
	return ""
}

func resolveGroupingKey(gb *groupBySpec, dgb *distGroupBySpec) (uri string, ext *oxews.ExtendedFieldURI, order string) {
	if dgb != nil {
		if dgb.StandardGroupBy != "ConversationTopic" {
			return "", nil, ""
		}
		return "conversation:ConversationTopic", nil, dgb.Order
	}
	if gb.FieldURI != nil {
		uri = gb.FieldURI.URI
	}
	return uri, gb.Extended, gb.Order
}

func buildItemGroups(items []flatFindItem, uri string, ext *oxews.ExtendedFieldURI, order string) []groupedItemsXML {
	buckets := map[string][]flatFindItem{}
	var keys []string
	for i := range items {
		k, isNum := items[i].fieldSortVal(uri, ext)
		if isNum && k == "" {
			k = "0"
		}
		if len(buckets[k]) == 0 {
			keys = append(keys, k)
		}
		buckets[k] = append(buckets[k], items[i])
	}
	slices.SortFunc(keys, func(a, b string) int {
		res := strings.Compare(strings.ToLower(a), strings.ToLower(b))
		if strings.EqualFold(order, "Descending") {
			return -res
		}
		return res
	})
	groups := make([]groupedItemsXML, 0, len(keys))
	for i := range keys {
		k := keys[i]
		groups = append(groups, groupedItemsXML{
			GroupIndex: k,
			Items:      unflattenItemsWrap(buckets[k]),
		})
	}
	return groups
}

func pageGroupList(groups []groupedItemsXML, view *indexedPageView) ([]groupedItemsXML, int, int, int) {
	total := len(groups)
	from, to := view.window(total)
	return groups[from:to], total, from, to
}
