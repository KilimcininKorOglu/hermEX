package ews

import (
	"encoding/xml"
	"strings"

	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type queryStringSpec struct {
	ResetCache           bool   `xml:"ResetCache,attr"`
	ReturnHighlightTerms bool   `xml:"ReturnHighlightTerms,attr"`
	ReturnDeletedItems   bool   `xml:"ReturnDeletedItems,attr"`
	Text                 string `xml:",chardata"`
}

type highlightTermXML struct {
	XMLName xml.Name `xml:"http://schemas.microsoft.com/exchange/services/2006/types Term"`
	Scope   string   `xml:"Scope"`
	Value   string   `xml:"Value"`
}

func validFindTraversal(tr string) (string, bool) {
	if tr == "" {
		return "Shallow", true
	}
	switch tr {
	case "Shallow", "SoftDeleted", "Associated":
		return tr, true
	}
	return "", false
}

func compileFindAQS(qs *queryStringSpec, hasRestriction bool) (*kql.Query, []highlightTermXML, string) {
	if qs == nil || strings.TrimSpace(qs.Text) == "" {
		return nil, nil, ""
	}
	if hasRestriction {
		return nil, nil, "ErrorInvalidArgument"
	}
	q, err := kql.Parse(qs.Text)
	if err != nil {
		return nil, nil, "ErrorInvalidArgument"
	}
	var terms []highlightTermXML
	if qs.ReturnHighlightTerms {
		terms = extractHighlightTerms(q)
	}
	return q, terms, ""
}

func extractHighlightTerms(q *kql.Query) []highlightTermXML {
	seen := map[string]bool{}
	var out []highlightTermXML
	for i := range q.Keywords {
		kw := strings.TrimSpace(q.Keywords[i])
		low := strings.ToLower(kw)
		if kw == "" || seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, highlightTermXML{Scope: "All", Value: kw})
	}
	if len(out) == 0 && strings.TrimSpace(q.Raw) != "" {
		out = append(out, highlightTermXML{Scope: "All", Value: strings.TrimSpace(q.Raw)})
	}
	return out
}

func matchesAQSMessage(st *objectstore.Store, fid, msgID int64, info *objectstore.MessageInfo, q *kql.Query) bool {
	if q == nil {
		return true
	}
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return false
	}
	doc := buildFindKQLDoc(st, fid, msgID, msg, info)
	return q.Matches(doc)
}

func buildFindKQLDoc(st *objectstore.Store, fid, msgID int64, msg *oxcmail.Message, info *objectstore.MessageInfo) kql.Document {
	impVal := int32(1)
	if impPtr := optionalLong(msg.Props, mapi.PrImportance); impPtr != nil {
		impVal = *impPtr
	}
	doc := kql.Document{
		Subject:         strProp(msg.Props, mapi.PrSubject),
		Sender:          firstNonEmpty(strProp(msg.Props, mapi.PrSenderSmtpAddress), strProp(msg.Props, mapi.PrSenderName)),
		Body:            firstNonEmpty(strProp(msg.Props, mapi.PrBody), stripHTMLSimple(msg.Props)),
		HasAttachment:   len(msg.Attachments) > 0,
		SentTime:        ntTime(msg.Props, mapi.PrClientSubmitTime),
		ReceivedTime:    ntTime(msg.Props, mapi.PrMessageDeliveryTime),
		ItemClass:       itemClass(msg.Props),
		Kind:            kindForClass(itemClass(msg.Props)),
		Importance:      kqlImportanceName(impVal),
		Flagged:         longProp(msg.Props, mapi.PrFlagStatus) == objectstore.FlagStatusFlagged,
		MessageID:       strProp(msg.Props, mapi.PrInternetMessageID),
		AttachmentNames: attachmentNamesJoined(msg.Attachments),
	}
	doc.RcptTo, doc.RcptCc, doc.RcptBcc = joinRecipientClasses(msg.Recipients)
	if cats, err := st.GetCategories(msgID); err == nil && len(cats) > 0 {
		doc.Categories = strings.Join(cats, " ")
	}
	if info != nil {
		applyInfoToKQLDoc(st, fid, info, &doc)
	}
	return doc
}

func applyInfoToKQLDoc(st *objectstore.Store, fid int64, info *objectstore.MessageInfo, doc *kql.Document) {
	doc.Read = info.Flags&objectstore.FlagSeen != 0
	doc.Size = info.Size
	if !info.InternalDate.IsZero() {
		doc.ReceivedTime = info.InternalDate
	}
	if doc.Subject == "" {
		doc.Subject = info.Subject
	}
	if doc.Sender == "" {
		doc.Sender = info.Sender
	}
	if doc.Body == "" && info.UID > 0 {
		if raw, rErr := st.GetMessageRaw(fid, info.UID); rErr == nil {
			bodyText, bodyKind := bodyFromRaw(raw)
			if bodyText != "" || bodyKind != "" {
				doc.Body = bodyText
			}
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if vals[i] != "" {
			return vals[i]
		}
	}
	return ""
}

func stripHTMLSimple(props mapi.PropertyValues) string {
	raw, ok := props.Get(mapi.PrHTML)
	if !ok {
		return ""
	}
	if b, isB := raw.([]byte); isB {
		return string(b)
	}
	return ""
}

func kindForClass(class string) string {
	low := strings.ToLower(class)
	switch {
	case strings.HasPrefix(low, "ipm.appointment"):
		return "meetings"
	case strings.HasPrefix(low, "ipm.contact"), strings.HasPrefix(low, "ipm.distlist"):
		return "contacts"
	case strings.HasPrefix(low, "ipm.task"):
		return "tasks"
	case strings.HasPrefix(low, "ipm.stickynote"):
		return "notes"
	}
	return "email"
}

func kqlImportanceName(v int32) string {
	switch v {
	case 0:
		return "low"
	case 2:
		return "high"
	default:
		return "normal"
	}
}

func attachmentNamesJoined(atts []oxcmail.Attachment) string {
	var names []string
	for i := range atts {
		name := firstNonEmpty(strProp(atts[i].Props, mapi.PrAttachLongFilename), strProp(atts[i].Props, mapi.PrAttachFilename))
		if name != "" {
			names = append(names, name)
		}
	}
	return strings.Join(names, " ")
}

func joinRecipientClasses(bags []mapi.PropertyValues) (to, cc, bcc string) {
	var toList, ccList, bccList []string
	for i := range bags {
		addr := firstNonEmpty(strProp(bags[i], mapi.PrSmtpAddress), strProp(bags[i], mapi.PrEmailAddress))
		if addr == "" {
			continue
		}
		switch longProp(bags[i], mapi.PrRecipientType) {
		case mapi.RecipCc:
			ccList = append(ccList, addr)
		case mapi.RecipBcc:
			bccList = append(bccList, addr)
		default:
			toList = append(toList, addr)
		}
	}
	return strings.Join(toList, " "), strings.Join(ccList, " "), strings.Join(bccList, " ")
}

func listTraversalFolder(l itemListing, fid int64) (findItemResponseMessage, bool) {
	switch l.traversal {
	case "SoftDeleted":
		return l.softDeletedFolder(fid), true
	case "Associated":
		return l.associatedFolder(fid), true
	}
	return findItemResponseMessage{}, false
}

func (l itemListing) softDeletedFolder(fid int64) findItemResponseMessage {
	softMails, err := l.st.ListAllSoftDeleted()
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	var found []foundInfo
	seen := map[int64]bool{}
	for i := range softMails {
		if softMails[i].FolderID == fid {
			seen[softMails[i].Info.ID] = true
			found = append(found, foundInfo{folder: fid, info: softMails[i].Info})
		}
	}
	objs, err := l.st.ListFolderObjectsByState(fid, 1, 0)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	for i := range objs {
		if !seen[objs[i].ID] {
			found = append(found, l.foundInfoFromObject(fid, objs[i].ID))
		}
	}
	return l.foundMail(found)
}

func (l itemListing) associatedFolder(fid int64) findItemResponseMessage {
	objs, err := l.st.ListFolderObjectsByState(fid, 0, 1)
	if err != nil {
		return findItemError("ErrorInternalServerError")
	}
	found := make([]foundInfo, 0, len(objs))
	for i := range objs {
		found = append(found, l.foundInfoFromObject(fid, objs[i].ID))
	}
	return l.foundMail(found)
}

func (l itemListing) foundInfoFromObject(fid, msgID int64) foundInfo {
	mi := objectstore.MessageInfo{ID: msgID}
	if msg, err := l.st.OpenMessage(msgID); err == nil {
		mi.Subject = strProp(msg.Props, mapi.PrSubject)
		mi.Sender = firstNonEmpty(strProp(msg.Props, mapi.PrSenderSmtpAddress), strProp(msg.Props, mapi.PrSenderName))
		mi.InternalDate = ntTime(msg.Props, mapi.PrMessageDeliveryTime)
	}
	return foundInfo{folder: fid, info: mi}
}
