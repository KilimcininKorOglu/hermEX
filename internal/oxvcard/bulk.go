package oxvcard

import (
	"bytes"
	"slices"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// ImportedItem represents one parsed contact or distribution list from a
// multi-vCard or CSV import batch. Error holds the row-level validation failure
// when that entry could not be converted.
type ImportedItem struct {
	Index       int
	Message     *oxcmail.Message
	IsGroup     bool
	GroupName   string
	Members     []string
	ExplicitUID string
	Error       string
}

// ImportAll parses a vCard stream containing one or more BEGIN:VCARD blocks
// (RFC 6350 section 6.1.1) and converts each block into an individual contact or
// RFC 6350 KIND:group distribution list. It returns an error only if the input
// contains no complete BEGIN:VCARD...END:VCARD block.
func ImportAll(raw []byte, opt Options) ([]ImportedItem, error) {
	trimmed := bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))
	cards, err := parseAllVCards(trimmed)
	if err != nil {
		return nil, err
	}
	named, err := namedTags(opt, true)
	if err != nil {
		return nil, err
	}
	uidTag, err := resolveOne(opt, nameVCardUID, mapi.PtUnicode, true)
	if err != nil {
		return nil, err
	}
	out := make([]ImportedItem, 0, len(cards))
	for i, card := range cards {
		out = append(out, importCardEntry(i+1, card, opt, named, uidTag))
	}
	return out, nil
}

func importCardEntry(idx int, card *vcard, opt Options, named map[mapi.PropertyName]mapi.PropTag, uidTag mapi.PropTag) ImportedItem {
	item := ImportedItem{Index: idx, ExplicitUID: explicitUID(card)}
	if v := card.version(); v != "2.1" && v != "3.0" && v != "4.0" {
		item.Error = errVersion.Error()
		return item
	}
	if isGroupCard(card) {
		return importGroupCard(item, card)
	}
	msg := buildMessageFromCard(card, opt, named, uidTag)
	applyBulkFileAs(msg, card, named)
	if !ensureCardDisplayName(msg, named) {
		item.Error = "missing contact name or email"
		return item
	}
	item.Message = msg
	return item
}

func explicitUID(card *vcard) string {
	if l := card.get("UID"); l != nil {
		return strings.TrimSpace(l.text())
	}
	return ""
}

func isGroupCard(card *vcard) bool {
	for _, prop := range []string{"KIND", "X-ADDRESSBOOKSERVER-KIND"} {
		if l := card.get(prop); l != nil && strings.EqualFold(strings.TrimSpace(l.text()), "group") {
			return true
		}
	}
	return false
}

func importGroupCard(item ImportedItem, card *vcard) ImportedItem {
	item.IsGroup = true
	item.GroupName = groupCardName(card)
	if item.GroupName == "" {
		item.Error = "missing distribution list name"
		return item
	}
	item.Members = groupCardMembers(card)
	return item
}

func groupCardName(card *vcard) string {
	if l := card.get("FN"); l != nil {
		if name := strings.TrimSpace(l.text()); name != "" {
			return name
		}
	}
	if l := card.get("N"); l != nil {
		if name := strings.TrimSpace(l.component(1) + " " + l.component(0)); name != "" {
			return name
		}
	}
	return ""
}

func groupCardMembers(card *vcard) []string {
	var members []string
	for _, prop := range []string{"MEMBER", "X-ADDRESSBOOKSERVER-MEMBER"} {
		for _, l := range card.all(prop) {
			if addr := cleanMemberURI(l.text()); addr != "" && !slices.Contains(members, addr) {
				members = append(members, addr)
			}
		}
	}
	return members
}

func cleanMemberURI(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimSuffix(s, ">"), "<")
	s = strings.TrimSpace(s)
	if len(s) >= 7 && strings.EqualFold(s[:7], "mailto:") {
		s = s[7:]
	}
	return strings.TrimSpace(s)
}

func applyBulkFileAs(msg *oxcmail.Message, card *vcard, named map[mapi.PropertyName]mapi.PropTag) {
	if l := card.get("X-MS-FILEAS"); l != nil {
		setNamed(&msg.Props, named, mapi.NameFileAs, l.text())
	}
}

func ensureCardDisplayName(msg *oxcmail.Message, named map[mapi.PropertyName]mapi.PropTag) bool {
	if strings.TrimSpace(getStr(&msg.Props, mapi.PrDisplayName)) != "" {
		return true
	}
	assembled := strings.TrimSpace(getStr(&msg.Props, mapi.PrGivenName) + " " + getStr(&msg.Props, mapi.PrSurname))
	if assembled != "" {
		msg.Props.Set(mapi.PrDisplayName, assembled)
		return true
	}
	for i := range 3 {
		if email := strings.TrimSpace(namedStr(&msg.Props, named, emailSlot[i][0])); email != "" {
			msg.Props.Set(mapi.PrDisplayName, email)
			return true
		}
	}
	return false
}

// ExportGroup renders a personal distribution list as an RFC 6350 KIND:group
// vCard (4.0) or Apple/CardDAV X-ADDRESSBOOKSERVER-KIND:group vCard (3.0).
func ExportGroup(name string, members []string, uid string, v3 bool) []byte {
	b := &builder{v3: v3}
	b.add("BEGIN:VCARD")
	b.add("VERSION:" + b.version())
	if v3 {
		b.add("N:;;;;")
		b.line("FN", name)
		b.add("X-ADDRESSBOOKSERVER-KIND:group")
	} else {
		b.add("KIND:group")
		b.line("FN", name)
	}
	emitGroupMembers(b, members, v3)
	if uid != "" {
		b.line("UID", uid)
	}
	b.add("END:VCARD")
	return b.buf
}

func emitGroupMembers(b *builder, members []string, v3 bool) {
	prop := "MEMBER"
	if v3 {
		prop = "X-ADDRESSBOOKSERVER-MEMBER"
	}
	for _, m := range members {
		addr := strings.TrimSpace(m)
		if addr == "" {
			continue
		}
		if !strings.Contains(addr, ":") {
			addr = "mailto:" + addr
		}
		b.add(prop + ":" + addr)
	}
}
