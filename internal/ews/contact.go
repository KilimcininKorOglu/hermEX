package ews

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxvcard"
)

// contactsView filters and sorts FindItem results in a Contacts folder by
// FileAs (falling back to DisplayName / Subject), matching [MS-OXWSCDATA].
type contactsView struct {
	InitialName string `xml:"InitialName,attr"`
	FinalName   string `xml:"FinalName,attr"`
}

// matches reports whether key falls inside the optional InitialName..FinalName
// bounds (case-insensitive prefix-bounded comparison matching Exchange semantics).
func (v *contactsView) matches(key string) bool {
	if v == nil {
		return true
	}
	lk := strings.ToLower(strings.TrimSpace(key))
	if v.InitialName != "" {
		li := strings.ToLower(strings.TrimSpace(v.InitialName))
		if lk < li {
			return false
		}
	}
	if v.FinalName != "" {
		lf := strings.ToLower(strings.TrimSpace(v.FinalName))
		head := lk
		if len(head) > len(lf) {
			head = head[:len(lf)]
		}
		if head > lf {
			return false
		}
	}
	return true
}

// phoneFieldKeys maps every [MS-OXWSCONT] PhoneNumberKeyType value to its MAPI
// property tag on a contact message object.
var phoneFieldKeys = []struct {
	key string
	tag mapi.PropTag
}{
	{"AssistantPhone", mapi.PrAssistantTelephoneNumber},
	{"BusinessFax", mapi.PrBusinessFaxNumber},
	{"BusinessPhone", mapi.PrBusinessTelephoneNumber},
	{"BusinessPhone2", mapi.PrBusiness2TelephoneNumber},
	{"Callback", mapi.PrCallbackTelephoneNumber},
	{"CarPhone", mapi.PrCarTelephoneNumber},
	{"CompanyMainPhone", mapi.PrCompanyMainPhoneNumber},
	{"HomeFax", mapi.PrHomeFaxNumber},
	{"HomePhone", mapi.PrHomeTelephoneNumber},
	{"HomePhone2", mapi.PrHome2TelephoneNumber},
	{"Isdn", mapi.PrIsdnNumber},
	{"MobilePhone", mapi.PrMobileTelephoneNumber},
	{"OtherFax", mapi.PrOtherFaxNumber},
	{"OtherTelephone", mapi.PrOtherTelephoneNumber},
	{"Pager", mapi.PrPagerTelephoneNumber},
	{"PrimaryPhone", mapi.PrPrimaryTelephoneNumber},
	{"RadioPhone", mapi.PrRadioTelephoneNumber},
	{"Telex", mapi.PrTelexNumber},
	{"TtyTddPhone", mapi.PrTtyTddPhoneNumber},
}

// emailSlotDefs pairs EWS EmailAddressKeyType slots with MAPI PSETID_Address props.
var emailSlotDefs = []struct {
	key  string
	addr mapi.PropertyName
	name mapi.PropertyName
	typ  mapi.PropertyName
}{
	{"EmailAddress1", mapi.NameEmail1Address, mapi.NameEmail1DisplayName, mapi.NameEmail1AddressType},
	{"EmailAddress2", mapi.NameEmail2Address, mapi.NameEmail2DisplayName, mapi.NameEmail2AddressType},
	{"EmailAddress3", mapi.NameEmail3Address, mapi.NameEmail3DisplayName, mapi.NameEmail3AddressType},
}

// imSlotDefs pairs EWS ImAddressKeyType slots with MAPI IM named properties.
var imSlotDefs = []struct {
	key  string
	name mapi.PropertyName
}{
	{"ImAddress1", mapi.NameInstantMessagingAddress},
	{"ImAddress2", mapi.NameInstantMessagingAddress2},
	{"ImAddress3", mapi.NameInstantMessagingAddress3},
}

type addressTagEntry struct {
	key   string
	sub   string
	tag   mapi.PropTag
	named *mapi.PropertyName
}

// addressFieldMap maps each PhysicalAddress FieldURI+FieldIndex pair to MAPI.
var addressFieldMap = []addressTagEntry{
	{"Business", "Street", 0, &mapi.NameWorkAddressStreet},
	{"Business", "City", 0, &mapi.NameWorkAddressCity},
	{"Business", "State", 0, &mapi.NameWorkAddressState},
	{"Business", "CountryOrRegion", 0, &mapi.NameWorkAddressCountry},
	{"Business", "PostalCode", 0, &mapi.NameWorkAddressPostalCode},
	{"Home", "Street", mapi.PrHomeAddressStreet, nil},
	{"Home", "City", mapi.PrHomeAddressCity, nil},
	{"Home", "State", mapi.PrHomeAddressStateOrProvince, nil},
	{"Home", "CountryOrRegion", mapi.PrHomeAddressCountry, nil},
	{"Home", "PostalCode", mapi.PrHomeAddressPostalCode, nil},
	{"Other", "Street", mapi.PrOtherAddressStreet, nil},
	{"Other", "City", mapi.PrOtherAddressCity, nil},
	{"Other", "State", mapi.PrOtherAddressStateOrProvince, nil},
	{"Other", "CountryOrRegion", mapi.PrOtherAddressCountry, nil},
	{"Other", "PostalCode", mapi.PrOtherAddressPostalCode, nil},
}

func isContactClass(class string) bool {
	return oxvcard.IsContactClass(class)
}

func isDistListClass(class string) bool {
	return strings.EqualFold(class, oxews.DistListClass) ||
		strings.HasPrefix(strings.ToUpper(class), "IPM.DISTLIST.")
}

func phoneKeyTag(key string) (mapi.PropTag, bool) {
	for _, p := range phoneFieldKeys {
		if p.key == key {
			return p.tag, true
		}
	}
	return 0, false
}

// resolveIndexedField resolves an EWS IndexedFieldURI (contacts:PhoneNumber,
// contacts:EmailAddress, contacts:ImAddress, or contacts:PhysicalAddress:*) to
// its static PropTag or named PropertyName.
func resolveIndexedField(f oxews.PathToField) (mapi.PropTag, *mapi.PropertyName, bool) {
	switch f.URI {
	case "contacts:PhoneNumber":
		tag, ok := phoneKeyTag(f.Index)
		return tag, nil, ok
	case "contacts:EmailAddress":
		for _, e := range emailSlotDefs {
			if e.key == f.Index {
				name := e.addr
				return 0, &name, true
			}
		}
		return 0, nil, false
	case "contacts:ImAddress":
		for _, im := range imSlotDefs {
			if im.key == f.Index {
				name := im.name
				return 0, &name, true
			}
		}
		return 0, nil, false
	default:
		return resolvePhysicalAddressField(f)
	}
}

func resolvePhysicalAddressField(f oxews.PathToField) (mapi.PropTag, *mapi.PropertyName, bool) {
	const prefix = "contacts:PhysicalAddress:"
	if !strings.HasPrefix(f.URI, prefix) {
		return 0, nil, false
	}
	sub := strings.TrimPrefix(f.URI, prefix)
	for _, a := range addressFieldMap {
		if a.key == f.Index && a.sub == sub {
			return a.tag, a.named, true
		}
	}
	return 0, nil, false
}

func namedStrProp(st *objectstore.Store, p mapi.PropertyValues, name mapi.PropertyName) string {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return ""
	}
	return strProp(p, mapi.MakeTag(ids[0], mapi.PtUnicode))
}

func namedBoolProp(st *objectstore.Store, p mapi.PropertyValues, name mapi.PropertyName) bool {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return false
	}
	return boolProp(p, mapi.MakeTag(ids[0], mapi.PtBoolean))
}

func namedLongProp(st *objectstore.Store, p mapi.PropertyValues, name mapi.PropertyName) (int32, bool) {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return 0, false
	}
	v := optionalLong(p, mapi.MakeTag(ids[0], mapi.PtLong))
	if v == nil {
		return 0, false
	}
	return *v, true
}

func contactItemResponse(st *objectstore.Store, id oxews.ItemID, itemID string, fields []extField, includeMime, includePhoto bool) itemResponseMessage {
	msg, err := st.OpenMessage(id.MessageID)
	if err != nil {
		return itemError("ErrorItemNotFound")
	}
	class := itemClass(msg.Props)
	if isDistListClass(class) {
		dl := buildDistListItem(st, id, itemID, msg, fields, includeMime)
		return itemFound(&itemsWrap{DistributionLists: []oxews.DistributionList{dl}})
	}
	c := readContactItem(st, id, itemID, msg, fields, includeMime, includePhoto)
	return itemFound(&itemsWrap{Contacts: []oxews.Contact{c}})
}

func buildDistListItem(st *objectstore.Store, id oxews.ItemID, itemID string, msg *oxcmail.Message, fields []extField, includeMime bool) oxews.DistributionList {
	name := strProp(msg.Props, mapi.PrDisplayName)
	if name == "" {
		name = strProp(msg.Props, mapi.PrSubject)
	}
	meta := oxews.ItemMeta{
		ItemID:    itemID,
		ChangeKey: changeKey(st, id.MessageID),
		ItemClass: itemClass(msg.Props),
	}
	dl := oxews.BuildDistributionList(meta, name, distListMembersFromBody(msg))
	dl.ExtendedProperties = readExtended(st, id.MessageID, fields)
	if includeMime {
		vcf := distListVCardBytes(name, dl.Members)
		dl.MimeContent = &oxews.MimeContent{
			CharacterSet: "UTF-8",
			Content:      base64.StdEncoding.EncodeToString(vcf),
		}
	}
	return dl
}

func distListMembersFromBody(msg *oxcmail.Message) []oxews.DLMember {
	raw := strings.TrimSpace(strProp(msg.Props, mapi.PrBody))
	if raw == "" {
		return nil
	}
	var payload struct {
		Members []string `json:"members"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	members := make([]oxews.DLMember, 0, len(payload.Members))
	for _, m := range payload.Members {
		addr := strings.TrimSpace(m)
		if addr == "" {
			continue
		}
		members = append(members, oxews.DLMember{
			Mailbox: oxews.DLMailbox{
				Name:         addr,
				EmailAddress: addr,
				RoutingType:  "SMTP",
				MailboxType:  "OneOff",
			},
		})
	}
	return members
}

func distListVCardBytes(name string, list *oxews.DLMemberList) []byte {
	var b strings.Builder
	if list == nil || len(list.Member) == 0 {
		b.WriteString("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:")
		b.WriteString(name)
		b.WriteString("\r\nEND:VCARD\r\n")
		return []byte(b.String())
	}
	for _, m := range list.Member {
		b.WriteString("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:")
		b.WriteString(m.Mailbox.EmailAddress)
		b.WriteString("\r\nEMAIL:")
		b.WriteString(m.Mailbox.EmailAddress)
		b.WriteString("\r\nEND:VCARD\r\n")
	}
	return []byte(b.String())
}

func readContactItem(st *objectstore.Store, id oxews.ItemID, itemID string, msg *oxcmail.Message, fields []extField, includeMime, includePhoto bool) oxews.Contact {
	cm := readContactMeta(st, id, msg, includePhoto)
	im := oxews.ItemMeta{
		ItemID:         itemID,
		ChangeKey:      changeKey(st, id.MessageID),
		ItemClass:      itemClass(msg.Props),
		HasAttachments: len(msg.Attachments) > 0,
	}
	c := oxews.BuildContact(im, cm)
	c.ExtendedProperties = readExtended(st, id.MessageID, fields)
	if includeMime {
		vcf, err := oxvcard.Export(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs, Version3: true})
		if err == nil {
			c.MimeContent = &oxews.MimeContent{
				CharacterSet: "UTF-8",
				Content:      base64.StdEncoding.EncodeToString(vcf),
			}
		}
	}
	return c
}

func readContactMeta(st *objectstore.Store, id oxews.ItemID, msg *oxcmail.Message, includePhoto bool) oxews.ContactMeta {
	p := msg.Props
	cats, err := st.GetCategories(id.MessageID)
	if err != nil {
		cats = nil
	}
	cm := oxews.ContactMeta{
		Attachments: oxews.BuildAttachments(id.FolderID, id.MessageID, msg.Attachments, id.Mailbox),
		Categories:  cats,
		Importance:  optionalLong(p, mapi.PrImportance),
		Sensitivity: optionalLong(p, mapi.PrSensitivity),
		Phones:      readContactPhones(p),
		Emails:      readContactEmails(st, p),
		Addresses:   readContactAddresses(st, p),
		IMs:         readContactIMs(st, p),
	}
	readContactScalars(st, p, &cm)
	readContactDatesAndNames(p, &cm)
	readContactPhotoMeta(st, msg, includePhoto, &cm)
	return cm
}

func readContactScalars(st *objectstore.Store, p mapi.PropertyValues, cm *oxews.ContactMeta) {
	cm.Subject = strProp(p, mapi.PrSubject)
	if rawHTML, ok := p.Get(mapi.PrHTML); ok {
		if htmlBytes, bytesOK := rawHTML.([]byte); bytesOK && len(htmlBytes) > 0 {
			cm.Body = string(htmlBytes)
			cm.BodyHTML = true
		}
	}
	if !cm.BodyHTML {
		cm.Body = strProp(p, mapi.PrBody)
	}
	cm.FileAs = namedStrProp(st, p, mapi.NameFileAs)
	if id, ok := namedLongProp(st, p, mapi.NameFileAsID); ok {
		cm.FileAsMapping = oxews.FileAsMappingName(id)
	}
	if pid, ok := namedLongProp(st, p, mapi.NamePostalAddressID); ok {
		cm.PostalAddressIndex = oxews.PostalAddressIndexName(pid)
	}
	cm.Mileage = namedStrProp(st, p, mapi.NameMileage)
	cm.PhoneticFirstName = namedStrProp(st, p, mapi.NameYomiFirstName)
	cm.PhoneticLastName = namedStrProp(st, p, mapi.NameYomiLastName)
	cm.BusinessHomePage = strProp(p, mapi.PrBusinessHomePage)
	if rawKids, ok := p.Get(mapi.PrChildrensNames); ok {
		if kids, kidsOK := rawKids.([]string); kidsOK && len(kids) > 0 {
			cm.Children = kids
		}
	}
}

func readContactDatesAndNames(p mapi.PropertyValues, cm *oxews.ContactMeta) {
	cm.DisplayName = strProp(p, mapi.PrDisplayName)
	cm.GivenName = strProp(p, mapi.PrGivenName)
	cm.Initials = strProp(p, mapi.PrInitials)
	cm.MiddleName = strProp(p, mapi.PrMiddleName)
	cm.Nickname = strProp(p, mapi.PrNickname)
	cm.TitlePrefix = strProp(p, mapi.PrDisplayNamePrefix)
	cm.Generation = strProp(p, mapi.PrGeneration)
	cm.Surname = strProp(p, mapi.PrSurname)
	cm.CompanyName = strProp(p, mapi.PrCompanyName)
	cm.Department = strProp(p, mapi.PrDepartmentName)
	cm.JobTitle = strProp(p, mapi.PrTitle)
	cm.Manager = strProp(p, mapi.PrManagerName)
	cm.AssistantName = strProp(p, mapi.PrAssistant)
	cm.OfficeLocation = strProp(p, mapi.PrOfficeLocation)
	cm.Profession = strProp(p, mapi.PrProfession)
	cm.SpouseName = strProp(p, mapi.PrSpouseName)
	if t := ntTime(p, mapi.PrBirthday); !t.IsZero() {
		cm.Birthday = t.UTC().Format(time.RFC3339)
	}
	if t := ntTime(p, mapi.PrWeddingAnniversary); !t.IsZero() {
		cm.WeddingAnniversary = t.UTC().Format(time.RFC3339)
	}
}

func readContactPhotoMeta(st *objectstore.Store, msg *oxcmail.Message, includePhoto bool, cm *oxews.ContactMeta) {
	cm.HasPicture = namedBoolProp(st, msg.Props, mapi.NameHasPicture)
	for _, att := range msg.Attachments {
		if !boolProp(att.Props, mapi.PrAttachmentContactPhoto) {
			continue
		}
		cm.HasPicture = true
		if includePhoto {
			if rawData, ok := att.Props.Get(mapi.PrAttachDataBin); ok {
				if data, bytesOK := rawData.([]byte); bytesOK && len(data) > 0 {
					cm.PhotoBase64 = base64.StdEncoding.EncodeToString(data)
				}
			}
		}
		break
	}
}

func readContactPhones(p mapi.PropertyValues) []oxews.PhoneEntry {
	var out []oxews.PhoneEntry
	for _, def := range phoneFieldKeys {
		if v := strProp(p, def.tag); v != "" {
			out = append(out, oxews.PhoneEntry{Key: def.key, Value: v})
		}
	}
	return out
}

func readContactEmails(st *objectstore.Store, p mapi.PropertyValues) []oxews.EmailEntry {
	var out []oxews.EmailEntry
	for _, slot := range emailSlotDefs {
		addr := namedStrProp(st, p, slot.addr)
		if addr == "" {
			continue
		}
		rt := namedStrProp(st, p, slot.typ)
		if rt == "" {
			rt = "SMTP"
		}
		name := namedStrProp(st, p, slot.name)
		if name == "" {
			name = addr
		}
		out = append(out, oxews.EmailEntry{
			Key:         slot.key,
			Name:        name,
			RoutingType: rt,
			MailboxType: "Contact",
			Value:       addr,
		})
	}
	return out
}

func readContactAddresses(st *objectstore.Store, p mapi.PropertyValues) []oxews.AddressEntry {
	keys := []string{"Business", "Home", "Other"}
	var out []oxews.AddressEntry
	for _, k := range keys {
		entry := oxews.AddressEntry{Key: k}
		if fillAddressEntry(st, p, &entry) {
			out = append(out, entry)
		}
	}
	return out
}

func fillAddressEntry(st *objectstore.Store, p mapi.PropertyValues, entry *oxews.AddressEntry) bool {
	anySet := false
	for _, def := range addressFieldMap {
		if def.key != entry.Key {
			continue
		}
		var val string
		if def.named != nil {
			val = namedStrProp(st, p, *def.named)
		} else {
			val = strProp(p, def.tag)
		}
		if val == "" {
			continue
		}
		anySet = true
		assignAddressSubfield(entry, def.sub, val)
	}
	return anySet
}

func assignAddressSubfield(entry *oxews.AddressEntry, sub, val string) {
	switch sub {
	case "Street":
		entry.Street = val
	case "City":
		entry.City = val
	case "State":
		entry.State = val
	case "CountryOrRegion":
		entry.CountryOrRegion = val
	case "PostalCode":
		entry.PostalCode = val
	}
}

func readContactIMs(st *objectstore.Store, p mapi.PropertyValues) []oxews.ImEntry {
	var out []oxews.ImEntry
	for _, slot := range imSlotDefs {
		if v := namedStrProp(st, p, slot.name); v != "" {
			out = append(out, oxews.ImEntry{Key: slot.key, Value: v})
		}
	}
	return out
}

func contactSortKey(st *objectstore.Store, msg *oxcmail.Message) string {
	if s := namedStrProp(st, msg.Props, mapi.NameFileAs); s != "" {
		return s
	}
	if s := strProp(msg.Props, mapi.PrDisplayName); s != "" {
		return s
	}
	return strProp(msg.Props, mapi.PrSubject)
}

func contactSummary(st *objectstore.Store, folderID, objectID int64, mailbox string, opts itemSummaryOpts) (string, *oxews.Contact, *oxews.DistributionList, bool) {
	msg, err := st.OpenMessage(objectID)
	if err != nil {
		return "", nil, nil, false
	}
	key := contactSortKey(st, msg)
	id := oxews.ItemID{Mailbox: mailbox, FolderID: folderID, MessageID: objectID}
	encoded := oxews.EncodeItemID(id)
	if isDistListClass(itemClass(msg.Props)) {
		dl := buildDistListItem(st, id, encoded, msg, opts.fields, opts.mime)
		return key, nil, &dl, true
	}
	c := readContactItem(st, id, encoded, msg, opts.fields, opts.mime, opts.photo)
	return key, &c, nil, true
}

func contactSyncItem(st *objectstore.Store, fid, objID int64, mailbox string, fields []extField) (itemChange, error) {
	msg, err := st.OpenMessage(objID)
	if err != nil {
		return itemChange{}, err
	}
	id := oxews.ItemID{Mailbox: mailbox, FolderID: fid, MessageID: objID}
	encoded := oxews.EncodeItemID(id)
	if isDistListClass(itemClass(msg.Props)) {
		dl := buildDistListItem(st, id, encoded, msg, fields, false)
		return itemChange{DistributionList: &dl}, nil
	}
	c := readContactItem(st, id, encoded, msg, fields, false, false)
	return itemChange{Contact: &c}, nil
}

type itemSummaryOpts struct {
	fields []extField
	mime   bool
	photo  bool
}

type contactRow struct {
	key string
	c   *oxews.Contact
	dl  *oxews.DistributionList
}

// contacts lists contacts and distribution lists in a Contacts folder, applying
// any Restriction and ContactsView bounds/sort.
func (l itemListing) contacts(fid int64) findItemResponseMessage {
	objs, keep, code := l.objects(fid)
	if code != "" {
		return findItemError(code)
	}
	opts := itemSummaryOpts{fields: l.fields, mime: l.mime, photo: l.photo}
	var rows []contactRow
	for _, o := range objs {
		if !l.keepsItem(fid, o.ID, nil, keep) {
			continue
		}
		key, c, dl, ok := contactSummary(l.st, fid, o.ID, l.idMailbox, opts)
		if !ok || !l.contactsView.matches(key) {
			continue
		}
		rows = append(rows, contactRow{key: key, c: c, dl: dl})
	}
	if l.contactsView != nil {
		slices.SortFunc(rows, func(a, b contactRow) int {
			return strings.Compare(strings.ToLower(a.key), strings.ToLower(b.key))
		})
	}
	var it itemsWrap
	for _, r := range rows {
		if r.c != nil {
			it.Contacts = append(it.Contacts, *r.c)
		} else if r.dl != nil {
			it.DistributionLists = append(it.DistributionLists, *r.dl)
		}
	}
	return findItemFound(&findItemRoot{
		TotalItemsInView:        len(rows),
		IncludesLastItemInRange: true,
		Items:                   &it,
	})
}
