package ews

import (
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxvcard"
)

type contactBodyInput struct {
	Type    string `xml:"BodyType,attr"`
	Content string `xml:",chardata"`
}

type contactCategoriesInput struct {
	String []string `xml:"String"`
}

// createContact represents <t:Contact> in CreateItem and UpdateItem requests.
type createContact struct {
	MimeContent        *oxews.MimeContent       `xml:"MimeContent"`
	ItemClass          string                   `xml:"ItemClass"`
	Subject            string                   `xml:"Subject"`
	Sensitivity        string                   `xml:"Sensitivity"`
	Body               contactBodyInput         `xml:"Body"`
	Categories         contactCategoriesInput   `xml:"Categories"`
	Importance         string                   `xml:"Importance"`
	Extended           []oxews.ExtendedProperty `xml:"ExtendedProperty"`
	FileAs             string                   `xml:"FileAs"`
	FileAsMapping      string                   `xml:"FileAsMapping"`
	DisplayName        string                   `xml:"DisplayName"`
	GivenName          string                   `xml:"GivenName"`
	Initials           string                   `xml:"Initials"`
	MiddleName         string                   `xml:"MiddleName"`
	Nickname           string                   `xml:"Nickname"`
	CompanyName        string                   `xml:"CompanyName"`
	EmailAddresses     *oxews.EmailDictionary   `xml:"EmailAddresses"`
	PhysicalAddresses  *oxews.AddressDictionary `xml:"PhysicalAddresses"`
	PhoneNumbers       *oxews.PhoneDictionary   `xml:"PhoneNumbers"`
	AssistantName      string                   `xml:"AssistantName"`
	Birthday           string                   `xml:"Birthday"`
	BusinessHomePage   string                   `xml:"BusinessHomePage"`
	Children           *oxews.StringArray       `xml:"Children"`
	Department         string                   `xml:"Department"`
	Generation         string                   `xml:"Generation"`
	ImAddresses        *oxews.ImDictionary      `xml:"ImAddresses"`
	JobTitle           string                   `xml:"JobTitle"`
	Manager            string                   `xml:"Manager"`
	Mileage            string                   `xml:"Mileage"`
	OfficeLocation     string                   `xml:"OfficeLocation"`
	PostalAddressIndex string                   `xml:"PostalAddressIndex"`
	Profession         string                   `xml:"Profession"`
	SpouseName         string                   `xml:"SpouseName"`
	Surname            string                   `xml:"Surname"`
	WeddingAnniversary string                   `xml:"WeddingAnniversary"`
	PhoneticFirstName  string                   `xml:"PhoneticFirstName"`
	PhoneticLastName   string                   `xml:"PhoneticLastName"`
	Notes              string                   `xml:"Notes"`
	Photo              string                   `xml:"Photo"`
}

var contactScalarTagMap = map[string]mapi.PropTag{
	"item:Subject":              mapi.PrSubject,
	"contacts:DisplayName":      mapi.PrDisplayName,
	"contacts:GivenName":        mapi.PrGivenName,
	"contacts:Initials":         mapi.PrInitials,
	"contacts:MiddleName":       mapi.PrMiddleName,
	"contacts:Nickname":         mapi.PrNickname,
	"contacts:CompanyName":      mapi.PrCompanyName,
	"contacts:AssistantName":    mapi.PrAssistant,
	"contacts:BusinessHomePage": mapi.PrBusinessHomePage,
	"contacts:Department":       mapi.PrDepartmentName,
	"contacts:Generation":       mapi.PrGeneration,
	"contacts:JobTitle":         mapi.PrTitle,
	"contacts:Manager":          mapi.PrManagerName,
	"contacts:OfficeLocation":   mapi.PrOfficeLocation,
	"contacts:Profession":       mapi.PrProfession,
	"contacts:SpouseName":       mapi.PrSpouseName,
	"contacts:Surname":          mapi.PrSurname,
}

var contactNamedStrMap = map[string]mapi.PropertyName{
	"contacts:FileAs":            mapi.NameFileAs,
	"contacts:Mileage":           mapi.NameMileage,
	"contacts:PhoneticFirstName": mapi.NameYomiFirstName,
	"contacts:PhoneticLastName":  mapi.NameYomiLastName,
}

func decodeMimeBase64(encoded string) ([]byte, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, encoded)
	if cleaned == "" {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

func contactSaveFolder(st *objectstore.Store, refs folderRefs) (int64, string) {
	targets := resolveTargets(refs)
	if len(targets) == 0 {
		return int64(mapi.PrivateFIDContacts), ""
	}
	t := targets[0]
	if !t.ok || t.mailbox != "" {
		return 0, "ErrorFolderNotFound"
	}
	if _, err := st.GetFolderProperties(t.fid, mapi.PrDisplayName); err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return 0, "ErrorFolderNotFound"
		}
		return 0, "ErrorInternalServerError"
	}
	kind, err := folderKind(st, t.fid)
	if err != nil {
		return 0, "ErrorInternalServerError"
	}
	if kind != kindContact {
		return 0, "ErrorCannotCreateContactInNonContactFolder"
	}
	return t.fid, ""
}

func (s *Server) createContacts(st *objectstore.Store, req createItemRequest) []itemResponseMessage {
	if len(req.Items.Contacts) == 0 {
		return nil
	}
	fid, folderCode := contactSaveFolder(st, req.SavedItemFolderID)
	msgs := make([]itemResponseMessage, 0, len(req.Items.Contacts))
	for _, item := range req.Items.Contacts {
		if folderCode != "" {
			msgs = append(msgs, itemError(folderCode))
			continue
		}
		msgs = append(msgs, createOneContact(st, fid, item))
	}
	return msgs
}

func createOneContact(st *objectstore.Store, fid int64, item createContact) itemResponseMessage {
	msg, photoBytes, code := buildContactMessage(st, item)
	if code != "" {
		return itemError(code)
	}
	id, err := st.CreateMessage(fid, msg)
	if err != nil {
		return itemError("ErrorItemSave")
	}
	if len(photoBytes) > 0 {
		if err := replaceContactPhoto(st, id, photoBytes); err != nil {
			return itemError("ErrorItemSave")
		}
	}
	ref := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: id})
	return itemFound(&itemsWrap{Contacts: []oxews.Contact{{
		ItemID: oxews.ItemIDElem{ID: ref, ChangeKey: changeKey(st, id)},
	}}})
}

func buildContactMessage(st *objectstore.Store, item createContact) (*oxcmail.Message, []byte, string) {
	msg := &oxcmail.Message{}
	if item.MimeContent != nil {
		raw, ok := decodeMimeBase64(item.MimeContent.Content)
		if !ok {
			return nil, nil, "ErrorMimeContentInvalidBase64String"
		}
		imported, err := oxvcard.Import(raw, oxvcard.Options{Resolver: st.GetNamedPropIDs})
		if err != nil {
			return nil, nil, "ErrorMimeContentConversionFailed"
		}
		msg = imported
	}
	if item.ItemClass != "" && !isContactClass(item.ItemClass) {
		return nil, nil, "ErrorObjectTypeChanged"
	}
	if !msg.Props.Has(mapi.PrMessageClass) || item.ItemClass != "" {
		class := item.ItemClass
		if class == "" {
			class = oxews.ContactClass
		}
		msg.Props.Set(mapi.PrMessageClass, class)
	}
	photoBytes, code := applyCreateContactFields(st, &msg.Props, item)
	if code != "" {
		return nil, nil, code
	}
	ensureContactDefaults(st, &msg.Props)
	return msg, photoBytes, ""
}

func applyCreateContactFields(st *objectstore.Store, p *mapi.PropertyValues, item createContact) ([]byte, string) {
	now := mapi.UnixToNTTime(time.Now())
	if !p.Has(mapi.PrCreationTime) {
		p.Set(mapi.PrCreationTime, now)
	}
	p.Set(mapi.PrLastModificationTime, now)
	if err := applyCreateContactScalars(st, p, item); err != nil {
		return nil, "ErrorInvalidPropertySet"
	}
	if err := applyCreateContactDicts(st, p, item); err != nil {
		return nil, "ErrorInvalidPropertySet"
	}
	ext, code := extendedValues(st, item.Extended)
	if code != "" {
		return nil, code
	}
	for _, pv := range ext {
		p.Set(pv.Tag, pv.Value)
	}
	if item.Photo == "" {
		return nil, ""
	}
	photoBytes, ok := decodeMimeBase64(item.Photo)
	if !ok {
		return nil, "ErrorInvalidPropertySet"
	}
	return photoBytes, ""
}

func applyCreateContactScalars(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	for uri, val := range createScalarStrings(item) {
		if val == "" {
			continue
		}
		if tag, ok := contactScalarTagMap[uri]; ok {
			p.Set(tag, val)
		} else if name, ok := contactNamedStrMap[uri]; ok {
			if err := setNamedContactValue(st, p, name, mapi.PtUnicode, val); err != nil {
				return err
			}
		}
	}
	return applyCreateContactTyped(st, p, item)
}

func createScalarStrings(item createContact) map[string]string {
	return map[string]string{
		"item:Subject":               item.Subject,
		"contacts:FileAs":            item.FileAs,
		"contacts:DisplayName":       item.DisplayName,
		"contacts:GivenName":         item.GivenName,
		"contacts:Initials":          item.Initials,
		"contacts:MiddleName":        item.MiddleName,
		"contacts:Nickname":          item.Nickname,
		"contacts:CompanyName":       item.CompanyName,
		"contacts:AssistantName":     item.AssistantName,
		"contacts:BusinessHomePage":  item.BusinessHomePage,
		"contacts:Department":        item.Department,
		"contacts:Generation":        item.Generation,
		"contacts:JobTitle":          item.JobTitle,
		"contacts:Manager":           item.Manager,
		"contacts:Mileage":           item.Mileage,
		"contacts:OfficeLocation":    item.OfficeLocation,
		"contacts:Profession":        item.Profession,
		"contacts:SpouseName":        item.SpouseName,
		"contacts:Surname":           item.Surname,
		"contacts:PhoneticFirstName": item.PhoneticFirstName,
		"contacts:PhoneticLastName":  item.PhoneticLastName,
	}
}

func applyCreateContactTyped(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	if err := applyCreateContactBodyAndCats(st, p, item); err != nil {
		return err
	}
	if err := applyCreateContactEnums(st, p, item); err != nil {
		return err
	}
	return applyCreateContactDatesAndKids(p, item)
}

func applyCreateContactBodyAndCats(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	if item.Body.Content != "" {
		if strings.EqualFold(item.Body.Type, "HTML") {
			p.Set(mapi.PrHTML, []byte(oxews.ToCRLF(item.Body.Content)))
		} else {
			p.Set(mapi.PrBody, oxews.ToCRLF(item.Body.Content))
		}
	} else if item.Notes != "" {
		p.Set(mapi.PrBody, oxews.ToCRLF(item.Notes))
	}
	if len(item.Categories.String) > 0 {
		if err := setNamedContactValue(st, p, mapi.NameKeywords, mapi.PtMvUnicode, item.Categories.String); err != nil {
			return err
		}
	}
	return nil
}

func applyCreateContactEnums(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	if item.Importance != "" {
		v, ok := importanceValues[item.Importance]
		if !ok {
			return errContactField
		}
		p.Set(mapi.PrImportance, v)
	}
	if item.Sensitivity != "" {
		v, ok := sensitivityValues[item.Sensitivity]
		if !ok {
			return errContactField
		}
		p.Set(mapi.PrSensitivity, v)
	}
	return applyCreateContactNamedEnums(st, p, item)
}

func applyCreateContactNamedEnums(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	if item.FileAsMapping != "" {
		v, ok := oxews.ParseFileAsMapping(item.FileAsMapping)
		if !ok {
			return errContactField
		}
		if err := setNamedContactValue(st, p, mapi.NameFileAsID, mapi.PtLong, v); err != nil {
			return err
		}
	}
	if item.PostalAddressIndex != "" {
		v, ok := oxews.ParsePostalAddressIndex(item.PostalAddressIndex)
		if !ok {
			return errContactField
		}
		if err := setNamedContactValue(st, p, mapi.NamePostalAddressID, mapi.PtLong, v); err != nil {
			return err
		}
	}
	return nil
}

func applyCreateContactDatesAndKids(p *mapi.PropertyValues, item createContact) error {
	if item.Birthday != "" {
		t, ok := parseContactTime(item.Birthday)
		if !ok {
			return errContactField
		}
		p.Set(mapi.PrBirthday, mapi.UnixToNTTime(t))
	}
	if item.WeddingAnniversary != "" {
		t, ok := parseContactTime(item.WeddingAnniversary)
		if !ok {
			return errContactField
		}
		p.Set(mapi.PrWeddingAnniversary, mapi.UnixToNTTime(t))
	}
	if item.Children != nil && len(item.Children.String) > 0 {
		p.Set(mapi.PrChildrensNames, item.Children.String)
	}
	return nil
}

func applyCreateContactDicts(st *objectstore.Store, p *mapi.PropertyValues, item createContact) error {
	if err := applyPhoneAndEmailDicts(st, p, item.PhoneNumbers, item.EmailAddresses); err != nil {
		return err
	}
	return applyAddressAndIMDicts(st, p, item.PhysicalAddresses, item.ImAddresses)
}

func applyPhoneAndEmailDicts(st *objectstore.Store, p *mapi.PropertyValues, phones *oxews.PhoneDictionary, emails *oxews.EmailDictionary) error {
	if phones != nil {
		for _, pe := range phones.Entries {
			tag, ok := phoneKeyTag(pe.Key)
			if !ok {
				return errContactField
			}
			p.Set(tag, pe.Value)
		}
	}
	if emails != nil {
		for _, ee := range emails.Entries {
			if err := setEmailEntry(st, p, ee); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyAddressAndIMDicts(st *objectstore.Store, p *mapi.PropertyValues, addrs *oxews.AddressDictionary, ims *oxews.ImDictionary) error {
	if addrs != nil {
		for _, ae := range addrs.Entries {
			if err := setAddressEntry(st, p, ae); err != nil {
				return err
			}
		}
	}
	if ims != nil {
		for _, ie := range ims.Entries {
			if err := setIMEntry(st, p, ie); err != nil {
				return err
			}
		}
	}
	return nil
}

var errContactField = errors.New("invalid contact field")

func parseContactTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func setNamedContactValue(st *objectstore.Store, p *mapi.PropertyValues, name mapi.PropertyName, typ mapi.PropType, val any) error {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return errContactField
	}
	p.Set(mapi.MakeTag(ids[0], typ), val)
	return nil
}

func setEmailEntry(st *objectstore.Store, p *mapi.PropertyValues, ee oxews.EmailEntry) error {
	for _, slot := range emailSlotDefs {
		if slot.key != ee.Key {
			continue
		}
		if err := setNamedContactValue(st, p, slot.addr, mapi.PtUnicode, ee.Value); err != nil {
			return err
		}
		rt := ee.RoutingType
		if rt == "" {
			rt = "SMTP"
		}
		if err := setNamedContactValue(st, p, slot.typ, mapi.PtUnicode, rt); err != nil {
			return err
		}
		disp := ee.Name
		if disp == "" {
			disp = ee.Value
		}
		return setNamedContactValue(st, p, slot.name, mapi.PtUnicode, disp)
	}
	return errContactField
}

func setAddressEntry(st *objectstore.Store, p *mapi.PropertyValues, ae oxews.AddressEntry) error {
	pairs := []struct {
		sub string
		val string
	}{
		{"Street", ae.Street},
		{"City", ae.City},
		{"State", ae.State},
		{"CountryOrRegion", ae.CountryOrRegion},
		{"PostalCode", ae.PostalCode},
	}
	matched := false
	for _, pr := range pairs {
		tag, named, ok := resolveIndexedField(oxews.PathToField{
			URI:   "contacts:PhysicalAddress:" + pr.sub,
			Index: ae.Key,
		})
		if !ok {
			return errContactField
		}
		matched = true
		if pr.val == "" {
			continue
		}
		if named != nil {
			if err := setNamedContactValue(st, p, *named, mapi.PtUnicode, pr.val); err != nil {
				return err
			}
		} else {
			p.Set(tag, pr.val)
		}
	}
	if !matched {
		return errContactField
	}
	return nil
}

func setIMEntry(st *objectstore.Store, p *mapi.PropertyValues, ie oxews.ImEntry) error {
	for _, slot := range imSlotDefs {
		if slot.key == ie.Key {
			return setNamedContactValue(st, p, slot.name, mapi.PtUnicode, ie.Value)
		}
	}
	return errContactField
}

func ensureContactDefaults(st *objectstore.Store, p *mapi.PropertyValues) {
	disp := defaultContactDisplay(p)
	subj := strProp(*p, mapi.PrSubject)
	fileAs := namedStrProp(st, *p, mapi.NameFileAs)
	if fileAs == "" {
		fileAs = defaultContactFileAs(st, p, disp, subj)
	}
	if subj == "" {
		if fileAs != "" {
			p.Set(mapi.PrSubject, fileAs)
		} else if disp != "" {
			p.Set(mapi.PrSubject, disp)
		}
	}
}

func defaultContactDisplay(p *mapi.PropertyValues) string {
	if disp := strProp(*p, mapi.PrDisplayName); disp != "" {
		return disp
	}
	for _, candidate := range []string{
		strings.TrimSpace(strProp(*p, mapi.PrGivenName) + " " + strProp(*p, mapi.PrSurname)),
		strProp(*p, mapi.PrCompanyName),
		strProp(*p, mapi.PrSubject),
	} {
		if candidate != "" {
			p.Set(mapi.PrDisplayName, candidate)
			return candidate
		}
	}
	return ""
}

func defaultContactFileAs(st *objectstore.Store, p *mapi.PropertyValues, disp, subj string) string {
	fileAs := disp
	if fileAs == "" {
		fileAs = subj
	}
	if fileAs != "" {
		if err := setNamedContactValue(st, p, mapi.NameFileAs, mapi.PtUnicode, fileAs); err != nil {
			st.LogSwallowedError("ews.contact_fileas", err)
		}
	}
	return fileAs
}

func replaceContactPhoto(st *objectstore.Store, id int64, data []byte) error {
	if err := deleteExistingContactPhotos(st, id); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, _, err := st.CreateAttachment(id, contactPhotoProps(data)); err != nil {
			return err
		}
	}
	var set mapi.PropertyValues
	if err := setNamedContactValue(st, &set, mapi.NameHasPicture, mapi.PtBoolean, len(data) > 0); err != nil {
		return err
	}
	return st.ModifyMessageProperties(id, set)
}

func deleteExistingContactPhotos(st *objectstore.Store, id int64) error {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return err
	}
	for _, att := range msg.Attachments {
		if !boolProp(att.Props, mapi.PrAttachmentContactPhoto) {
			continue
		}
		attNum, ok := attachNumber(att)
		if !ok {
			continue
		}
		if err := st.DeleteAttachment(id, attNum); err != nil {
			return err
		}
	}
	return nil
}

func contactPhotoProps(content []byte) mapi.PropertyValues {
	now := mapi.UnixToNTTime(time.Now())
	return mapi.PropertyValues{
		{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
		{Tag: mapi.PrRenderingPosition, Value: int32(-1)},
		{Tag: mapi.PrCreationTime, Value: now},
		{Tag: mapi.PrLastModificationTime, Value: now},
		{Tag: mapi.PrAttachLongFilename, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrAttachFilename, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrDisplayName, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrAttachMimeTag, Value: "image/jpeg"},
		{Tag: mapi.PrAttachmentContactPhoto, Value: true},
		{Tag: mapi.PrAttachDataBin, Value: content},
	}
}

// createDistList represents <t:DistributionList> in CreateItem and UpdateItem requests ([MS-OXWSDLIST]).
type createDistList struct {
	MimeContent *oxews.MimeContent       `xml:"MimeContent"`
	ItemClass   string                   `xml:"ItemClass"`
	Subject     string                   `xml:"Subject"`
	Body        contactBodyInput         `xml:"Body"`
	Categories  contactCategoriesInput   `xml:"Categories"`
	DisplayName string                   `xml:"DisplayName"`
	Members     *oxews.DLMemberList      `xml:"Members"`
	Extended    []oxews.ExtendedProperty `xml:"ExtendedProperty"`
}

func (s *Server) createDistributionLists(st *objectstore.Store, req createItemRequest) []itemResponseMessage {
	if len(req.Items.DistributionLists) == 0 {
		return nil
	}
	fid, folderCode := contactSaveFolder(st, req.SavedItemFolderID)
	msgs := make([]itemResponseMessage, 0, len(req.Items.DistributionLists))
	for _, item := range req.Items.DistributionLists {
		if folderCode != "" {
			msgs = append(msgs, itemError(folderCode))
			continue
		}
		msgs = append(msgs, createOneDistList(st, fid, item))
	}
	return msgs
}

func createOneDistList(st *objectstore.Store, fid int64, item createDistList) itemResponseMessage {
	msg, code := buildDistListMessage(st, item)
	if code != "" {
		return itemError(code)
	}
	id, err := st.CreateMessage(fid, msg)
	if err != nil {
		return itemError("ErrorItemSave")
	}
	ref := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: id})
	return itemFound(&itemsWrap{DistributionLists: []oxews.DistributionList{{
		ItemID: oxews.ItemIDElem{ID: ref, ChangeKey: changeKey(st, id)},
	}}})
}

func buildDistListMessage(st *objectstore.Store, item createDistList) (*oxcmail.Message, string) {
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	msg, code := initDistListMsg(opt, item.MimeContent)
	if code != "" {
		return nil, code
	}
	if item.ItemClass != "" && !isDistListClass(item.ItemClass) {
		return nil, "ErrorObjectTypeChanged"
	}
	name := distListRequestName(item, oxvcard.ReadDistListName(msg, opt))
	if name == "" {
		return nil, "ErrorInvalidPropertySet"
	}
	members := oxvcard.ReadDistListMembers(msg, opt)
	if item.Members != nil {
		members = dlMembersFromXML(item.Members)
	}
	if err := oxvcard.WriteDistListProps(msg, opt, name, members, nil); err != nil {
		return nil, "ErrorItemSave"
	}
	return finishDistListMsg(st, msg, item)
}

func initDistListMsg(opt oxvcard.Options, mc *oxews.MimeContent) (*oxcmail.Message, string) {
	if mc == nil {
		return &oxcmail.Message{}, ""
	}
	raw, ok := decodeMimeBase64(mc.Content)
	if !ok {
		return nil, "ErrorMimeContentInvalidBase64String"
	}
	imported, err := oxvcard.Import(raw, opt)
	if err != nil {
		return nil, "ErrorMimeContentConversionFailed"
	}
	if !isDistListClass(itemClass(imported.Props)) {
		return nil, "ErrorMimeContentConversionFailed"
	}
	return imported, ""
}

func finishDistListMsg(st *objectstore.Store, msg *oxcmail.Message, item createDistList) (*oxcmail.Message, string) {
	now := mapi.UnixToNTTime(time.Now())
	if !msg.Props.Has(mapi.PrCreationTime) {
		msg.Props.Set(mapi.PrCreationTime, now)
	}
	msg.Props.Set(mapi.PrLastModificationTime, now)
	if item.Body.Content != "" {
		msg.Props.Set(mapi.PrBody, oxews.ToCRLF(item.Body.Content))
	}
	if len(item.Categories.String) > 0 {
		if err := setNamedContactValue(st, &msg.Props, mapi.NameKeywords, mapi.PtMvUnicode, item.Categories.String); err != nil {
			return nil, "ErrorInvalidPropertySet"
		}
	}
	ext, code := extendedValues(st, item.Extended)
	if code != "" {
		return nil, code
	}
	for _, pv := range ext {
		msg.Props.Set(pv.Tag, pv.Value)
	}
	return msg, ""
}

func distListRequestName(item createDistList, fallback string) string {
	for _, s := range []string{item.DisplayName, item.Subject, fallback} {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func dlMembersFromXML(list *oxews.DLMemberList) []oxvcard.DistListMember {
	if list == nil {
		return nil
	}
	out := make([]oxvcard.DistListMember, 0, len(list.Member))
	for _, m := range list.Member {
		addr := strings.TrimSpace(m.Mailbox.EmailAddress)
		if addr == "" {
			continue
		}
		disp := strings.TrimSpace(m.Mailbox.Name)
		if disp == "" {
			disp = addr
		}
		out = append(out, oxvcard.DistListMember{Name: disp, Email: addr})
	}
	return out
}
