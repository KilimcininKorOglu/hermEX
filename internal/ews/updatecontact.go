package ews

import (
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
	"hermex/internal/oxvcard"
)

func isContactItem(st *objectstore.Store, id int64) bool {
	return isContactClass(storedClass(st, id))
}

func isDistListItem(st *objectstore.Store, id int64) bool {
	return isDistListClass(storedClass(st, id))
}

type contactUpdater struct {
	st          *objectstore.Store
	id          oxews.ItemID
	msg         *oxcmail.Message
	set         mapi.PropertyValues
	deletes     []mapi.PropTag
	catsTouched bool
	cats        []string
	photoUpdate *[]byte
}

func updateContact(st *objectstore.Store, id oxews.ItemID, ch itemChangeReq) itemResponseMessage {
	msg, err := st.OpenMessage(id.MessageID)
	if err != nil {
		return itemError("ErrorItemNotFound")
	}
	class := itemClass(msg.Props)
	if isDistListClass(class) {
		return updateDistList(st, id, ch)
	}
	if !isContactClass(class) {
		return itemError("ErrorInvalidPropertySet")
	}
	u := &contactUpdater{st: st, id: id, msg: msg}
	if code := u.collect(ch); code != "" {
		return itemError(code)
	}
	if code := u.commit(); code != "" {
		return itemError(code)
	}
	return itemFound(&itemsWrap{Contacts: []oxews.Contact{{
		ItemID: oxews.ItemIDElem{ID: ch.ItemID.ID, ChangeKey: changeKey(st, id.MessageID)},
	}}})
}

func updateDistList(st *objectstore.Store, id oxews.ItemID, ch itemChangeReq) itemResponseMessage {
	msg, err := st.OpenMessage(id.MessageID)
	if err != nil {
		return itemError("ErrorItemNotFound")
	}
	u := newDistListUpdater(st, id.MessageID, msg)
	if code := u.collect(ch); code != "" {
		return itemError(code)
	}
	if code := u.commit(); code != "" {
		return itemError(code)
	}
	return itemFound(&itemsWrap{DistributionLists: []oxews.DistributionList{{
		ItemID: oxews.ItemIDElem{ID: ch.ItemID.ID, ChangeKey: changeKey(st, id.MessageID)},
	}}})
}

type distListUpdater struct {
	st             *objectstore.Store
	msgID          int64
	opt            oxvcard.Options
	origName       string
	name           string
	origMembers    []oxvcard.DistListMember
	members        []oxvcard.DistListMember
	membersTouched bool
	nameTouched    bool
	set            mapi.PropertyValues
	deletes        []mapi.PropTag
	catsTouched    bool
	cats           []string
}

func newDistListUpdater(st *objectstore.Store, msgID int64, msg *oxcmail.Message) *distListUpdater {
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	origMembers := oxvcard.ReadDistListMembers(msg, opt)
	origName := oxvcard.ReadDistListName(msg, opt)
	return &distListUpdater{
		st:          st,
		msgID:       msgID,
		opt:         opt,
		origName:    origName,
		name:        origName,
		origMembers: origMembers,
		members:     origMembers,
	}
}

func (u *distListUpdater) collect(ch itemChangeReq) string {
	if code := u.collectUpdates(ch); code != "" {
		return code
	}
	ext, code := contactExtended(u.st, ch)
	if code != "" {
		return code
	}
	for _, pv := range ext.set {
		u.set.Set(pv.Tag, pv.Value)
	}
	u.deletes = append(u.deletes, ext.remove...)
	return ""
}

func (u *distListUpdater) collectUpdates(ch itemChangeReq) string {
	for _, sf := range ch.Updates.SetFields {
		if sf.Extended != nil {
			continue
		}
		if code := u.applySet(sf); code != "" {
			return code
		}
	}
	for _, af := range ch.Updates.AppendFields {
		if code := u.applyAppend(af); code != "" {
			return code
		}
	}
	for _, df := range ch.Updates.DeleteFields {
		if df.Extended != nil {
			continue
		}
		if code := u.applyDelete(df.FieldURI.URI); code != "" {
			return code
		}
	}
	return ""
}

func (u *distListUpdater) applySet(sf setItemField) string {
	uri := sf.FieldURI.URI
	switch uri {
	case "item:Subject":
		return u.setName(sf.DistributionList.Subject, sf.Contact.Subject)
	case "contacts:DisplayName", "distlist:DisplayName":
		return u.setName(sf.DistributionList.DisplayName, sf.Contact.DisplayName)
	case "distlist:Members":
		u.membersTouched = true
		u.members = dlMembersFromXML(sf.DistributionList.Members)
		return ""
	case "item:Body":
		body := sf.DistributionList.Body.Content
		if body == "" {
			body = sf.Contact.Body.Content
		}
		u.set.Set(mapi.PrBody, oxews.ToCRLF(body))
		return ""
	case "item:Categories":
		u.catsTouched = true
		u.cats = sf.DistributionList.Categories.String
		if len(u.cats) == 0 {
			u.cats = sf.Contact.Categories.String
		}
		return ""
	case "item:MimeContent":
		return u.applyMimeImport(sf.DistributionList.MimeContent, sf.Contact.MimeContent)
	default:
		return "ErrorInvalidPropertySet"
	}
}

func (u *distListUpdater) setName(primary, fallback string) string {
	val := strings.TrimSpace(primary)
	if val == "" {
		val = strings.TrimSpace(fallback)
	}
	if val == "" {
		return "ErrorInvalidPropertySet"
	}
	u.nameTouched = true
	u.name = val
	return ""
}

func (u *distListUpdater) applyMimeImport(primary, fallback *oxews.MimeContent) string {
	mc := primary
	if mc == nil {
		mc = fallback
	}
	imported, code := initDistListMsg(u.opt, mc)
	if code != "" {
		return code
	}
	u.nameTouched = true
	u.name = oxvcard.ReadDistListName(imported, u.opt)
	u.membersTouched = true
	u.members = oxvcard.ReadDistListMembers(imported, u.opt)
	if note := strProp(imported.Props, mapi.PrBody); note != "" {
		u.set.Set(mapi.PrBody, note)
	}
	u.applyImportedCategories(imported)
	return ""
}

func (u *distListUpdater) applyImportedCategories(imported *oxcmail.Message) {
	ids, err := u.st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameKeywords})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return
	}
	v, ok := imported.Props.Get(mapi.MakeTag(ids[0], mapi.PtMvUnicode))
	if !ok {
		return
	}
	vals, isSlice := v.([]string)
	if !isSlice {
		return
	}
	u.catsTouched = true
	u.cats = vals
}

func (u *distListUpdater) applyAppend(af setItemField) string {
	switch af.FieldURI.URI {
	case "distlist:Members":
		u.membersTouched = true
		u.members = append(u.members, dlMembersFromXML(af.DistributionList.Members)...)
		return ""
	case fieldCategories:
		u.catsTouched = true
		cur, err := u.st.GetCategories(u.msgID)
		if err != nil {
			cur = nil
		}
		added := af.DistributionList.Categories.String
		if len(added) == 0 {
			added = af.Contact.Categories.String
		}
		u.cats = appendUniqueStrings(cur, added)
		return ""
	default:
		return "ErrorInvalidPropertyAppend"
	}
}

func (u *distListUpdater) applyDelete(uri string) string {
	switch uri {
	case "distlist:Members":
		u.membersTouched = true
		u.members = nil
		return ""
	case "item:Body":
		u.deletes = append(u.deletes, mapi.PrBody)
		return ""
	case fieldCategories:
		u.catsTouched = true
		u.cats = nil
		return ""
	default:
		return "ErrorInvalidPropertySet"
	}
}

func (u *distListUpdater) commit() string {
	if u.nameTouched || u.membersTouched {
		tmp := &oxcmail.Message{}
		if err := oxvcard.WriteDistListProps(tmp, u.opt, u.name, u.members, u.origMembers); err != nil {
			return "ErrorItemSave"
		}
		for _, pv := range tmp.Props {
			u.set.Set(pv.Tag, pv.Value)
		}
		u.queueUnusedDLPropDelete(tmp.Props)
	}
	u.set.Set(mapi.PrLastModificationTime, mapi.UnixToNTTime(time.Now()))
	if err := u.st.ModifyMessageProperties(u.msgID, u.set, u.deletes...); err != nil {
		return "ErrorItemSave"
	}
	if u.catsTouched {
		if err := u.st.SetCategories(u.msgID, u.cats); err != nil {
			return "ErrorItemSave"
		}
	}
	return ""
}

func (u *distListUpdater) queueUnusedDLPropDelete(written mapi.PropertyValues) {
	managed, err := oxvcard.DistListManagedTags(u.opt)
	if err != nil {
		return
	}
	for _, tag := range managed {
		if tag == mapi.PrBody || tag == mapi.PrMessageClass {
			continue
		}
		if !written.Has(tag) {
			u.deletes = append(u.deletes, tag)
		}
	}
}

func contactExtended(st *objectstore.Store, ch itemChangeReq) (extUpdate, string) {
	var extDeletes []deleteItemField
	for _, df := range ch.Updates.DeleteFields {
		if df.Extended != nil {
			extDeletes = append(extDeletes, df)
		}
	}
	ch.Updates.DeleteFields = extDeletes
	return extendedUpdate(st, ch)
}

func (u *contactUpdater) collect(ch itemChangeReq) string {
	if code := u.collectSetsAndAppends(ch); code != "" {
		return code
	}
	for _, df := range ch.Updates.DeleteFields {
		if df.Extended != nil {
			continue
		}
		if code := u.applyDelete(df); code != "" {
			return code
		}
	}
	ext, code := contactExtended(u.st, ch)
	if code != "" {
		return code
	}
	for _, pv := range ext.set {
		u.set.Set(pv.Tag, pv.Value)
	}
	u.deletes = append(u.deletes, ext.remove...)
	return ""
}

func (u *contactUpdater) collectSetsAndAppends(ch itemChangeReq) string {
	for _, sf := range ch.Updates.SetFields {
		if sf.Extended != nil {
			continue
		}
		if code := u.applySet(sf); code != "" {
			return code
		}
	}
	for _, af := range ch.Updates.AppendFields {
		if code := u.applyAppend(af); code != "" {
			return code
		}
	}
	return ""
}

func (u *contactUpdater) applySet(sf setItemField) string {
	if sf.Indexed != nil {
		return u.applyIndexedSet(*sf.Indexed, sf.Contact)
	}
	uri := sf.FieldURI.URI
	if uri == "item:MimeContent" {
		return u.applyMimeImport(sf.Contact.MimeContent)
	}
	if tag, ok := contactScalarTagMap[uri]; ok {
		val := createScalarStrings(sf.Contact)[uri]
		u.set.Set(tag, val)
		return ""
	}
	if name, ok := contactNamedStrMap[uri]; ok {
		val := createScalarStrings(sf.Contact)[uri]
		if err := setNamedContactValue(u.st, &u.set, name, mapi.PtUnicode, val); err != nil {
			return "ErrorInternalServerError"
		}
		return ""
	}
	return u.applySpecialSet(uri, sf.Contact)
}

func (u *contactUpdater) applyMimeImport(mc *oxews.MimeContent) string {
	if mc == nil {
		return "ErrorMimeContentInvalidBase64String"
	}
	raw, ok := decodeMimeBase64(mc.Content)
	if !ok {
		return "ErrorMimeContentInvalidBase64String"
	}
	opt := oxvcard.Options{Resolver: u.st.GetNamedPropIDs}
	imported, err := oxvcard.Import(raw, opt)
	if err != nil {
		return "ErrorMimeContentConversionFailed"
	}
	managed, err := oxvcard.ManagedTags(opt)
	if err != nil {
		return "ErrorInternalServerError"
	}
	for _, tag := range managed {
		if !imported.Props.Has(tag) {
			u.deletes = append(u.deletes, tag)
		}
	}
	for _, pv := range imported.Props {
		u.set.Set(pv.Tag, pv.Value)
	}
	return ""
}

func (u *contactUpdater) applySpecialSet(uri string, c createContact) string {
	switch uri {
	case "item:Body", "contacts:Notes":
		return u.setBodyField(uri, c)
	case "item:Categories":
		u.catsTouched = true
		u.cats = c.Categories.String
		return ""
	case "item:Importance", "item:Sensitivity", "contacts:FileAsMapping", "contacts:PostalAddressIndex":
		if err := applyCreateContactEnums(u.st, &u.set, c); err != nil {
			return "ErrorInvalidPropertySet"
		}
		return ""
	case "contacts:Birthday", "contacts:WeddingAnniversary", "contacts:Children":
		return u.applyDateOrChildrenSet(uri, c)
	case "contacts:Photo":
		b, ok := decodeMimeBase64(c.Photo)
		if !ok {
			return "ErrorInvalidPropertySet"
		}
		u.photoUpdate = &b
		return ""
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) setBodyField(uri string, c createContact) string {
	if uri == "contacts:Notes" {
		u.set.Set(mapi.PrBody, oxews.ToCRLF(c.Notes))
		u.deletes = append(u.deletes, mapi.PrHTML)
		return ""
	}
	if strings.EqualFold(c.Body.Type, "HTML") {
		u.set.Set(mapi.PrHTML, []byte(oxews.ToCRLF(c.Body.Content)))
		u.deletes = append(u.deletes, mapi.PrBody)
		return ""
	}
	u.set.Set(mapi.PrBody, oxews.ToCRLF(c.Body.Content))
	u.deletes = append(u.deletes, mapi.PrHTML)
	return ""
}

func (u *contactUpdater) applyDateOrChildrenSet(uri string, c createContact) string {
	switch uri {
	case "contacts:Birthday":
		t, ok := parseContactTime(c.Birthday)
		if !ok {
			return "ErrorInvalidPropertySet"
		}
		u.set.Set(mapi.PrBirthday, mapi.UnixToNTTime(t))
		return ""
	case "contacts:WeddingAnniversary":
		t, ok := parseContactTime(c.WeddingAnniversary)
		if !ok {
			return "ErrorInvalidPropertySet"
		}
		u.set.Set(mapi.PrWeddingAnniversary, mapi.UnixToNTTime(t))
		return ""
	case "contacts:Children":
		if c.Children != nil {
			u.set.Set(mapi.PrChildrensNames, c.Children.String)
		} else {
			u.deletes = append(u.deletes, mapi.PrChildrensNames)
		}
		return ""
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) applyIndexedSet(idx oxews.PathToField, c createContact) string {
	switch idx.URI {
	case "contacts:PhoneNumber":
		return u.setPhoneIndexed(idx.Index, c.PhoneNumbers)
	case "contacts:EmailAddress":
		return u.setEmailIndexed(idx.Index, c.EmailAddresses)
	case "contacts:ImAddress":
		return u.setIMIndexed(idx.Index, c.ImAddresses)
	default:
		return u.setAddressIndexed(idx, c.PhysicalAddresses)
	}
}

func (u *contactUpdater) setPhoneIndexed(key string, dict *oxews.PhoneDictionary) string {
	tag, ok := phoneKeyTag(key)
	if !ok || dict == nil {
		return "ErrorInvalidPropertySet"
	}
	for _, pe := range dict.Entries {
		if pe.Key == key {
			u.set.Set(tag, pe.Value)
			return ""
		}
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) setEmailIndexed(key string, dict *oxews.EmailDictionary) string {
	if dict == nil {
		return "ErrorInvalidPropertySet"
	}
	for _, ee := range dict.Entries {
		if ee.Key == key {
			if err := setEmailEntry(u.st, &u.set, ee); err != nil {
				return "ErrorInvalidPropertySet"
			}
			return ""
		}
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) setIMIndexed(key string, dict *oxews.ImDictionary) string {
	if dict == nil {
		return "ErrorInvalidPropertySet"
	}
	for _, ie := range dict.Entries {
		if ie.Key == key {
			if err := setIMEntry(u.st, &u.set, ie); err != nil {
				return "ErrorInvalidPropertySet"
			}
			return ""
		}
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) setAddressIndexed(idx oxews.PathToField, dict *oxews.AddressDictionary) string {
	tag, named, ok := resolveIndexedField(idx)
	if !ok || dict == nil {
		return "ErrorInvalidPropertySet"
	}
	sub := strings.TrimPrefix(idx.URI, "contacts:PhysicalAddress:")
	for _, ae := range dict.Entries {
		if ae.Key != idx.Index {
			continue
		}
		val, okVal := addressEntrySubfield(ae, sub)
		if !okVal {
			return "ErrorInvalidPropertySet"
		}
		if named != nil {
			if err := setNamedContactValue(u.st, &u.set, *named, mapi.PtUnicode, val); err != nil {
				return "ErrorInternalServerError"
			}
			return ""
		}
		u.set.Set(tag, val)
		return ""
	}
	return "ErrorInvalidPropertySet"
}

func addressEntrySubfield(ae oxews.AddressEntry, sub string) (string, bool) {
	switch sub {
	case "Street":
		return ae.Street, true
	case "City":
		return ae.City, true
	case "State":
		return ae.State, true
	case "CountryOrRegion":
		return ae.CountryOrRegion, true
	case "PostalCode":
		return ae.PostalCode, true
	}
	return "", false
}

func (u *contactUpdater) applyAppend(af setItemField) string {
	switch af.FieldURI.URI {
	case fieldBody:
		appendBodyProps(u.msg.Props, af.Contact.Body.Type, af.Contact.Body.Content, &u.set, &u.deletes)
		return ""
	case fieldCategories:
		cur := u.cats
		if !u.catsTouched {
			loaded, err := u.st.GetCategories(u.id.MessageID)
			if err == nil {
				cur = loaded
			}
			u.catsTouched = true
		}
		u.cats = appendUniqueStrings(cur, af.Contact.Categories.String)
		return ""
	default:
		return "ErrorInvalidPropertyAppend"
	}
}

func (u *contactUpdater) applyDelete(df deleteItemField) string {
	if df.Indexed != nil {
		return u.applyIndexedDelete(*df.Indexed)
	}
	uri := df.FieldURI.URI
	if tag, ok := contactScalarTagMap[uri]; ok {
		u.deletes = append(u.deletes, tag)
		return ""
	}
	if name, ok := contactNamedStrMap[uri]; ok {
		u.queueNamedDelete(name, mapi.PtUnicode)
		return ""
	}
	return u.applySpecialDelete(uri)
}

var contactClearTagMap = map[string][]mapi.PropTag{
	"item:Body":                   {mapi.PrBody, mapi.PrHTML},
	"contacts:Notes":              {mapi.PrBody, mapi.PrHTML},
	"item:Importance":             {mapi.PrImportance},
	"item:Sensitivity":            {mapi.PrSensitivity},
	"contacts:Birthday":           {mapi.PrBirthday},
	"contacts:WeddingAnniversary": {mapi.PrWeddingAnniversary},
	"contacts:Children":           {mapi.PrChildrensNames},
}

func (u *contactUpdater) applySpecialDelete(uri string) string {
	if tags, ok := contactClearTagMap[uri]; ok {
		u.deletes = append(u.deletes, tags...)
		return ""
	}
	switch uri {
	case "item:Categories":
		u.catsTouched = true
		u.cats = nil
		return ""
	case "contacts:FileAsMapping":
		u.queueNamedDelete(mapi.NameFileAsID, mapi.PtLong)
		return ""
	case "contacts:PostalAddressIndex":
		u.queueNamedDelete(mapi.NamePostalAddressID, mapi.PtLong)
		return ""
	case "contacts:Photo":
		var empty []byte
		u.photoUpdate = &empty
		return ""
	}
	return "ErrorInvalidPropertySet"
}

func (u *contactUpdater) applyIndexedDelete(idx oxews.PathToField) string {
	if idx.URI == "contacts:EmailAddress" {
		for _, slot := range emailSlotDefs {
			if slot.key == idx.Index {
				u.queueNamedDelete(slot.addr, mapi.PtUnicode)
				u.queueNamedDelete(slot.name, mapi.PtUnicode)
				u.queueNamedDelete(slot.typ, mapi.PtUnicode)
				return ""
			}
		}
		return "ErrorInvalidPropertySet"
	}
	tag, named, ok := resolveIndexedField(idx)
	if !ok {
		return "ErrorInvalidPropertySet"
	}
	if named != nil {
		u.queueNamedDelete(*named, mapi.PtUnicode)
		return ""
	}
	u.deletes = append(u.deletes, tag)
	return ""
}

func (u *contactUpdater) queueNamedDelete(name mapi.PropertyName, typ mapi.PropType) {
	ids, err := u.st.GetNamedPropIDs(false, []mapi.PropertyName{name})
	if err != nil || len(ids) != 1 || ids[0] == 0 {
		return
	}
	u.deletes = append(u.deletes, mapi.MakeTag(ids[0], typ))
}

func (u *contactUpdater) commit() string {
	u.set.Set(mapi.PrLastModificationTime, mapi.UnixToNTTime(time.Now()))
	var keptDeletes []mapi.PropTag
	for _, tag := range u.deletes {
		if !u.set.Has(tag) {
			keptDeletes = append(keptDeletes, tag)
		}
	}
	if err := u.st.ModifyMessageProperties(u.id.MessageID, u.set, keptDeletes...); err != nil {
		return "ErrorItemSave"
	}
	if u.catsTouched {
		if err := u.st.SetCategories(u.id.MessageID, u.cats); err != nil {
			return "ErrorItemSave"
		}
	}
	if u.photoUpdate != nil {
		if err := replaceContactPhoto(u.st, u.id.MessageID, *u.photoUpdate); err != nil {
			return "ErrorItemSave"
		}
	}
	return ""
}
