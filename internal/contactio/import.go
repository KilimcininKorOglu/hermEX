package contactio

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

// MaxImportContacts caps a single bulk contact import batch.
const MaxImportContacts = 5000

const maxReportedErrors = 50

// DuplicatePolicy defines how bulk import handles matches against existing contacts.
type DuplicatePolicy string

const (
	PolicySkip   DuplicatePolicy = "skip"
	PolicyUpdate DuplicatePolicy = "update"
	PolicyCreate DuplicatePolicy = "create"
)

// ImportOptions configures bulk contact parsing, deduplication, and AV scanning.
type ImportOptions struct {
	Format          string
	Filename        string
	DuplicatePolicy string
	DryRun          bool
	ScanPhoto       func(data []byte) bool
}

// ImportError records one contact or group entry that failed validation or storage.
type ImportError struct {
	Index int    `json:"index"`
	Name  string `json:"name,omitempty"`
	Error string `json:"error"`
}

// ImportSummary summarizes a bulk contact import run.
type ImportSummary struct {
	Format  string        `json:"format"`
	Policy  string        `json:"policy"`
	DryRun  bool          `json:"dry_run"`
	Total   int           `json:"total"`
	Created int           `json:"created"`
	Updated int           `json:"updated"`
	Skipped int           `json:"skipped"`
	Failed  int           `json:"failed"`
	Errors  []ImportError `json:"errors,omitempty"`
}

// NormalizePolicy validates the duplicate policy ("skip" default, "update", or "create").
func NormalizePolicy(raw string) (DuplicatePolicy, error) {
	p := DuplicatePolicy(strings.ToLower(strings.TrimSpace(raw)))
	switch p {
	case "", PolicySkip:
		return PolicySkip, nil
	case PolicyUpdate, PolicyCreate:
		return p, nil
	default:
		return "", fmt.Errorf("invalid duplicate policy %q (expected skip, update, or create)", raw)
	}
}

// DetectFormat determines whether raw is vcf or csv from explicit hint, filename, or content.
func DetectFormat(explicit, filename string, raw []byte) (string, error) {
	f := strings.ToLower(strings.TrimSpace(explicit))
	switch f {
	case FormatVCF, "vcard":
		return FormatVCF, nil
	case FormatCSV:
		return FormatCSV, nil
	case "":
		return inferFormatFromMetaOrBytes(filename, raw)
	default:
		return "", fmt.Errorf("unsupported import format %q (expected vcf or csv)", explicit)
	}
}

func inferFormatFromMetaOrBytes(filename string, raw []byte) (string, error) {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".vcf", ".vcard":
		return FormatVCF, nil
	case ".csv":
		return FormatCSV, nil
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))
	if strings.Contains(strings.ToUpper(trimmed), "BEGIN:VCARD") {
		return FormatVCF, nil
	}
	if strings.Contains(trimmed, ",") || strings.Contains(trimmed, ";") {
		return FormatCSV, nil
	}
	return "", errors.New("could not detect format (specify vcf or csv)")
}

// Import parses a multi-vCard or CSV payload and creates, updates, or skips
// contacts and distribution lists in st's Contacts folder.
func Import(st *objectstore.Store, raw []byte, opt ImportOptions) (ImportSummary, error) {
	if st == nil {
		return ImportSummary{}, errors.New("contactio: store is required")
	}
	format, err := DetectFormat(opt.Format, opt.Filename, raw)
	if err != nil {
		return ImportSummary{}, err
	}
	policy, err := NormalizePolicy(opt.DuplicatePolicy)
	if err != nil {
		return ImportSummary{}, err
	}
	items, err := parseBulkItems(st, raw, format)
	if err != nil {
		return ImportSummary{}, err
	}
	if len(items) > MaxImportContacts {
		return ImportSummary{}, fmt.Errorf("import exceeds maximum of %d contacts (%d supplied)", MaxImportContacts, len(items))
	}
	return applyImportedItems(st, format, policy, opt, items)
}

func parseBulkItems(st *objectstore.Store, raw []byte, format string) ([]oxvcard.ImportedItem, error) {
	vcOpt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	if format == FormatCSV {
		return oxvcard.ImportCSV(raw, vcOpt)
	}
	return oxvcard.ImportAll(bytes.TrimSpace(raw), vcOpt)
}

type existingEntry struct {
	ID      int64
	IsGroup bool
}

type existingIndex struct {
	email1Tag   mapi.PropTag
	uidTag      mapi.PropTag
	byUID       map[string]existingEntry
	byEmail     map[string]existingEntry
	byNamePhone map[string]existingEntry
	byGroupName map[string]existingEntry
	nextSynthID int64
}

func applyImportedItems(st *objectstore.Store, format string, policy DuplicatePolicy, opt ImportOptions, items []oxvcard.ImportedItem) (ImportSummary, error) {
	idx, err := buildExistingIndex(st)
	if err != nil {
		return ImportSummary{}, err
	}
	sum := ImportSummary{
		Format: format,
		Policy: string(policy),
		DryRun: opt.DryRun,
		Total:  len(items),
	}
	for _, item := range items {
		processOneItem(st, idx, item, policy, opt, &sum)
	}
	return sum, nil
}

func buildExistingIndex(st *objectstore.Store) (*existingIndex, error) {
	vcOpt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	email1Tag, err := oxvcard.ResolveNameTag(vcOpt, mapi.NameEmail1Address, mapi.PtUnicode, false)
	if err != nil {
		return nil, err
	}
	uidTag, err := oxvcard.ResolveNameTag(vcOpt, mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "VCardUID"}, mapi.PtUnicode, false)
	if err != nil {
		return nil, err
	}
	idx := &existingIndex{
		email1Tag:   email1Tag,
		uidTag:      uidTag,
		byUID:       map[string]existingEntry{},
		byEmail:     map[string]existingEntry{},
		byNamePhone: map[string]existingEntry{},
		byGroupName: map[string]existingEntry{},
		nextSynthID: -1,
	}
	objs, err := st.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		msg, mErr := st.OpenMessage(o.ID)
		if mErr != nil {
			continue
		}
		idx.recordMessage(o.ID, msg)
	}
	return idx, nil
}

func (idx *existingIndex) recordMessage(id int64, msg *oxcmail.Message) {
	group := isDistList(msg)
	uid := propStr(msg, idx.uidTag)
	if group {
		idx.recordGroupKeys(id, uid, firstNonEmpty(propStr(msg, mapi.PrSubject), propStr(msg, mapi.PrDisplayName)))
		return
	}
	idx.recordContactKeys(id, uid, propStr(msg, idx.email1Tag), propStr(msg, mapi.PrDisplayName), primaryPhoneOf(msg))
}

func (idx *existingIndex) recordItem(id int64, item oxvcard.ImportedItem) {
	if item.IsGroup {
		idx.recordGroupKeys(id, item.ExplicitUID, item.GroupName)
		return
	}
	if item.Message == nil {
		return
	}
	idx.recordContactKeys(id, item.ExplicitUID, propStr(item.Message, idx.email1Tag), propStr(item.Message, mapi.PrDisplayName), primaryPhoneOf(item.Message))
}

func (idx *existingIndex) recordGroupKeys(id int64, uid, name string) {
	entry := existingEntry{ID: id, IsGroup: true}
	idx.setUID(uid, entry)
	if gKey := normalizeNameKey(name); gKey != "" {
		if _, exists := idx.byGroupName[gKey]; !exists {
			idx.byGroupName[gKey] = entry
		}
	}
}

func (idx *existingIndex) recordContactKeys(id int64, uid, email, name, phone string) {
	entry := existingEntry{ID: id, IsGroup: false}
	idx.setUID(uid, entry)
	if em := strings.ToLower(strings.TrimSpace(email)); em != "" {
		if _, exists := idx.byEmail[em]; !exists {
			idx.byEmail[em] = entry
		}
	}
	if npKey := namePhoneKey(name, phone); npKey != "" {
		if _, exists := idx.byNamePhone[npKey]; !exists {
			idx.byNamePhone[npKey] = entry
		}
	}
}

func (idx *existingIndex) setUID(raw string, entry existingEntry) {
	if uid := strings.ToLower(strings.TrimSpace(raw)); uid != "" {
		if _, exists := idx.byUID[uid]; !exists {
			idx.byUID[uid] = entry
		}
	}
}

func (idx *existingIndex) findMatch(item oxvcard.ImportedItem) (existingEntry, bool) {
	if uid := strings.ToLower(strings.TrimSpace(item.ExplicitUID)); uid != "" {
		if hit, ok := idx.byUID[uid]; ok {
			return hit, true
		}
	}
	if item.IsGroup {
		return idx.findGroupMatch(item.GroupName)
	}
	return idx.findContactMatch(item.Message)
}

func (idx *existingIndex) findGroupMatch(name string) (existingEntry, bool) {
	if gKey := normalizeNameKey(name); gKey != "" {
		if hit, ok := idx.byGroupName[gKey]; ok {
			return hit, true
		}
	}
	return existingEntry{}, false
}

func (idx *existingIndex) findContactMatch(msg *oxcmail.Message) (existingEntry, bool) {
	if msg == nil {
		return existingEntry{}, false
	}
	if em := strings.ToLower(strings.TrimSpace(propStr(msg, idx.email1Tag))); em != "" {
		if hit, ok := idx.byEmail[em]; ok {
			return hit, true
		}
	}
	if npKey := namePhoneKey(propStr(msg, mapi.PrDisplayName), primaryPhoneOf(msg)); npKey != "" {
		if hit, ok := idx.byNamePhone[npKey]; ok {
			return hit, true
		}
	}
	return existingEntry{}, false
}

func processOneItem(st *objectstore.Store, idx *existingIndex, item oxvcard.ImportedItem, policy DuplicatePolicy, opt ImportOptions, sum *ImportSummary) {
	if item.Error != "" {
		recordItemFailure(sum, item.Index, itemName(item), item.Error)
		return
	}
	if photoInfected(item, opt.ScanPhoto) {
		recordItemFailure(sum, item.Index, itemName(item), "contact photo rejected: virus detected")
		return
	}
	match, matched := idx.findMatch(item)
	if matched && policy == PolicySkip {
		sum.Skipped++
		return
	}
	if matched && policy == PolicyUpdate {
		applyUpdate(st, match, item, opt.DryRun, sum)
		return
	}
	applyCreate(st, idx, item, opt.DryRun, sum)
}

func applyUpdate(st *objectstore.Store, match existingEntry, item oxvcard.ImportedItem, dryRun bool, sum *ImportSummary) {
	if match.IsGroup != item.IsGroup {
		recordItemFailure(sum, item.Index, itemName(item), "cannot update across contact and distribution list kinds")
		return
	}
	if !dryRun && match.ID > 0 {
		if err := storeItemUpdate(st, match.ID, item); err != nil {
			recordItemFailure(sum, item.Index, itemName(item), err.Error())
			return
		}
	}
	sum.Updated++
}

func applyCreate(st *objectstore.Store, idx *existingIndex, item oxvcard.ImportedItem, dryRun bool, sum *ImportSummary) {
	id := idx.nextSynthID
	if dryRun {
		idx.nextSynthID--
	} else {
		var err error
		id, err = storeItemCreate(st, item)
		if err != nil {
			recordItemFailure(sum, item.Index, itemName(item), err.Error())
			return
		}
	}
	idx.recordItem(id, item)
	sum.Created++
}

func storeItemCreate(st *objectstore.Store, item oxvcard.ImportedItem) (int64, error) {
	if item.IsGroup {
		msg, err := buildDistListMessage(st, item)
		if err != nil {
			return 0, err
		}
		return st.CreateMessage(mapi.PrivateFIDContacts, msg)
	}
	return st.CreateMessage(mapi.PrivateFIDContacts, item.Message)
}

func buildDistListMessage(st *objectstore.Store, item oxvcard.ImportedItem) (*oxcmail.Message, error) {
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	msg := &oxcmail.Message{}
	members := make([]oxvcard.DistListMember, 0, len(item.Members))
	for _, m := range item.Members {
		members = append(members, oxvcard.DistListMember{Name: m, Email: m})
	}
	if err := oxvcard.WriteDistListProps(msg, opt, item.GroupName, members, nil); err != nil {
		return nil, err
	}
	if item.ExplicitUID != "" {
		if err := oxvcard.SetVCardUID(msg, opt, item.ExplicitUID); err != nil {
			return nil, err
		}
	}
	return msg, nil
}

func storeItemUpdate(st *objectstore.Store, id int64, item oxvcard.ImportedItem) error {
	if item.IsGroup {
		opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
		var existing []oxvcard.DistListMember
		if prevMsg, err := st.OpenMessage(id); err == nil {
			existing = oxvcard.ReadDistListMembers(prevMsg, opt)
		}
		tmp := &oxcmail.Message{}
		members := make([]oxvcard.DistListMember, 0, len(item.Members))
		for _, m := range item.Members {
			members = append(members, oxvcard.DistListMember{Name: m, Email: m})
		}
		if err := oxvcard.WriteDistListProps(tmp, opt, item.GroupName, members, existing); err != nil {
			return err
		}
		if item.ExplicitUID != "" {
			if err := oxvcard.SetVCardUID(tmp, opt, item.ExplicitUID); err != nil {
				return err
			}
		}
		return st.SetMessageProperties(id, tmp.Props)
	}
	return updateIndividualContact(st, id, item.Message, item.ExplicitUID != "")
}

func updateIndividualContact(st *objectstore.Store, id int64, incoming *oxcmail.Message, hasExplicitUID bool) error {
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	managed, err := oxvcard.ManagedTags(opt)
	if err != nil {
		return err
	}
	if tag, tErr := oxvcard.ResolveNameTag(opt, mapi.NameFileAs, mapi.PtUnicode, false); tErr == nil && tag != 0 && incoming.Props.Has(tag) {
		managed = append(managed, tag)
	}
	if !hasExplicitUID {
		managed, incoming = preserveExistingUID(st, opt, managed, incoming)
	}
	hasIncomingPhoto := len(incoming.Attachments) > 0
	if !hasIncomingPhoto {
		managed = withoutHasPicture(st, managed)
	}
	cleared := clearedManagedTags(managed, incoming.Props)
	if err := st.ModifyMessageProperties(id, incoming.Props, cleared...); err != nil {
		return err
	}
	if !hasIncomingPhoto {
		return nil
	}
	return swapContactPhoto(st, id, incoming.Attachments[0])
}

func clearedManagedTags(managed []mapi.PropTag, props mapi.PropertyValues) []mapi.PropTag {
	var cleared []mapi.PropTag
	for _, tag := range managed {
		if !props.Has(tag) {
			cleared = append(cleared, tag)
		}
	}
	return cleared
}

func preserveExistingUID(st *objectstore.Store, opt oxvcard.Options, managed []mapi.PropTag, incoming *oxcmail.Message) ([]mapi.PropTag, *oxcmail.Message) {
	uidTag, err := oxvcard.ResolveNameTag(opt, mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "VCardUID"}, mapi.PtUnicode, false)
	if err != nil || uidTag == 0 {
		return managed, incoming
	}
	filteredManaged := withoutPropTag(managed, uidTag)
	if !incoming.Props.Has(uidTag) {
		return filteredManaged, incoming
	}
	clone := &oxcmail.Message{Attachments: incoming.Attachments}
	for _, pv := range incoming.Props {
		if pv.Tag != uidTag {
			clone.Props = append(clone.Props, pv)
		}
	}
	return filteredManaged, clone
}

func withoutPropTag(tags []mapi.PropTag, drop mapi.PropTag) []mapi.PropTag {
	out := make([]mapi.PropTag, 0, len(tags))
	for _, tag := range tags {
		if tag != drop {
			out = append(out, tag)
		}
	}
	return out
}

func withoutHasPicture(st *objectstore.Store, tags []mapi.PropTag) []mapi.PropTag {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameHasPicture})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return tags
	}
	picID := ids[0]
	out := make([]mapi.PropTag, 0, len(tags))
	for _, tag := range tags {
		if tag.ID() != picID {
			out = append(out, tag)
		}
	}
	return out
}

func swapContactPhoto(st *objectstore.Store, id int64, att oxcmail.Attachment) error {
	cur, err := st.OpenMessage(id)
	if err != nil {
		return err
	}
	if num, _, has := objectstore.ContactPhotoAttachment(cur); has {
		// #nosec G115 -- signed and unsigned views of the same 32-bit attachment number
		if err := st.DeleteAttachment(id, uint32(num)); err != nil {
			return err
		}
	}
	_, _, err = st.CreateAttachment(id, att.Props)
	return err
}

func photoInfected(item oxvcard.ImportedItem, scan func([]byte) bool) bool {
	if scan == nil || item.IsGroup || item.Message == nil {
		return false
	}
	if att, ok := oxvcard.PhotoAttachment(item.Message); ok {
		if v, has := att.Props.Get(mapi.PrAttachDataBin); has {
			if data, isBytes := v.([]byte); isBytes && len(data) > 0 && scan(data) {
				return true
			}
		}
	}
	return false
}

func recordItemFailure(sum *ImportSummary, index int, name, reason string) {
	sum.Failed++
	if len(sum.Errors) < maxReportedErrors {
		sum.Errors = append(sum.Errors, ImportError{
			Index: index,
			Name:  name,
			Error: reason,
		})
	}
}

func itemName(item oxvcard.ImportedItem) string {
	if item.IsGroup {
		return item.GroupName
	}
	return propStr(item.Message, mapi.PrDisplayName)
}

func primaryPhoneOf(msg *oxcmail.Message) string {
	for _, tag := range []mapi.PropTag{
		mapi.PrMobileTelephoneNumber,
		mapi.PrBusinessTelephoneNumber,
		mapi.PrHomeTelephoneNumber,
		mapi.PrOtherTelephoneNumber,
	} {
		if v := strings.TrimSpace(propStr(msg, tag)); v != "" {
			return v
		}
	}
	return ""
}

func normalizeNameKey(raw string) string {
	return strings.ToLower(strings.Join(strings.Fields(raw), " "))
}

func normalizePhoneKey(raw string) string {
	out := make([]byte, 0, len(raw))
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			out = append(out, byte(r))
		}
	}
	return string(out)
}

func namePhoneKey(name, phone string) string {
	n := normalizeNameKey(name)
	p := normalizePhoneKey(phone)
	if n == "" || p == "" {
		return ""
	}
	return n + "|" + p
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
