package contactdedup

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

var (
	errInvalidMergeIDs = errors.New("contactdedup: primary_id and at least one distinct secondary_id are required")
	errNotContactObj   = errors.New("contactdedup: object is not a live contact")
	davResourceName    = mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "DavResourceName"}
)

type loadedContact struct {
	id       int64
	folderID int64
	msg      *oxcmail.Message
	view     ContactView
	photo    []byte
	hasPhoto bool
}

type scalarFieldDef struct {
	name string
	get  func(ContactView) string
	set  func(*ContactView, string)
}

var conflictScalarFields = []scalarFieldDef{
	{"name", func(v ContactView) string { return v.Name }, func(v *ContactView, s string) { v.Name = s }},
	{"first_name", func(v ContactView) string { return v.FirstName }, func(v *ContactView, s string) { v.FirstName = s }},
	{"middle_name", func(v ContactView) string { return v.MiddleName }, func(v *ContactView, s string) { v.MiddleName = s }},
	{"last_name", func(v ContactView) string { return v.LastName }, func(v *ContactView, s string) { v.LastName = s }},
	{"prefix", func(v ContactView) string { return v.Prefix }, func(v *ContactView, s string) { v.Prefix = s }},
	{"suffix", func(v ContactView) string { return v.Suffix }, func(v *ContactView, s string) { v.Suffix = s }},
	{"nickname", func(v ContactView) string { return v.Nickname }, func(v *ContactView, s string) { v.Nickname = s }},
	{"file_as", func(v ContactView) string { return v.FileAs }, func(v *ContactView, s string) { v.FileAs = s }},
	{"company", func(v ContactView) string { return v.Company }, func(v *ContactView, s string) { v.Company = s }},
	{"department", func(v ContactView) string { return v.Department }, func(v *ContactView, s string) { v.Department = s }},
	{"job_title", func(v ContactView) string { return v.JobTitle }, func(v *ContactView, s string) { v.JobTitle = s }},
	{"profession", func(v ContactView) string { return v.Profession }, func(v *ContactView, s string) { v.Profession = s }},
	{"office", func(v ContactView) string { return v.Office }, func(v *ContactView, s string) { v.Office = s }},
	{"manager", func(v ContactView) string { return v.Manager }, func(v *ContactView, s string) { v.Manager = s }},
	{"assistant", func(v ContactView) string { return v.Assistant }, func(v *ContactView, s string) { v.Assistant = s }},
	{"spouse", func(v ContactView) string { return v.Spouse }, func(v *ContactView, s string) { v.Spouse = s }},
	{"web_page", func(v ContactView) string { return v.WebPage }, func(v *ContactView, s string) { v.WebPage = s }},
	{"birthday", func(v ContactView) string { return v.Birthday }, func(v *ContactView, s string) { v.Birthday = s }},
	{"anniversary", func(v ContactView) string { return v.Anniversary }, func(v *ContactView, s string) { v.Anniversary = s }},
	{"im_address", func(v ContactView) string { return v.IMAddress }, func(v *ContactView, s string) { v.IMAddress = s }},
	{"billing", func(v ContactView) string { return v.Billing }, func(v *ContactView, s string) { v.Billing = s }},
	{"phone", func(v ContactView) string { return v.Phone }, func(v *ContactView, s string) { v.Phone = s }},
	{"mobile_phone", func(v ContactView) string { return v.MobilePhone }, func(v *ContactView, s string) { v.MobilePhone = s }},
	{"home_phone", func(v ContactView) string { return v.HomePhone }, func(v *ContactView, s string) { v.HomePhone = s }},
	{"other_phone", func(v ContactView) string { return v.OtherPhone }, func(v *ContactView, s string) { v.OtherPhone = s }},
	{"business_fax", func(v ContactView) string { return v.BusinessFax }, func(v *ContactView, s string) { v.BusinessFax = s }},
	{"home_street", func(v ContactView) string { return v.HomeStreet }, func(v *ContactView, s string) { v.HomeStreet = s }},
	{"home_city", func(v ContactView) string { return v.HomeCity }, func(v *ContactView, s string) { v.HomeCity = s }},
	{"home_state", func(v ContactView) string { return v.HomeState }, func(v *ContactView, s string) { v.HomeState = s }},
	{"home_postal", func(v ContactView) string { return v.HomePostal }, func(v *ContactView, s string) { v.HomePostal = s }},
	{"home_country", func(v ContactView) string { return v.HomeCountry }, func(v *ContactView, s string) { v.HomeCountry = s }},
	{"work_street", func(v ContactView) string { return v.WorkStreet }, func(v *ContactView, s string) { v.WorkStreet = s }},
	{"work_city", func(v ContactView) string { return v.WorkCity }, func(v *ContactView, s string) { v.WorkCity = s }},
	{"work_state", func(v ContactView) string { return v.WorkState }, func(v *ContactView, s string) { v.WorkState = s }},
	{"work_postal", func(v ContactView) string { return v.WorkPostal }, func(v *ContactView, s string) { v.WorkPostal = s }},
	{"work_country", func(v ContactView) string { return v.WorkCountry }, func(v *ContactView, s string) { v.WorkCountry = s }},
	{"other_street", func(v ContactView) string { return v.OtherStreet }, func(v *ContactView, s string) { v.OtherStreet = s }},
	{"other_city", func(v ContactView) string { return v.OtherCity }, func(v *ContactView, s string) { v.OtherCity = s }},
	{"other_state", func(v ContactView) string { return v.OtherState }, func(v *ContactView, s string) { v.OtherState = s }},
	{"other_postal", func(v ContactView) string { return v.OtherPostal }, func(v *ContactView, s string) { v.OtherPostal = s }},
	{"other_country", func(v ContactView) string { return v.OtherCountry }, func(v *ContactView, s string) { v.OtherCountry = s }},
}

func computeConflicts(members []ContactView, primary ContactView) []FieldConflict {
	var out []FieldConflict
	for _, fd := range conflictScalarFields {
		vals := uniqueNonEmpty(members, fd.get)
		if len(vals) < 2 {
			continue
		}
		def := fd.get(primary)
		if def == "" {
			def = vals[0]
		}
		out = append(out, FieldConflict{Field: fd.name, Values: vals, Default: def})
	}
	return out
}

func uniqueNonEmpty(members []ContactView, get func(ContactView) string) []string {
	seen := map[string]bool{}
	var out []string
	for i := range members {
		val := strings.TrimSpace(get(members[i]))
		if val == "" {
			continue
		}
		k := strings.ToLower(val)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, val)
	}
	return out
}

func previewMergeViews(primary ContactView, secondaries []ContactView) ContactView {
	merged, overflowEmails, overflowLog := mergeViewData(primary, secondaries, nil)
	if len(overflowEmails) > 0 {
		merged.ExtraEmails = overflowEmails
	}
	if len(overflowLog) > 0 && merged.Score == 0 {
		merged.Score = len(overflowLog)
	}
	return merged
}

func mergeViewData(primary ContactView, secondaries []ContactView, overrides map[string]string) (ContactView, []string, []string) {
	out := primary
	var overflowLog []string
	applyScalarMerge(&out, secondaries, overrides, &overflowLog)
	overflowEmails := applyEmailMerge(&out, secondaries)
	if len(overflowEmails) > 0 {
		out.ExtraEmails = overflowEmails
		overflowLog = append(overflowLog, "emails:"+strings.Join(overflowEmails, ","))
	}
	out.Notes = mergeNotes(primary.Notes, secondaries, overflowEmails, overflowLog)
	out.Categories = unionStrings(primary.Categories, secondaries, func(v ContactView) []string { return v.Categories })
	out.ExtraPhones = mergeExtraPhones(primary.ExtraPhones, secondaries)
	out.HasPhoto = primary.HasPhoto || anyHasPhoto(secondaries)
	out.Score = computeCompletenessScore(out)
	return out, overflowEmails, overflowLog
}

func applyScalarMerge(out *ContactView, secondaries []ContactView, overrides map[string]string, overflowLog *[]string) {
	for _, fd := range conflictScalarFields {
		applyScalarOverride(out, fd, overrides, overflowLog)
		cur := strings.TrimSpace(fd.get(*out))
		for i := range secondaries {
			cur = mergeOneSecondaryScalar(out, fd, cur, fd.get(secondaries[i]), overflowLog)
		}
	}
}

func applyScalarOverride(out *ContactView, fd scalarFieldDef, overrides map[string]string, overflowLog *[]string) {
	ov := strings.TrimSpace(overrides[fd.name])
	if ov == "" {
		return
	}
	cur := strings.TrimSpace(fd.get(*out))
	if cur != "" && !strings.EqualFold(cur, ov) && isPhoneField(fd.name) {
		*overflowLog = append(*overflowLog, "phone:"+cur)
	}
	fd.set(out, ov)
}

func mergeOneSecondaryScalar(out *ContactView, fd scalarFieldDef, cur, raw string, overflowLog *[]string) string {
	sv := strings.TrimSpace(raw)
	if sv == "" {
		return cur
	}
	if cur == "" {
		fd.set(out, sv)
		return sv
	}
	if !strings.EqualFold(cur, sv) && isPhoneField(fd.name) {
		*overflowLog = append(*overflowLog, "phone:"+sv)
	}
	return cur
}

func isPhoneField(name string) bool {
	return name == "phone" || name == "mobile_phone" || name == "home_phone" || name == "other_phone" || name == "business_fax"
}

func applyEmailMerge(out *ContactView, secondaries []ContactView) []string {
	seen := map[string]bool{}
	var ordered []string
	add := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		norm := NormalizeEmail(trimmed)
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		ordered = append(ordered, trimmed)
	}
	for _, e := range allEmails(*out) {
		add(e)
	}
	for i := range secondaries {
		for _, e := range allEmails(secondaries[i]) {
			add(e)
		}
	}
	out.Email, out.Email2, out.Email3 = slotAt(ordered, 0), slotAt(ordered, 1), slotAt(ordered, 2)
	if len(ordered) > 3 {
		return ordered[3:]
	}
	return nil
}

func slotAt(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

func mergeNotes(primaryNote string, secondaries []ContactView, overflowEmails, overflowLog []string) string {
	var parts []string
	seen := map[string]bool{}
	appendUnique := func(text string) {
		t := strings.TrimSpace(text)
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		parts = append(parts, t)
	}
	appendUnique(primaryNote)
	for i := range secondaries {
		note := strings.TrimSpace(secondaries[i].Notes)
		if note == "" || seen[note] {
			continue
		}
		seen[note] = true
		label := firstNonEmpty(secondaries[i].Name, fmtContactID(secondaries[i].ID))
		parts = append(parts, "--- Merged note ("+label+") ---\n"+note)
	}
	if len(overflowEmails) > 0 {
		parts = append(parts, "Additional Emails: "+strings.Join(overflowEmails, ", "))
	}
	var phones []string
	for _, entry := range overflowLog {
		if strings.HasPrefix(entry, "phone:") {
			phones = append(phones, strings.TrimPrefix(entry, "phone:"))
		}
	}
	if len(phones) > 0 {
		parts = append(parts, "Additional Phones: "+strings.Join(dedupStringsCase(phones), ", "))
	}
	return strings.Join(parts, "\n\n")
}

func mergeExtraPhones(base map[string]string, secondaries []ContactView) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for i := range secondaries {
		for k, v := range secondaries[i].ExtraPhones {
			if out[k] == "" && strings.TrimSpace(v) != "" {
				out[k] = strings.TrimSpace(v)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func unionStrings(base []string, secondaries []ContactView, get func(ContactView) []string) []string {
	all := append([]string(nil), base...)
	for i := range secondaries {
		all = append(all, get(secondaries[i])...)
	}
	return dedupStringsCase(all)
}

func dedupStringsCase(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		k := strings.ToLower(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

func anyHasPhoto(secondaries []ContactView) bool {
	for i := range secondaries {
		if secondaries[i].HasPhoto {
			return true
		}
	}
	return false
}

// Merge combines primary and secondary contacts losslessly and soft-deletes secondaries.
func Merge(st *objectstore.Store, req MergeRequest) (MergeResult, UndoSnapshot, error) {
	secIDs := normalizeSecondaryIDs(req.PrimaryID, req.SecondaryIDs)
	if req.PrimaryID <= 0 || len(secIDs) == 0 {
		return MergeResult{}, UndoSnapshot{}, errInvalidMergeIDs
	}
	folders, err := allowedContactFolderSet(st)
	if err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	tags, err := resolveContactTags(st, true)
	if err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	primary, err := loadVerifiedContact(st, req.PrimaryID, folders, tags)
	if err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	secondaries, err := loadVerifiedContacts(st, secIDs, folders, tags)
	if err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	return executeMerge(st, primary, secondaries, req, tags)
}

func executeMerge(st *objectstore.Store, primary loadedContact, secondaries []loadedContact, req MergeRequest, tags contactTags) (MergeResult, UndoSnapshot, error) {
	secViews := make([]ContactView, len(secondaries))
	secIDs := make([]int64, len(secondaries))
	secFIDs := make([]int64, len(secondaries))
	for i := range secondaries {
		secViews[i] = secondaries[i].view
		secIDs[i] = secondaries[i].id
		secFIDs[i] = secondaries[i].folderID
	}
	mergedView, _, overflowLog := mergeViewData(primary.view, secViews, req.Overrides)
	res := MergeResult{
		PrimaryID:    primary.id,
		SecondaryIDs: secIDs,
		DryRun:       req.DryRun,
		Merged:       mergedView,
		PreservedLog: overflowLog,
	}
	if req.DryRun {
		return res, UndoSnapshot{}, nil
	}
	snap := buildUndoSnapshot(primary, secIDs, secFIDs)
	props := buildMergedProps(st, primary.msg, secondaries, mergedView, tags)
	if err := st.ModifyMessageProperties(primary.id, props); err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	if err := applyMergedPhoto(st, primary, secondaries, tags); err != nil {
		return MergeResult{}, UndoSnapshot{}, err
	}
	for _, secID := range secIDs {
		if err := st.SoftDeleteObject(secID); err != nil {
			return MergeResult{}, UndoSnapshot{}, err
		}
	}
	return res, snap, nil
}

// BatchMerge merges duplicate clusters meeting MinConfidence (or listed in ClusterIDs).
func BatchMerge(st *objectstore.Store, req BatchMergeRequest) (BatchMergeResult, []UndoSnapshot, error) {
	scanRes, err := Scan(st, ScanOptions{CrossFolder: req.CrossFolder, Threshold: req.Threshold})
	if err != nil {
		return BatchMergeResult{}, nil, err
	}
	minConf := req.MinConfidence
	if minConf <= 0 {
		minConf = 0.90
	}
	wantIDs := map[string]bool{}
	for _, cid := range req.ClusterIDs {
		wantIDs[strings.TrimSpace(cid)] = true
	}
	return runBatchClusters(st, scanRes.Clusters, minConf, wantIDs, req.DryRun)
}

func runBatchClusters(st *objectstore.Store, clusters []DuplicateCluster, minConf float64, wantIDs map[string]bool, dryRun bool) (BatchMergeResult, []UndoSnapshot, error) {
	out := BatchMergeResult{DryRun: dryRun, Results: []MergeResult{}}
	var snaps []UndoSnapshot
	for i := range clusters {
		cl := clusters[i]
		if !clusterSelected(cl, minConf, wantIDs) {
			continue
		}
		secIDs := make([]int64, 0, len(cl.Contacts)-1)
		for _, c := range cl.Contacts {
			if c.ID != cl.SuggestedPrimaryID {
				secIDs = append(secIDs, c.ID)
			}
		}
		mr, snap, err := Merge(st, MergeRequest{PrimaryID: cl.SuggestedPrimaryID, SecondaryIDs: secIDs, DryRun: dryRun})
		if err != nil {
			return BatchMergeResult{}, nil, err
		}
		out.ClusterCount++
		out.MergedCount += len(secIDs)
		out.Results = append(out.Results, mr)
		if !dryRun {
			snaps = append(snaps, snap)
		}
	}
	return out, snaps, nil
}

func clusterSelected(cl DuplicateCluster, minConf float64, wantIDs map[string]bool) bool {
	if len(wantIDs) > 0 {
		return wantIDs[cl.ClusterID]
	}
	return cl.Confidence >= minConf
}

// Undo restores the primary contact properties/photo and recovers all soft-deleted secondaries.
func Undo(st *objectstore.Store, snap UndoSnapshot) error {
	if snap.PrimaryID <= 0 || len(snap.SecondaryIDs) == 0 {
		return errInvalidMergeIDs
	}
	msg, err := st.OpenMessage(snap.PrimaryID)
	if err != nil {
		return err
	}
	restored := decodeSnapshotProps(snap.PrimaryProps)
	deletes := extraTagsToDelete(msg.Props, restored)
	if err := st.ModifyMessageProperties(snap.PrimaryID, restored, deletes...); err != nil {
		return err
	}
	if err := restorePrimaryPhoto(st, snap); err != nil {
		return err
	}
	for _, secID := range snap.SecondaryIDs {
		if err := st.RecoverObject(secID); err != nil && !errors.Is(err, objectstore.ErrNotFound) {
			return err
		}
	}
	return nil
}

func buildUndoSnapshot(primary loadedContact, secIDs, secFIDs []int64) UndoSnapshot {
	snap := UndoSnapshot{
		PrimaryID:          primary.id,
		PrimaryFolderID:    primary.folderID,
		PrimaryName:        primary.view.Name,
		PrimaryProps:       encodeSnapshotProps(primary.msg.Props),
		PrimaryHasPhoto:    primary.hasPhoto,
		SecondaryIDs:       secIDs,
		SecondaryFolderIDs: secFIDs,
	}
	if primary.hasPhoto && len(primary.photo) > 0 {
		snap.PrimaryPhotoB64 = base64.StdEncoding.EncodeToString(primary.photo)
	}
	return snap
}

func encodeSnapshotProps(props mapi.PropertyValues) []SnapshotProp {
	out := make([]SnapshotProp, 0, len(props))
	for _, pv := range props {
		if sp, ok := encodeOneProp(pv); ok {
			out = append(out, sp)
		}
	}
	return out
}

func encodeOneProp(pv mapi.TaggedPropVal) (SnapshotProp, bool) {
	if pv.Tag == mapi.PrChangeNumber || pv.Tag == mapi.PrMid {
		return SnapshotProp{}, false
	}
	sp := SnapshotProp{Tag: uint32(pv.Tag)}
	switch val := pv.Value.(type) {
	case string:
		sp.Type, sp.Str = "string", val
	case int32:
		sp.Type, sp.Int32 = "int32", val
	case int64:
		sp.Type, sp.Int64 = "int64", val
	case uint64:
		sp.Type, sp.Uint64 = "uint64", val
	case bool:
		sp.Type, sp.Bool = "bool", val
	case []string:
		sp.Type, sp.Strs = "strings", slices.Clone(val)
	case []byte:
		sp.Type, sp.BinB64 = "bytes", base64.StdEncoding.EncodeToString(val)
	default:
		return SnapshotProp{}, false
	}
	return sp, true
}

func decodeSnapshotProps(list []SnapshotProp) mapi.PropertyValues {
	out := make(mapi.PropertyValues, 0)
	for _, sp := range list {
		val, ok := decodeOneProp(sp)
		if !ok {
			continue
		}
		out.Set(mapi.PropTag(sp.Tag), val)
	}
	return out
}

func decodeOneProp(sp SnapshotProp) (any, bool) {
	switch sp.Type {
	case "string":
		return sp.Str, true
	case "int32":
		return sp.Int32, true
	case "int64":
		return sp.Int64, true
	case "uint64":
		return sp.Uint64, true
	case "bool":
		return sp.Bool, true
	case "strings":
		return slices.Clone(sp.Strs), true
	case "bytes":
		raw, err := base64.StdEncoding.DecodeString(sp.BinB64)
		if err != nil {
			return nil, false
		}
		return raw, true
	default:
		return nil, false
	}
}

func extraTagsToDelete(current, desired mapi.PropertyValues) []mapi.PropTag {
	var out []mapi.PropTag
	for _, pv := range current {
		if pv.Tag == mapi.PrChangeNumber || pv.Tag == mapi.PrMid || pv.Tag == mapi.PrLastModificationTime || pv.Tag == mapi.PrCreationTime {
			continue
		}
		if !desired.Has(pv.Tag) {
			out = append(out, pv.Tag)
		}
	}
	return out
}

func restorePrimaryPhoto(st *objectstore.Store, snap UndoSnapshot) error {
	cur, err := st.OpenMessage(snap.PrimaryID)
	if err != nil {
		return err
	}
	if num, _, has := objectstore.ContactPhotoAttachment(cur); has {
		if !snap.PrimaryHasPhoto {
			// #nosec G115 -- attachment number is a 32-bit value stored as int32/uint32
			return st.DeleteAttachment(snap.PrimaryID, uint32(num))
		}
		// #nosec G115 -- attachment number is a 32-bit value stored as int32/uint32
		if err := st.DeleteAttachment(snap.PrimaryID, uint32(num)); err != nil {
			return err
		}
	}
	if !snap.PrimaryHasPhoto || snap.PrimaryPhotoB64 == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(snap.PrimaryPhotoB64)
	if err != nil {
		return err
	}
	return writeContactPhoto(st, snap.PrimaryID, raw)
}

func buildMergedProps(st *objectstore.Store, primaryMsg *oxcmail.Message, secondaries []loadedContact, view ContactView, tags contactTags) mapi.PropertyValues {
	props := mapi.PropertyValues{}
	copyMissingClientProps(&props, primaryMsg.Props, secondaries, st)
	applyViewProps(&props, view, tags)
	return props
}

func copyMissingClientProps(dst *mapi.PropertyValues, primaryProps mapi.PropertyValues, secondaries []loadedContact, st *objectstore.Store) {
	skip := reservedMergeTags(st)
	for i := range secondaries {
		for _, pv := range secondaries[i].msg.Props {
			if skip[pv.Tag] || primaryProps.Has(pv.Tag) || dst.Has(pv.Tag) {
				continue
			}
			dst.Set(pv.Tag, pv.Value)
		}
	}
}

func reservedMergeTags(st *objectstore.Store) map[mapi.PropTag]bool {
	skip := map[mapi.PropTag]bool{
		mapi.PrMessageClass:         true,
		mapi.PrMid:                  true,
		mapi.PrChangeNumber:         true,
		mapi.PrCreationTime:         true,
		mapi.PrLastModificationTime: true,
		mapi.PrDeletedOn:            true,
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{nameVCardUID, davResourceName})
	if err == nil {
		for _, id := range ids {
			if id != 0 {
				skip[mapi.MakeTag(id, mapi.PtUnicode)] = true
			}
		}
	}
	return skip
}

func applyViewProps(props *mapi.PropertyValues, v ContactView, tags contactTags) {
	setStrProp(props, mapi.PrDisplayName, v.Name)
	setStrProp(props, mapi.PrDisplayNamePrefix, v.Prefix)
	setStrProp(props, mapi.PrGivenName, v.FirstName)
	setStrProp(props, mapi.PrMiddleName, v.MiddleName)
	setStrProp(props, mapi.PrSurname, v.LastName)
	setStrProp(props, mapi.PrGeneration, v.Suffix)
	setStrProp(props, mapi.PrNickname, v.Nickname)
	setStrProp(props, tags.fileAs, v.FileAs)
	setStrProp(props, tags.email1, v.Email)
	setStrProp(props, tags.email2, v.Email2)
	setStrProp(props, tags.email3, v.Email3)
	setStrProp(props, mapi.PrBusinessTelephoneNumber, v.Phone)
	setStrProp(props, mapi.PrMobileTelephoneNumber, v.MobilePhone)
	setStrProp(props, mapi.PrHomeTelephoneNumber, v.HomePhone)
	setStrProp(props, mapi.PrOtherTelephoneNumber, v.OtherPhone)
	setStrProp(props, mapi.PrBusinessFaxNumber, v.BusinessFax)
	setStrProp(props, mapi.PrCompanyName, v.Company)
	setStrProp(props, mapi.PrDepartmentName, v.Department)
	setStrProp(props, mapi.PrTitle, v.JobTitle)
	setStrProp(props, mapi.PrProfession, v.Profession)
	setStrProp(props, mapi.PrOfficeLocation, v.Office)
	setStrProp(props, mapi.PrManagerName, v.Manager)
	setStrProp(props, mapi.PrAssistant, v.Assistant)
	setStrProp(props, mapi.PrSpouseName, v.Spouse)
	setStrProp(props, mapi.PrBusinessHomePage, v.WebPage)
	setStrProp(props, tags.im1, v.IMAddress)
	setStrProp(props, tags.billing, v.Billing)
	setStrProp(props, mapi.PrBody, v.Notes)
	applyAddressProps(props, v, tags)
	applyExtraPhoneProps(props, v.ExtraPhones)
	setDateProp(props, mapi.PrBirthday, v.Birthday)
	setDateProp(props, mapi.PrWeddingAnniversary, v.Anniversary)
	if tags.keywords != 0 && len(v.Categories) > 0 {
		props.Set(tags.keywords, v.Categories)
	}
}

func applyAddressProps(props *mapi.PropertyValues, v ContactView, tags contactTags) {
	setStrProp(props, mapi.PrHomeAddressStreet, v.HomeStreet)
	setStrProp(props, mapi.PrHomeAddressCity, v.HomeCity)
	setStrProp(props, mapi.PrHomeAddressStateOrProvince, v.HomeState)
	setStrProp(props, mapi.PrHomeAddressPostalCode, v.HomePostal)
	setStrProp(props, mapi.PrHomeAddressCountry, v.HomeCountry)
	setStrProp(props, tags.workStreet, v.WorkStreet)
	setStrProp(props, tags.workCity, v.WorkCity)
	setStrProp(props, tags.workState, v.WorkState)
	setStrProp(props, tags.workPostal, v.WorkPostal)
	setStrProp(props, tags.workCountry, v.WorkCountry)
	setStrProp(props, mapi.PrOtherAddressStreet, v.OtherStreet)
	setStrProp(props, mapi.PrOtherAddressCity, v.OtherCity)
	setStrProp(props, mapi.PrOtherAddressStateOrProvince, v.OtherState)
	setStrProp(props, mapi.PrOtherAddressPostalCode, v.OtherPostal)
	setStrProp(props, mapi.PrOtherAddressCountry, v.OtherCountry)
}

func applyExtraPhoneProps(props *mapi.PropertyValues, extra map[string]string) {
	for _, ep := range extraPhoneTags {
		if val := strings.TrimSpace(extra[ep.key]); val != "" {
			props.Set(ep.tag, val)
		}
	}
}

func setStrProp(props *mapi.PropertyValues, tag mapi.PropTag, val string) {
	if tag == 0 || strings.TrimSpace(val) == "" {
		return
	}
	props.Set(tag, strings.TrimSpace(val))
}

func setDateProp(props *mapi.PropertyValues, tag mapi.PropTag, raw string) {
	if tag == 0 || strings.TrimSpace(raw) == "" {
		return
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(raw))
	if err != nil {
		return
	}
	props.Set(tag, mapi.UnixToNTTime(t.UTC()))
}

func applyMergedPhoto(st *objectstore.Store, primary loadedContact, secondaries []loadedContact, tags contactTags) error {
	if primary.hasPhoto {
		return nil
	}
	for i := range secondaries {
		if !secondaries[i].hasPhoto || len(secondaries[i].photo) == 0 {
			continue
		}
		if err := writeContactPhoto(st, primary.id, secondaries[i].photo); err != nil {
			return err
		}
		if tags.hasPic != 0 {
			return st.SetMessageProperties(primary.id, mapi.PropertyValues{{Tag: tags.hasPic, Value: true}})
		}
		return nil
	}
	return nil
}

func writeContactPhoto(st *objectstore.Store, id int64, data []byte) error {
	props := mapi.PropertyValues{
		{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
		{Tag: mapi.PrAttachDataBin, Value: data},
		{Tag: mapi.PrAttachFilename, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrAttachLongFilename, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrAttachExtension, Value: ".jpg"},
		{Tag: mapi.PrDisplayName, Value: "ContactPicture.jpg"},
		{Tag: mapi.PrRenderingPosition, Value: int32(-1)},
		{Tag: mapi.PrAttachmentContactPhoto, Value: true},
	}
	_, _, err := st.CreateAttachment(id, props)
	return err
}

func allowedContactFolderSet(st *objectstore.Store) (map[int64]string, error) {
	folders, err := st.ContactFolderIDs()
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(folders))
	for _, f := range folders {
		out[f.ID] = f.Name
	}
	return out, nil
}

func loadVerifiedContacts(st *objectstore.Store, ids []int64, folders map[int64]string, tags contactTags) ([]loadedContact, error) {
	out := make([]loadedContact, 0, len(ids))
	for _, id := range ids {
		lc, err := loadVerifiedContact(st, id, folders, tags)
		if err != nil {
			return nil, err
		}
		out = append(out, lc)
	}
	return out, nil
}

func loadVerifiedContact(st *objectstore.Store, id int64, folders map[int64]string, tags contactTags) (loadedContact, error) {
	fid, err := st.MessageFolder(id)
	if err != nil {
		return loadedContact{}, fmt.Errorf("%w: %d", errNotContactObj, id)
	}
	fname, ok := folders[fid]
	if !ok {
		return loadedContact{}, fmt.Errorf("%w: %d", errNotContactObj, id)
	}
	msg, err := st.OpenMessage(id)
	if err != nil {
		return loadedContact{}, fmt.Errorf("%w: %d", errNotContactObj, id)
	}
	if !oxvcard.IsContactClass(msgStr(msg, mapi.PrMessageClass)) {
		return loadedContact{}, fmt.Errorf("%w: %d", errNotContactObj, id)
	}
	_, photo, hasPhoto := objectstore.ContactPhotoAttachment(msg)
	return loadedContact{
		id:       id,
		folderID: fid,
		msg:      msg,
		view:     viewFromMessage(id, fid, fname, 0, msg, tags),
		photo:    photo,
		hasPhoto: hasPhoto,
	}, nil
}

func normalizeSecondaryIDs(primaryID int64, raw []int64) []int64 {
	seen := map[int64]bool{primaryID: true}
	var out []int64
	for _, id := range raw {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
