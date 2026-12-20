package contactdedup

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

const defaultSimilarityThreshold = 0.85

var nameVCardUID = mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "VCardUID"}

var extraPhoneTags = []struct {
	key string
	tag mapi.PropTag
}{
	{"business2", mapi.PrBusiness2TelephoneNumber},
	{"home2", mapi.PrHome2TelephoneNumber},
	{"primary", mapi.PrPrimaryTelephoneNumber},
	{"car", mapi.PrCarTelephoneNumber},
	{"assistant", mapi.PrAssistantTelephoneNumber},
	{"company_main", mapi.PrCompanyMainPhoneNumber},
	{"pager", mapi.PrPagerTelephoneNumber},
	{"home_fax", mapi.PrHomeFaxNumber},
	{"other_fax", mapi.PrOtherFaxNumber},
	{"radio", mapi.PrRadioTelephoneNumber},
	{"callback", mapi.PrCallbackTelephoneNumber},
	{"isdn", mapi.PrIsdnNumber},
	{"telex", mapi.PrTelexNumber},
	{"tty_tdd", mapi.PrTtyTddPhoneNumber},
}

type contactTags struct {
	email1, email2, email3 mapi.PropTag
	workStreet, workCity   mapi.PropTag
	workState, workPostal  mapi.PropTag
	workCountry            mapi.PropTag
	im1, fileAs, billing   mapi.PropTag
	keywords, uid, hasPic  mapi.PropTag
}

func resolveContactTags(st *objectstore.Store, create bool) (contactTags, error) {
	names := []mapi.PropertyName{
		mapi.NameEmail1Address,
		mapi.NameEmail2Address,
		mapi.NameEmail3Address,
		mapi.NameWorkAddressStreet,
		mapi.NameWorkAddressCity,
		mapi.NameWorkAddressState,
		mapi.NameWorkAddressPostalCode,
		mapi.NameWorkAddressCountry,
		mapi.NameInstantMessagingAddress,
		mapi.NameFileAs,
		mapi.NameBilling,
		mapi.NameKeywords,
		nameVCardUID,
		mapi.NameHasPicture,
	}
	ids, err := st.GetNamedPropIDs(create, names)
	if err != nil {
		return contactTags{}, err
	}
	return contactTags{
		email1:      mkTag(ids[0], mapi.PtUnicode),
		email2:      mkTag(ids[1], mapi.PtUnicode),
		email3:      mkTag(ids[2], mapi.PtUnicode),
		workStreet:  mkTag(ids[3], mapi.PtUnicode),
		workCity:    mkTag(ids[4], mapi.PtUnicode),
		workState:   mkTag(ids[5], mapi.PtUnicode),
		workPostal:  mkTag(ids[6], mapi.PtUnicode),
		workCountry: mkTag(ids[7], mapi.PtUnicode),
		im1:         mkTag(ids[8], mapi.PtUnicode),
		fileAs:      mkTag(ids[9], mapi.PtUnicode),
		billing:     mkTag(ids[10], mapi.PtUnicode),
		keywords:    mkTag(ids[11], mapi.PtMvUnicode),
		uid:         mkTag(ids[12], mapi.PtUnicode),
		hasPic:      mkTag(ids[13], mapi.PtBoolean),
	}, nil
}

func mkTag(id uint16, typ mapi.PropType) mapi.PropTag {
	if id == 0 {
		return 0
	}
	return mapi.MakeTag(id, typ)
}

func clampThreshold(raw float64) float64 {
	if raw <= 0 {
		return defaultSimilarityThreshold
	}
	if raw < 0.60 {
		return 0.60
	}
	if raw > 1.0 {
		return 1.0
	}
	return raw
}

// Scan inspects contact folders and groups duplicate contacts into clusters.
func Scan(st *objectstore.Store, opt ScanOptions) (ScanResult, error) {
	threshold := clampThreshold(opt.Threshold)
	folders, views, err := loadAllContacts(st)
	if err != nil {
		return ScanResult{}, err
	}
	clusters := buildClusters(views, opt.CrossFolder, threshold)
	return ScanResult{
		TotalContacts: len(views),
		Folders:       folders,
		CrossFolder:   opt.CrossFolder,
		Threshold:     threshold,
		Clusters:      clusters,
	}, nil
}

func loadAllContacts(st *objectstore.Store) ([]ContactFolder, []ContactView, error) {
	storeFolders, err := st.ContactFolderIDs()
	if err != nil {
		return nil, nil, err
	}
	tags, err := resolveContactTags(st, false)
	if err != nil {
		return nil, nil, err
	}
	folders := make([]ContactFolder, 0, len(storeFolders))
	var views []ContactView
	for i := range storeFolders {
		sf := storeFolders[i]
		folders = append(folders, ContactFolder{ID: sf.ID, Name: sf.Name, IsDefault: sf.IsDefault})
		objs, oErr := st.ListFolderObjects(sf.ID)
		if oErr != nil {
			continue
		}
		for _, o := range objs {
			msg, mErr := st.OpenMessage(o.ID)
			if mErr != nil || !oxvcard.IsContactClass(msgStr(msg, mapi.PrMessageClass)) {
				continue
			}
			views = append(views, viewFromMessage(o.ID, sf.ID, sf.Name, o.ChangeNumber, msg, tags))
		}
	}
	return folders, views, nil
}

func viewFromMessage(id, fid int64, fname string, cn uint64, msg *oxcmail.Message, tags contactTags) ContactView {
	_, _, hasPhoto := objectstore.ContactPhotoAttachment(msg)
	v := ContactView{
		ID:           id,
		FolderID:     fid,
		FolderName:   fname,
		ChangeNumber: cn,
		Name:         msgStr(msg, mapi.PrDisplayName),
		Prefix:       msgStr(msg, mapi.PrDisplayNamePrefix),
		FirstName:    msgStr(msg, mapi.PrGivenName),
		MiddleName:   msgStr(msg, mapi.PrMiddleName),
		LastName:     msgStr(msg, mapi.PrSurname),
		Suffix:       msgStr(msg, mapi.PrGeneration),
		Nickname:     msgStr(msg, mapi.PrNickname),
		FileAs:       msgStr(msg, tags.fileAs),
		Email:        msgStr(msg, tags.email1),
		Email2:       msgStr(msg, tags.email2),
		Email3:       msgStr(msg, tags.email3),
		Phone:        msgStr(msg, mapi.PrBusinessTelephoneNumber),
		MobilePhone:  msgStr(msg, mapi.PrMobileTelephoneNumber),
		HomePhone:    msgStr(msg, mapi.PrHomeTelephoneNumber),
		OtherPhone:   msgStr(msg, mapi.PrOtherTelephoneNumber),
		BusinessFax:  msgStr(msg, mapi.PrBusinessFaxNumber),
		Company:      msgStr(msg, mapi.PrCompanyName),
		Department:   msgStr(msg, mapi.PrDepartmentName),
		JobTitle:     msgStr(msg, mapi.PrTitle),
		Profession:   msgStr(msg, mapi.PrProfession),
		Office:       msgStr(msg, mapi.PrOfficeLocation),
		Manager:      msgStr(msg, mapi.PrManagerName),
		Assistant:    msgStr(msg, mapi.PrAssistant),
		Spouse:       msgStr(msg, mapi.PrSpouseName),
		WebPage:      firstNonEmpty(msgStr(msg, mapi.PrBusinessHomePage), msgStr(msg, mapi.PrPersonalHomePage)),
		Birthday:     msgDate(msg, mapi.PrBirthday),
		Anniversary:  msgDate(msg, mapi.PrWeddingAnniversary),
		IMAddress:    msgStr(msg, tags.im1),
		Billing:      msgStr(msg, tags.billing),
		Notes:        msgStr(msg, mapi.PrBody),
		HomeStreet:   msgStr(msg, mapi.PrHomeAddressStreet),
		HomeCity:     msgStr(msg, mapi.PrHomeAddressCity),
		HomeState:    msgStr(msg, mapi.PrHomeAddressStateOrProvince),
		HomePostal:   msgStr(msg, mapi.PrHomeAddressPostalCode),
		HomeCountry:  msgStr(msg, mapi.PrHomeAddressCountry),
		WorkStreet:   msgStr(msg, tags.workStreet),
		WorkCity:     msgStr(msg, tags.workCity),
		WorkState:    msgStr(msg, tags.workState),
		WorkPostal:   msgStr(msg, tags.workPostal),
		WorkCountry:  msgStr(msg, tags.workCountry),
		OtherStreet:  msgStr(msg, mapi.PrOtherAddressStreet),
		OtherCity:    msgStr(msg, mapi.PrOtherAddressCity),
		OtherState:   msgStr(msg, mapi.PrOtherAddressStateOrProvince),
		OtherPostal:  msgStr(msg, mapi.PrOtherAddressPostalCode),
		OtherCountry: msgStr(msg, mapi.PrOtherAddressCountry),
		Categories:   msgStrSlice(msg, tags.keywords),
		HasPhoto:     hasPhoto,
		VCardUID:     msgStr(msg, tags.uid),
		ExtraPhones:  readExtraPhones(msg),
	}
	v.Score = computeCompletenessScore(v)
	return v
}

func readExtraPhones(msg *oxcmail.Message) map[string]string {
	var out map[string]string
	for _, ep := range extraPhoneTags {
		if val := msgStr(msg, ep.tag); val != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[ep.key] = val
		}
	}
	return out
}

func computeCompletenessScore(v ContactView) int {
	fields := []string{
		v.Name, v.FirstName, v.LastName, v.Email, v.Email2, v.Email3,
		v.Phone, v.MobilePhone, v.HomePhone, v.OtherPhone, v.BusinessFax,
		v.Company, v.Department, v.JobTitle, v.Office, v.Manager, v.Assistant,
		v.WebPage, v.Birthday, v.Anniversary, v.IMAddress, v.Notes,
		v.HomeStreet, v.HomeCity, v.WorkStreet, v.WorkCity, v.OtherStreet,
	}
	score := len(v.Categories) + len(v.ExtraPhones)
	for _, f := range fields {
		if strings.TrimSpace(f) != "" {
			score++
		}
	}
	if v.HasPhoto {
		score += 2
	}
	return score
}

func buildClusters(views []ContactView, crossFolder bool, threshold float64) []DuplicateCluster {
	n := len(views)
	if n < 2 {
		return []DuplicateCluster{}
	}
	dsu := newDisjointSet(n)
	evidences := map[int][]MatchEvidence{}
	for i := range n {
		for j := i + 1; j < n; j++ {
			if !crossFolder && views[i].FolderID != views[j].FolderID {
				continue
			}
			ev, matched := matchPair(views[i], views[j], threshold)
			if !matched {
				continue
			}
			root := dsu.union(i, j)
			evidences[root] = append(evidences[root], ev)
		}
	}
	groups := collectGroups(dsu, n)
	return finalizeClusters(views, groups, dsu, evidences)
}

func collectGroups(dsu *disjointSet, n int) map[int][]int {
	groups := map[int][]int{}
	for i := range n {
		r := dsu.find(i)
		groups[r] = append(groups[r], i)
	}
	return groups
}

func finalizeClusters(views []ContactView, groups map[int][]int, dsu *disjointSet, rawEv map[int][]MatchEvidence) []DuplicateCluster {
	mergedEv := map[int][]MatchEvidence{}
	for oldRoot, list := range rawEv {
		r := dsu.find(oldRoot)
		mergedEv[r] = append(mergedEv[r], list...)
	}
	out := []DuplicateCluster{}
	for root, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		members := make([]ContactView, 0, len(idxs))
		for _, idx := range idxs {
			members = append(members, views[idx])
		}
		sortClusterMembers(members)
		evs := dedupEvidence(mergedEv[root])
		conf := maxConfidence(evs)
		primary := members[0]
		out = append(out, DuplicateCluster{
			ClusterID:          clusterIDFor(members),
			Confidence:         roundConfidence(conf),
			Reasons:            evs,
			SuggestedPrimaryID: primary.ID,
			Contacts:           members,
			Conflicts:          computeConflicts(members, primary),
			MergedPreview:      previewMergeViews(primary, members[1:]),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].ClusterID < out[j].ClusterID
	})
	return out
}

func sortClusterMembers(members []ContactView) {
	sort.Slice(members, func(i, j int) bool {
		if members[i].Score != members[j].Score {
			return members[i].Score > members[j].Score
		}
		if members[i].ChangeNumber != members[j].ChangeNumber {
			return members[i].ChangeNumber > members[j].ChangeNumber
		}
		return members[i].ID < members[j].ID
	})
}

func clusterIDFor(members []ContactView) string {
	ids := make([]int64, len(members))
	for i := range members {
		ids[i] = members[i].ID
	}
	slices.Sort(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return "c-" + strings.Join(parts, "-")
}

func matchPair(a, b ContactView, threshold float64) (MatchEvidence, bool) {
	if ev, ok := matchByEmail(a, b); ok {
		return ev, true
	}
	if a.VCardUID != "" && strings.EqualFold(strings.TrimSpace(a.VCardUID), strings.TrimSpace(b.VCardUID)) {
		return MatchEvidence{Reason: ReasonVCardUID, Confidence: 0.99, Value: a.VCardUID}, true
	}
	if ev, ok := matchByPhone(a, b); ok {
		return ev, true
	}
	sim := NameSimilarity(effectiveName(a), effectiveName(b))
	if sim >= threshold {
		return MatchEvidence{Reason: ReasonSimilarName, Confidence: roundConfidence(sim), Value: effectiveName(a)}, true
	}
	return MatchEvidence{}, false
}

func effectiveName(v ContactView) string {
	if strings.TrimSpace(v.Name) != "" {
		return v.Name
	}
	return strings.TrimSpace(v.FirstName + " " + v.LastName)
}

func matchByEmail(a, b ContactView) (MatchEvidence, bool) {
	ea := allEmails(a)
	eb := allEmails(b)
	for _, x := range ea {
		nx := NormalizeEmail(x)
		for _, y := range eb {
			ny := NormalizeEmail(y)
			if nx != "" && nx == ny {
				return MatchEvidence{Reason: ReasonExactEmail, Confidence: 1.0, Value: nx}, true
			}
		}
	}
	for _, x := range ea {
		cx := CanonicalEmail(x)
		for _, y := range eb {
			cy := CanonicalEmail(y)
			if cx != "" && cx == cy {
				return MatchEvidence{Reason: ReasonPlusAliasEmail, Confidence: 0.92, Value: cx}, true
			}
		}
	}
	return MatchEvidence{}, false
}

func matchByPhone(a, b ContactView) (MatchEvidence, bool) {
	pa := allPhones(a)
	pb := allPhones(b)
	for _, x := range pa {
		fx, tx := NormalizePhone(x)
		if len(fx) < 7 {
			continue
		}
		for _, y := range pb {
			fy, ty := NormalizePhone(y)
			if len(fy) < 7 {
				continue
			}
			if fx == fy {
				return MatchEvidence{Reason: ReasonExactPhone, Confidence: 0.95, Value: fx}, true
			}
			if tx != "" && tx == ty {
				return MatchEvidence{Reason: ReasonNormalizedPhone, Confidence: 0.90, Value: tx}, true
			}
		}
	}
	return MatchEvidence{}, false
}

func allEmails(v ContactView) []string {
	var out []string
	for _, raw := range []string{v.Email, v.Email2, v.Email3} {
		if s := strings.TrimSpace(raw); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func allPhones(v ContactView) []string {
	var out []string
	for _, raw := range []string{v.Phone, v.MobilePhone, v.HomePhone, v.OtherPhone} {
		if s := strings.TrimSpace(raw); s != "" {
			out = append(out, s)
		}
	}
	for _, raw := range v.ExtraPhones {
		if s := strings.TrimSpace(raw); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func dedupEvidence(list []MatchEvidence) []MatchEvidence {
	seen := map[string]bool{}
	out := make([]MatchEvidence, 0, len(list))
	for _, ev := range list {
		k := ev.Reason + "|" + ev.Value
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Confidence > out[j].Confidence
	})
	return out
}

func maxConfidence(evs []MatchEvidence) float64 {
	best := 0.0
	for _, ev := range evs {
		if ev.Confidence > best {
			best = ev.Confidence
		}
	}
	return best
}

func roundConfidence(v float64) float64 {
	return math.Round(v*100) / 100
}

type disjointSet struct {
	parent []int
}

func newDisjointSet(n int) *disjointSet {
	p := make([]int, n)
	for i := range n {
		p[i] = i
	}
	return &disjointSet{parent: p}
}

func (d *disjointSet) find(x int) int {
	for d.parent[x] != x {
		d.parent[x] = d.parent[d.parent[x]]
		x = d.parent[x]
	}
	return x
}

func (d *disjointSet) union(a, b int) int {
	ra, rb := d.find(a), d.find(b)
	if ra == rb {
		return ra
	}
	if ra < rb {
		d.parent[rb] = ra
		return ra
	}
	d.parent[ra] = rb
	return rb
}

func msgStr(msg *oxcmail.Message, tag mapi.PropTag) string {
	if msg == nil || tag == 0 {
		return ""
	}
	v, ok := msg.Props.Get(tag)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func msgDate(msg *oxcmail.Message, tag mapi.PropTag) string {
	if msg == nil || tag == 0 {
		return ""
	}
	v, ok := msg.Props.Get(tag)
	if !ok {
		return ""
	}
	nt, ok := v.(uint64)
	if !ok || nt == 0 {
		return ""
	}
	return mapi.NTTimeToUnix(nt).UTC().Format("2006-01-02")
}

func msgStrSlice(msg *oxcmail.Message, tag mapi.PropTag) []string {
	if msg == nil || tag == 0 {
		return nil
	}
	v, ok := msg.Props.Get(tag)
	if !ok {
		return nil
	}
	ss, ok := v.([]string)
	if !ok || len(ss) == 0 {
		return nil
	}
	out := make([]string, len(ss))
	copy(out, ss)
	return out
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func fmtContactID(id int64) string {
	return fmt.Sprintf("%d", id)
}
