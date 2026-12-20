package contactdedup

import (
	"encoding/base64"
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const (
	defaultMaxMailScan = 200
	maxAllowedMailScan = 1000
	maxSigLineLen      = 240
)

var (
	sigPhoneRe = regexp.MustCompile(`(?i)(?:^|[\s|;,])(?:tel|phone|telefon|gsm|mob|mobile|cep|m|t)\s*[:.]?\s*(\+?[0-9][0-9()\s.\-]{6,22}[0-9])`)
	sigURLRe   = regexp.MustCompile(`(?i)(https?://[a-z0-9.\-]+\.[a-z]{2,}(?:/[^\s<>"']*)?)`)
)

// ScanEnrichment proposes missing contact fields from local GAL entries and recent mail headers/signatures.
func ScanEnrichment(st *objectstore.Store, caller string, gal GALResolver, opt EnrichScanOptions) (EnrichScanResult, error) {
	_, views, err := loadAllContacts(st)
	if err != nil {
		return EnrichScanResult{}, err
	}
	emails := collectContactEmails(views)
	profiles := loadGALProfiles(caller, gal, emails, opt)
	mailHints, scannedMail := scanRecentMailHints(st, opt)
	suggestions := buildEnrichSuggestions(views, profiles, mailHints)
	return EnrichScanResult{
		TotalContacts: len(views),
		ScannedMail:   scannedMail,
		Suggestions:   suggestions,
	}, nil
}

func collectContactEmails(views []ContactView) []string {
	seen := map[string]bool{}
	var out []string
	for i := range views {
		for _, em := range allEmails(views[i]) {
			norm := NormalizeEmail(em)
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

func loadGALProfiles(caller string, gal GALResolver, emails []string, opt EnrichScanOptions) map[string]GALProfile {
	if !opt.AllowGAL || len(emails) == 0 {
		return nil
	}
	if len(opt.GALProfiles) > 0 {
		return opt.GALProfiles
	}
	if gal == nil {
		return nil
	}
	res, err := gal.LookupByEmails(caller, emails)
	if err != nil {
		return nil
	}
	return res
}

type mailHint struct {
	displayName string
	phone       string
	mobilePhone string
	webPage     string
}

func scanRecentMailHints(st *objectstore.Store, opt EnrichScanOptions) (map[string]mailHint, int) {
	if !opt.AllowMail {
		return nil, 0
	}
	limit := opt.MaxMessages
	if limit <= 0 {
		limit = defaultMaxMailScan
	}
	if limit > maxAllowedMailScan {
		limit = maxAllowedMailScan
	}
	hints := map[string]mailHint{}
	scanned := 0
	for _, fid := range []int64{int64(mapi.PrivateFIDInbox), int64(mapi.PrivateFIDSentItems)} {
		objs, err := st.ListFolderObjects(fid)
		if err != nil {
			continue
		}
		for idx := len(objs) - 1; idx >= 0 && scanned < limit; idx-- {
			scanned++
			recordMailHint(st, objs[idx].ID, hints)
		}
	}
	return hints, scanned
}

func recordMailHint(st *objectstore.Store, id int64, hints map[string]mailHint) {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return
	}
	addr, name := senderFromProps(msg.Props)
	if addr == "" {
		return
	}
	h := hints[addr]
	if h.displayName == "" && name != "" && !strings.EqualFold(name, addr) {
		h.displayName = name
	}
	extractSignatureHints(msgStr(msg, mapi.PrBody), &h)
	hints[addr] = h
}

func senderFromProps(props mapi.PropertyValues) (addr, name string) {
	if raw := propString(props, mapi.PrSenderEmailAddress); raw != "" {
		addr = NormalizeEmail(raw)
		name = sanitizeHeaderText(propString(props, mapi.PrSenderName))
	}
	if addr != "" {
		return addr, name
	}
	if raw := propString(props, mapi.PrSentRepresentingEmailAddress); raw != "" {
		return NormalizeEmail(raw), sanitizeHeaderText(propString(props, mapi.PrSentRepresentingName))
	}
	if hdr := propString(props, mapi.PrTransportMessageHeaders); hdr != "" {
		if parsed, err := mail.ParseAddress(headerLineValue(hdr, "From")); err == nil {
			return NormalizeEmail(parsed.Address), sanitizeHeaderText(parsed.Name)
		}
	}
	return "", ""
}

func headerLineValue(headers, want string) string {
	prefix := strings.ToLower(want) + ":"
	for line := range strings.SplitSeq(strings.ReplaceAll(headers, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return ""
}

func extractSignatureHints(body string, h *mailHint) {
	if strings.TrimSpace(body) == "" {
		return
	}
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	start := max(0, len(lines)-20)
	for _, raw := range lines[start:] {
		line := strings.TrimSpace(raw)
		if line == "" || len(line) > maxSigLineLen {
			continue
		}
		parseSigPhone(line, h)
		if h.webPage == "" {
			if m := sigURLRe.FindStringSubmatch(line); len(m) > 1 {
				h.webPage = safeHTTPURL(m[1])
			}
		}
	}
}

func parseSigPhone(line string, h *mailHint) {
	m := sigPhoneRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return
	}
	val := sanitizeHeaderText(strings.TrimSpace(m[1]))
	if val == "" {
		return
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "mob") || strings.Contains(lower, "gsm") || strings.Contains(lower, "cep") {
		if h.mobilePhone == "" {
			h.mobilePhone = val
		}
		return
	}
	if h.phone == "" {
		h.phone = val
	}
}

func buildEnrichSuggestions(views []ContactView, gal map[string]GALProfile, mailHints map[string]mailHint) []EnrichSuggestion {
	out := []EnrichSuggestion{}
	for i := range views {
		changes := proposeForContact(views[i], gal, mailHints)
		if len(changes) == 0 {
			continue
		}
		out = append(out, EnrichSuggestion{
			ContactID: views[i].ID,
			FolderID:  views[i].FolderID,
			Name:      views[i].Name,
			Email:     views[i].Email,
			Changes:   changes,
		})
	}
	return out
}

func proposeForContact(v ContactView, gal map[string]GALProfile, mailHints map[string]mailHint) []EnrichFieldChange {
	var changes []EnrichFieldChange
	added := map[string]bool{}
	add := func(field, cur, next, source, photoB64 string) {
		val := strings.TrimSpace(next)
		if strings.TrimSpace(cur) != "" || val == "" || added[field] {
			return
		}
		added[field] = true
		changes = append(changes, EnrichFieldChange{Field: field, Value: val, Source: source, PhotoB64: photoB64})
	}
	for _, em := range allEmails(v) {
		norm := NormalizeEmail(em)
		if gp, ok := gal[norm]; ok {
			addGALChanges(v, gp, add)
		}
		if mh, ok := mailHints[norm]; ok {
			addMailHintChanges(v, mh, add)
		}
	}
	return changes
}

type enrichAdder func(field, cur, next, source, photoB64 string)

func addGALChanges(v ContactView, gp GALProfile, add enrichAdder) {
	add("name", v.Name, gp.DisplayName, "gal", "")
	add("company", v.Company, gp.Company, "gal", "")
	add("department", v.Department, gp.Department, "gal", "")
	add("job_title", v.JobTitle, gp.JobTitle, "gal", "")
	add("office", v.Office, gp.Office, "gal", "")
	add("phone", v.Phone, gp.Phone, "gal", "")
	add("mobile_phone", v.MobilePhone, gp.MobilePhone, "gal", "")
	add("home_phone", v.HomePhone, gp.HomePhone, "gal", "")
	add("web_page", v.WebPage, safeHTTPURL(gp.WebPage), "gal", "")
	if !v.HasPhoto && gp.PhotoB64 != "" {
		add("photo", "", "1", "gal", gp.PhotoB64)
	}
}

func addMailHintChanges(v ContactView, mh mailHint, add enrichAdder) {
	add("name", v.Name, mh.displayName, "mail_header", "")
	add("phone", v.Phone, mh.phone, "mail_signature", "")
	add("mobile_phone", v.MobilePhone, mh.mobilePhone, "mail_signature", "")
	add("web_page", v.WebPage, mh.webPage, "mail_signature", "")
}

// ApplyEnrichment applies approved enrichment field changes to live contacts without overwriting existing values.
func ApplyEnrichment(st *objectstore.Store, items []EnrichApplyItem) (EnrichApplyResult, error) {
	folders, err := allowedContactFolderSet(st)
	if err != nil {
		return EnrichApplyResult{}, err
	}
	tags, err := resolveContactTags(st, true)
	if err != nil {
		return EnrichApplyResult{}, err
	}
	res := EnrichApplyResult{}
	for _, item := range items {
		applied, applyErr := applyOneEnrichment(st, item, folders, tags)
		if applyErr != nil || applied == 0 {
			res.Skipped++
			continue
		}
		res.UpdatedContacts++
		res.UpdatedFields += applied
		res.UpdatedIDs = append(res.UpdatedIDs, item.ContactID)
	}
	return res, nil
}

func applyOneEnrichment(st *objectstore.Store, item EnrichApplyItem, folders map[int64]string, tags contactTags) (int, error) {
	lc, err := loadVerifiedContact(st, item.ContactID, folders, tags)
	if err != nil {
		return 0, err
	}
	props := mapi.PropertyValues{}
	applied := 0
	for _, ch := range item.Changes {
		ok, pErr := applyEnrichField(st, lc, ch, &props, tags)
		if pErr != nil {
			return applied, pErr
		}
		if ok {
			applied++
		}
	}
	if len(props) > 0 {
		if err := st.ModifyMessageProperties(lc.id, props); err != nil {
			return 0, err
		}
	}
	return applied, nil
}

func applyEnrichField(st *objectstore.Store, lc loadedContact, ch EnrichFieldChange, props *mapi.PropertyValues, tags contactTags) (bool, error) {
	if ch.Field == "photo" {
		return applyEnrichPhoto(st, lc, ch.PhotoB64, tags)
	}
	tag, cur, ok := enrichFieldTarget(lc.view, ch.Field, tags)
	if !ok || tag == 0 || strings.TrimSpace(cur) != "" {
		return false, nil
	}
	val := sanitizeHeaderText(ch.Value)
	if ch.Field == "web_page" {
		val = safeHTTPURL(val)
	}
	if val == "" {
		return false, nil
	}
	props.Set(tag, val)
	return true, nil
}

func applyEnrichPhoto(st *objectstore.Store, lc loadedContact, photoB64 string, tags contactTags) (bool, error) {
	if lc.hasPhoto || strings.TrimSpace(photoB64) == "" {
		return false, nil
	}
	raw, err := base64.StdEncoding.DecodeString(photoB64)
	if err != nil || len(raw) == 0 {
		return false, nil
	}
	if err := writeContactPhoto(st, lc.id, raw); err != nil {
		return false, err
	}
	if tags.hasPic != 0 {
		if err := st.SetMessageProperties(lc.id, mapi.PropertyValues{{Tag: tags.hasPic, Value: true}}); err != nil {
			return false, err
		}
	}
	return true, nil
}

func enrichFieldTarget(v ContactView, field string, tags contactTags) (mapi.PropTag, string, bool) {
	if field == "im_address" {
		return tags.im1, v.IMAddress, tags.im1 != 0
	}
	entries := map[string]struct {
		tag mapi.PropTag
		cur string
	}{
		"name":         {mapi.PrDisplayName, v.Name},
		"company":      {mapi.PrCompanyName, v.Company},
		"department":   {mapi.PrDepartmentName, v.Department},
		"job_title":    {mapi.PrTitle, v.JobTitle},
		"office":       {mapi.PrOfficeLocation, v.Office},
		"phone":        {mapi.PrBusinessTelephoneNumber, v.Phone},
		"mobile_phone": {mapi.PrMobileTelephoneNumber, v.MobilePhone},
		"home_phone":   {mapi.PrHomeTelephoneNumber, v.HomePhone},
		"web_page":     {mapi.PrBusinessHomePage, v.WebPage},
	}
	hit, ok := entries[field]
	if !ok {
		return 0, "", false
	}
	return hit.tag, hit.cur, true
}

func safeHTTPURL(raw string) string {
	s := sanitizeHeaderText(strings.TrimRight(strings.TrimSpace(raw), ".,;)"))
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return u.String()
}

func sanitizeHeaderText(raw string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	return strings.TrimSpace(strings.Join(strings.Fields(clean), " "))
}

func propString(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.Get(tag)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}
