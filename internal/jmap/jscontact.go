package jmap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxvcard"
)

func vcardToJSContact(st *objectstore.Store, fid, msgID int64) (map[string]any, string, error) {
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return nil, "", err
	}
	raw, err := oxvcard.Export(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return nil, "", err
	}
	card := parseVCardToJSContact(fid, msgID, string(raw))
	uid, _ := card["uid"].(string)
	return card, uid, nil
}

func parseVCardToJSContact(fid, msgID int64, raw string) map[string]any {
	lines := unfoldVCardLines(raw)
	card := map[string]any{
		"@type":          "Card",
		"version":        "2.0",
		"id":             formatCollectionObjID("cc", fid, msgID),
		"addressBookIds": map[string]bool{AddressBookID(fid): true},
		"kind":           "individual",
		"emails":         map[string]any{},
		"phones":         map[string]any{},
		"addresses":      map[string]any{},
		"organizations":  map[string]any{},
		"titles":         map[string]any{},
		"nickNames":      map[string]any{},
		"onlineServices": map[string]any{},
		"notes":          map[string]any{},
		"anniversaries":  map[string]any{},
		"categories":     map[string]bool{},
	}
	state := &vcParseState{card: card}
	for i := range lines {
		state.consumeLine(lines[i])
	}
	if asString(card["uid"]) == "" {
		card["uid"] = card["id"]
	}
	if card["name"] == nil {
		card["name"] = map[string]any{"full": ""}
	}
	return card
}

func unfoldVCardLines(raw string) []string {
	norm := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	rawLines := strings.Split(norm, "\n")
	out := make([]string, 0, len(rawLines))
	for i := range rawLines {
		ln := rawLines[i]
		if ln == "" {
			continue
		}
		if (strings.HasPrefix(ln, " ") || strings.HasPrefix(ln, "\t")) && len(out) > 0 {
			out[len(out)-1] += ln[1:]
			continue
		}
		out = append(out, ln)
	}
	return out
}

type vcParseState struct {
	card      map[string]any
	emailSeq  int
	phoneSeq  int
	addrSeq   int
	orgSeq    int
	titleSeq  int
	nickSeq   int
	onlineSeq int
	noteSeq   int
	bdaySeq   int
}

func (s *vcParseState) consumeLine(line string) {
	left, val, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	name, types := parseVCardPropMeta(left)
	val = unescapeVCard(val)
	if s.consumeIdentityLine(name, val) {
		return
	}
	switch name {
	case "EMAIL":
		s.addEmail(val, types)
	case "TEL":
		s.addPhone(val, types)
	case "ADR":
		s.addAddress(val, types)
	case "URL":
		s.addSimpleMap("onlineServices", &s.onlineSeq, "s", map[string]any{"@type": "OnlineService", "uri": val})
	case "NOTE":
		s.addSimpleMap("notes", &s.noteSeq, "nt", map[string]any{"@type": "Note", "note": val})
	case "BDAY":
		s.addBirthday(val)
	case "CATEGORIES":
		addVCardCategories(s.card, val)
	}
}

func (s *vcParseState) consumeIdentityLine(name, val string) bool {
	switch name {
	case "UID":
		s.card["uid"] = val
	case "KIND", "X-ADDRESSBOOKSERVER-KIND":
		if val != "" {
			s.card["kind"] = strings.ToLower(val)
		}
	case "FN":
		ensureCardName(s.card)["full"] = val
	case "N":
		applyVCardN(s.card, val)
	case "NICKNAME":
		s.addSimpleMap("nickNames", &s.nickSeq, "n", map[string]any{"@type": "NickName", "name": val})
	case "ORG":
		s.addOrg(val)
	case "TITLE":
		s.addSimpleMap("titles", &s.titleSeq, "t", map[string]any{"@type": "Title", "name": val})
	default:
		return false
	}
	return true
}

func parseVCardPropMeta(left string) (string, map[string]bool) {
	parts := strings.Split(left, ";")
	name := strings.ToUpper(strings.TrimSpace(parts[0]))
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		name = name[dot+1:]
	}
	types := map[string]bool{}
	for i := 1; i < len(parts); i++ {
		k, v, ok := strings.Cut(parts[i], "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "TYPE") {
			for t := range strings.SplitSeq(strings.ToLower(v), ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					types[trimmed] = true
				}
			}
		} else if !ok {
			if trimmed := strings.ToLower(strings.TrimSpace(parts[i])); trimmed != "" {
				types[trimmed] = true
			}
		}
	}
	return name, types
}

func ensureCardName(card map[string]any) map[string]any {
	m, ok := card["name"].(map[string]any)
	if !ok {
		m = map[string]any{}
		card["name"] = m
	}
	return m
}

func applyVCardN(card map[string]any, val string) {
	parts := splitEscapedVCard(val)
	kinds := []string{"surname", "given", "additional", "title", "credential"}
	var comps []map[string]string
	for i := 0; i < len(kinds) && i < len(parts); i++ {
		if parts[i] != "" {
			comps = append(comps, map[string]string{"kind": kinds[i], "value": parts[i]})
		}
	}
	if len(comps) > 0 {
		ensureCardName(card)["components"] = comps
	}
}

func (s *vcParseState) addSimpleMap(field string, seq *int, prefix string, item map[string]any) {
	if m, ok := s.card[field].(map[string]any); ok {
		*seq++
		m[prefix+strconv.Itoa(*seq)] = item
	}
}

func (s *vcParseState) addOrg(val string) {
	parts := splitEscapedVCard(val)
	org := map[string]any{"@type": "Organization", "name": parts[0]}
	var units []map[string]string
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			units = append(units, map[string]string{"name": parts[i]})
		}
	}
	if len(units) > 0 {
		org["units"] = units
	}
	s.addSimpleMap("organizations", &s.orgSeq, "o", org)
}

func (s *vcParseState) addEmail(val string, types map[string]bool) {
	entry := map[string]any{"@type": "EmailAddress", "address": val}
	if ctxs := contextsFromVCardTypes(types); len(ctxs) > 0 {
		entry["contexts"] = ctxs
	}
	s.addSimpleMap("emails", &s.emailSeq, "e", entry)
}

func (s *vcParseState) addPhone(val string, types map[string]bool) {
	entry := map[string]any{"@type": "Phone", "number": val}
	if ctxs := contextsFromVCardTypes(types); len(ctxs) > 0 {
		entry["contexts"] = ctxs
	}
	feats := map[string]bool{}
	for _, k := range []string{"cell", "mobile", "voice", "fax", "pager"} {
		if types[k] {
			if k == "cell" {
				feats["mobile"] = true
			} else {
				feats[k] = true
			}
		}
	}
	if len(feats) > 0 {
		entry["features"] = feats
	}
	s.addSimpleMap("phones", &s.phoneSeq, "p", entry)
}

func (s *vcParseState) addAddress(val string, types map[string]bool) {
	parts := splitEscapedVCard(val)
	kinds := []string{"postOfficeBox", "apartment", "name", "locality", "region", "postcode", "country"}
	var comps []map[string]string
	for i := 0; i < len(kinds) && i < len(parts); i++ {
		if parts[i] != "" {
			comps = append(comps, map[string]string{"kind": kinds[i], "value": parts[i]})
		}
	}
	entry := map[string]any{"@type": "Address", "components": comps}
	if ctxs := contextsFromVCardTypes(types); len(ctxs) > 0 {
		entry["contexts"] = ctxs
	}
	s.addSimpleMap("addresses", &s.addrSeq, "a", entry)
}

func (s *vcParseState) addBirthday(val string) {
	clean := strings.ReplaceAll(strings.TrimSpace(val), "-", "")
	if len(clean) < 8 {
		return
	}
	yr, err1 := strconv.Atoi(clean[:4])
	mo, err2 := strconv.Atoi(clean[4:6])
	dy, err3 := strconv.Atoi(clean[6:8])
	if err1 != nil || err2 != nil || err3 != nil {
		return
	}
	s.addSimpleMap("anniversaries", &s.bdaySeq, "b", map[string]any{
		"@type": "Anniversary",
		"kind":  "birth",
		"date":  map[string]any{"@type": "PartialDate", "year": yr, "month": mo, "day": dy},
	})
}

func addVCardCategories(card map[string]any, val string) {
	cats, ok := card["categories"].(map[string]bool)
	if !ok {
		return
	}
	for item := range strings.SplitSeq(val, ",") {
		if s := strings.TrimSpace(item); s != "" {
			cats[s] = true
		}
	}
}

func contextsFromVCardTypes(types map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, c := range []string{"work", "home", "other", "private"} {
		if types[c] {
			if c == "home" {
				out["private"] = true
			} else {
				out[c] = true
			}
		}
	}
	return out
}

func jscontactToVCard(card map[string]any, uid string) []byte {
	b := []byte("BEGIN:VCARD\r\nVERSION:3.0\r\n")
	if uid == "" {
		uid = asString(card["uid"])
	}
	if uid != "" {
		b = fmt.Appendf(b, "UID:%s\r\n", escapeVCard(uid))
	}
	if kind := asString(card["kind"]); kind != "" && kind != "individual" {
		b = fmt.Appendf(b, "KIND:%s\r\n", escapeVCard(kind))
	}
	b = writeVCardName(b, card)
	b = writeVCardOrgsAndTitles(b, card)
	b = writeVCardEmailsAndPhones(b, card)
	b = writeVCardAddresses(b, card)
	b = writeVCardMisc(b, card)
	return append(b, "END:VCARD\r\n"...)
}

func writeVCardName(b []byte, card map[string]any) []byte {
	nameMap, ok := card["name"].(map[string]any)
	if !ok {
		return fmt.Appendf(b, "FN:%s\r\n", escapeVCard(asString(card["uid"])))
	}
	slots := collectNameComponentSlots(nameMap)
	full := asString(nameMap["full"])
	if full == "" {
		full = strings.TrimSpace(slots["given"] + " " + slots["surname"])
	}
	if full != "" {
		b = fmt.Appendf(b, "FN:%s\r\n", escapeVCard(full))
	}
	if len(slots) > 0 {
		b = fmt.Appendf(b, "N:%s;%s;%s;%s;%s\r\n",
			escapeVCard(slots["surname"]), escapeVCard(slots["given"]),
			escapeVCard(slots["additional"]), escapeVCard(slots["title"]), escapeVCard(slots["credential"]),
		)
	}
	return writeVCardNickNames(b, card["nickNames"])
}

func collectNameComponentSlots(nameMap map[string]any) map[string]string {
	slots := map[string]string{}
	comps, ok := nameMap["components"].([]any)
	if !ok {
		return slots
	}
	for i := range comps {
		if c, ok2 := comps[i].(map[string]any); ok2 {
			slots[asString(c["kind"])] = asString(c["value"])
		}
	}
	return slots
}

func writeVCardNickNames(b []byte, raw any) []byte {
	nicks, ok := raw.(map[string]any)
	if !ok {
		return b
	}
	var list []string
	for _, k := range sortedMapKeys(nicks) {
		if m, ok2 := nicks[k].(map[string]any); ok2 && asString(m["name"]) != "" {
			list = append(list, escapeVCard(asString(m["name"])))
		}
	}
	if len(list) > 0 {
		b = fmt.Appendf(b, "NICKNAME:%s\r\n", strings.Join(list, ","))
	}
	return b
}

func writeVCardOrgsAndTitles(b []byte, card map[string]any) []byte {
	if orgs, ok := card["organizations"].(map[string]any); ok {
		for _, k := range sortedMapKeys(orgs) {
			if m, ok2 := orgs[k].(map[string]any); ok2 && asString(m["name"]) != "" {
				b = fmt.Appendf(b, "ORG:%s\r\n", escapeVCard(asString(m["name"])))
				break
			}
		}
	}
	if titles, ok := card["titles"].(map[string]any); ok {
		for _, k := range sortedMapKeys(titles) {
			if m, ok2 := titles[k].(map[string]any); ok2 && asString(m["name"]) != "" {
				b = fmt.Appendf(b, "TITLE:%s\r\n", escapeVCard(asString(m["name"])))
				break
			}
		}
	}
	return b
}

func writeVCardEmailsAndPhones(b []byte, card map[string]any) []byte {
	if emails, ok := card["emails"].(map[string]any); ok {
		for _, k := range sortedMapKeys(emails) {
			if m, ok2 := emails[k].(map[string]any); ok2 {
				if addr := asString(m["address"]); addr != "" {
					b = fmt.Appendf(b, "EMAIL%s:%s\r\n", formatVCardTypeSuffix(m["contexts"], nil), escapeVCard(addr))
				}
			}
		}
	}
	if phones, ok := card["phones"].(map[string]any); ok {
		for _, k := range sortedMapKeys(phones) {
			if m, ok2 := phones[k].(map[string]any); ok2 {
				if num := asString(m["number"]); num != "" {
					b = fmt.Appendf(b, "TEL%s:%s\r\n", formatVCardTypeSuffix(m["contexts"], m["features"]), escapeVCard(num))
				}
			}
		}
	}
	return b
}

func writeVCardAddresses(b []byte, card map[string]any) []byte {
	addrs, ok := card["addresses"].(map[string]any)
	if !ok {
		return b
	}
	for _, k := range sortedMapKeys(addrs) {
		m, ok2 := addrs[k].(map[string]any)
		if !ok2 {
			continue
		}
		slots := map[string]string{}
		if comps, ok3 := m["components"].([]any); ok3 {
			for i := range comps {
				if c, ok4 := comps[i].(map[string]any); ok4 {
					slots[asString(c["kind"])] = asString(c["value"])
				}
			}
		}
		street := slots["name"]
		if street == "" {
			street = asString(m["full"])
		}
		b = fmt.Appendf(b, "ADR%s:%s;%s;%s;%s;%s;%s;%s\r\n",
			formatVCardTypeSuffix(m["contexts"], nil),
			escapeVCard(slots["postOfficeBox"]),
			escapeVCard(slots["apartment"]),
			escapeVCard(street),
			escapeVCard(slots["locality"]),
			escapeVCard(slots["region"]),
			escapeVCard(slots["postcode"]),
			escapeVCard(slots["country"]),
		)
	}
	return b
}

func writeVCardMisc(b []byte, card map[string]any) []byte {
	if online, ok := card["onlineServices"].(map[string]any); ok {
		for _, k := range sortedMapKeys(online) {
			if m, ok2 := online[k].(map[string]any); ok2 {
				if u := asString(m["uri"]); u != "" {
					b = fmt.Appendf(b, "URL:%s\r\n", escapeVCard(u))
				}
			}
		}
	}
	if notes, ok := card["notes"].(map[string]any); ok {
		for _, k := range sortedMapKeys(notes) {
			if m, ok2 := notes[k].(map[string]any); ok2 {
				if n := asString(m["note"]); n != "" {
					b = fmt.Appendf(b, "NOTE:%s\r\n", escapeVCard(n))
				}
			}
		}
	}
	return writeVCardBirthdayAndCategories(b, card)
}

func writeVCardBirthdayAndCategories(b []byte, card map[string]any) []byte {
	b = writeVCardBirthday(b, card["anniversaries"])
	return writeVCardCategories(b, card["categories"])
}

func writeVCardBirthday(b []byte, raw any) []byte {
	ann, ok := raw.(map[string]any)
	if !ok {
		return b
	}
	for _, k := range sortedMapKeys(ann) {
		m, ok2 := ann[k].(map[string]any)
		if !ok2 || asString(m["kind"]) != "birth" {
			continue
		}
		d, ok3 := m["date"].(map[string]any)
		if !ok3 {
			continue
		}
		if y, mo, dy := asInt(d["year"], 0), asInt(d["month"], 0), asInt(d["day"], 0); y > 0 && mo > 0 && dy > 0 {
			return fmt.Appendf(b, "BDAY:%04d-%02d-%02d\r\n", y, mo, dy)
		}
	}
	return b
}

func writeVCardCategories(b []byte, raw any) []byte {
	cats, ok := raw.(map[string]any)
	if !ok || len(cats) == 0 {
		return b
	}
	var list []string
	for _, k := range sortedMapKeys(cats) {
		if on, _ := asBool(cats[k]); on {
			list = append(list, escapeVCard(k))
		}
	}
	if len(list) > 0 {
		b = fmt.Appendf(b, "CATEGORIES:%s\r\n", strings.Join(list, ","))
	}
	return b
}

func formatVCardTypeSuffix(ctxRaw, featRaw any) string {
	var types []string
	if m, ok := ctxRaw.(map[string]any); ok {
		for _, k := range sortedMapKeys(m) {
			if on, _ := asBool(m[k]); on {
				if k == "private" {
					types = append(types, "HOME")
				} else {
					types = append(types, strings.ToUpper(k))
				}
			}
		}
	}
	if m, ok := featRaw.(map[string]any); ok {
		for _, k := range sortedMapKeys(m) {
			if on, _ := asBool(m[k]); on {
				if k == "mobile" {
					types = append(types, "CELL")
				} else {
					types = append(types, strings.ToUpper(k))
				}
			}
		}
	}
	if len(types) == 0 {
		return ""
	}
	return ";TYPE=" + strings.Join(types, ",")
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func escapeVCard(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "", ";", "\\;", ",", "\\,").Replace(s)
}

func unescapeVCard(s string) string {
	return strings.NewReplacer("\\n", "\n", "\\N", "\n", "\\;", ";", "\\,", ",", "\\\\", "\\").Replace(s)
}

func splitEscapedVCard(s string) []string {
	return strings.Split(s, ";")
}

func replaceContactProps(st *objectstore.Store, fid, existingID int64, rawVCard []byte) (int64, error) {
	return replaceContactPropsWithActor(st, fid, existingID, rawVCard, "")
}

func replaceContactPropsWithActor(st *objectstore.Store, fid, existingID int64, rawVCard []byte, actor string) (int64, error) {
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	msg, err := oxvcard.Import(rawVCard, opt)
	if err != nil {
		return 0, err
	}
	if existingID == 0 {
		return st.CreateMessage(fid, msg)
	}
	managed, err := oxvcard.ManagedTags(opt)
	if err != nil {
		return 0, err
	}
	var absent []mapi.PropTag
	for _, tag := range managed {
		if !msg.Props.Has(tag) {
			absent = append(absent, tag)
		}
	}
	if _, err := st.ModifyMessagePropertiesIfMatchWithRevision(existingID, 0, false, objectstore.RevisionMeta{Actor: actor, Source: "jmap"}, msg.Props, absent...); err != nil {
		return 0, err
	}
	return existingID, nil
}
