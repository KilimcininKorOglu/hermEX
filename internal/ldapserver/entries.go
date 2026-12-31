package ldapserver

import (
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

const (
	oidStartTLS = "1.3.6.1.4.1.1466.20037"
	oidWhoAmI   = "1.3.6.1.4.1.4203.1.11.3"
)

type ldapAttr struct {
	name string
	vals []string
}

type ldapObject struct {
	dn    string
	attrs []ldapAttr
	index map[string][]string
}

func newLDAPObject(dn string, attrs []ldapAttr) ldapObject {
	idx := make(map[string][]string, len(attrs)+1)
	for _, a := range attrs {
		if len(a.vals) == 0 {
			continue
		}
		key := strings.ToLower(a.name)
		idx[key] = append(idx[key], a.vals...)
	}
	idx["entrydn"] = []string{dn}
	return ldapObject{dn: dn, attrs: attrs, index: idx}
}

func buildRootDSE(namingContexts []string) ldapObject {
	attrs := []ldapAttr{
		{name: "objectClass", vals: []string{"top"}},
		{name: "supportedLDAPVersion", vals: []string{"3"}},
		{name: "supportedControl", vals: []string{oidPagedResults}},
		{name: "supportedExtension", vals: []string{oidStartTLS, oidWhoAmI}},
		{name: "subschemaSubentry", vals: []string{"cn=subschema"}},
		{name: "vendorName", vals: []string{"hermEX"}},
		{name: "namingContexts", vals: namingContexts},
	}
	return newLDAPObject("", attrs)
}

func buildSubschema() ldapObject {
	attrs := []ldapAttr{
		{name: "objectClass", vals: []string{"top", "subschema"}},
		{name: "cn", vals: []string{"subschema"}},
		{name: "objectClasses", vals: []string{
			"( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP organizationalPerson STRUCTURAL )",
			"( 2.5.6.9 NAME 'groupOfNames' SUP top STRUCTURAL )",
		}},
		{name: "attributeTypes", vals: []string{
			"( 1.2.840.113556.1.2.102 NAME 'memberOf' SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 )",
		}},
	}
	return newLDAPObject("cn=subschema", attrs)
}

func buildMemberOfIndex(entries []directory.LDAPDirectoryEntry) map[string][]string {
	seen := make(map[string]map[string]bool)
	for _, e := range entries {
		if e.Kind != "group" || len(e.Members) == 0 {
			continue
		}
		groupDN := strings.TrimSpace(e.DN)
		if groupDN == "" {
			continue
		}
		for _, rawMember := range e.Members {
			key := strings.ToLower(strings.TrimSpace(rawMember))
			if key == "" {
				continue
			}
			if seen[key] == nil {
				seen[key] = make(map[string]bool)
			}
			seen[key][groupDN] = true
		}
	}
	return finalizeMemberOfIndex(seen)
}

func finalizeMemberOfIndex(seen map[string]map[string]bool) map[string][]string {
	out := make(map[string][]string, len(seen))
	for memberKey, groups := range seen {
		list := make([]string, 0, len(groups))
		for g := range groups {
			list = append(list, g)
		}
		slices.Sort(list)
		out[memberKey] = list
	}
	return out
}

func buildLDAPObject(e directory.LDAPDirectoryEntry, memberOf []string) ldapObject {
	if e.Kind == "group" {
		return buildGroupObject(e, memberOf)
	}
	return buildPersonObject(e, memberOf)
}

func addNonEmpty(attrs []ldapAttr, name, val string) []ldapAttr {
	if s := strings.TrimSpace(val); s != "" {
		return append(attrs, ldapAttr{name: name, vals: []string{s}})
	}
	return attrs
}

func buildPersonObject(e directory.LDAPDirectoryEntry, memberOf []string) ldapObject {
	attrs := []ldapAttr{
		{name: "objectClass", vals: []string{"top", "person", "organizationalPerson", "inetOrgPerson"}},
	}
	attrs = addNonEmpty(attrs, "cn", e.CN)
	sn := strings.TrimSpace(e.Surname)
	if sn == "" {
		sn = e.CN
	}
	attrs = addNonEmpty(attrs, "sn", sn)
	attrs = addNonEmpty(attrs, "givenName", e.GivenName)
	attrs = addNonEmpty(attrs, "displayName", e.DisplayName)
	attrs = addNonEmpty(attrs, "mail", e.Email)
	attrs = addNonEmpty(attrs, "uid", e.UID)
	attrs = addNonEmpty(attrs, "title", e.Title)
	attrs = addNonEmpty(attrs, "departmentNumber", e.Department)
	attrs = addNonEmpty(attrs, "ou", e.Department)
	attrs = addNonEmpty(attrs, "o", e.Company)
	attrs = addNonEmpty(attrs, "physicalDeliveryOfficeName", e.Office)
	attrs = addNonEmpty(attrs, "telephoneNumber", e.Phone)
	attrs = addNonEmpty(attrs, "mobile", e.Mobile)
	attrs = addNonEmpty(attrs, "description", e.Description)
	if e.Kind == "room" && e.RoomCapacity > 0 {
		attrs = append(attrs, ldapAttr{name: "roomNumber", vals: []string{strconv.Itoa(e.RoomCapacity)}})
	}
	if len(memberOf) > 0 {
		attrs = append(attrs, ldapAttr{name: "memberOf", vals: memberOf})
	}
	return newLDAPObject(e.DN, attrs)
}

func buildGroupObject(e directory.LDAPDirectoryEntry, memberOf []string) ldapObject {
	attrs := []ldapAttr{
		{name: "objectClass", vals: []string{"top", "groupOfNames"}},
	}
	attrs = addNonEmpty(attrs, "cn", e.CN)
	attrs = addNonEmpty(attrs, "displayName", e.DisplayName)
	attrs = addNonEmpty(attrs, "mail", e.Email)
	attrs = addNonEmpty(attrs, "description", e.Description)
	if len(e.Members) > 0 {
		attrs = append(attrs, ldapAttr{name: "member", vals: e.Members})
	}
	if len(memberOf) > 0 {
		attrs = append(attrs, ldapAttr{name: "memberOf", vals: memberOf})
	}
	return newLDAPObject(e.DN, attrs)
}

// scopeMatch evaluates RFC 4511 baseObject (0), singleLevel (1), wholeSubtree (2).
func scopeMatch(entryDN, baseDN string, scope int64) bool {
	ed := strings.ToLower(strings.TrimSpace(entryDN))
	bd := strings.ToLower(strings.TrimSpace(baseDN))
	if bd == "" {
		return scope == 2 || scope == 1
	}
	if scope == 0 {
		return ed == bd
	}
	suffix := "," + bd
	if scope == 2 {
		return ed == bd || strings.HasSuffix(ed, suffix)
	}
	if scope == 1 && strings.HasSuffix(ed, suffix) {
		rel := strings.TrimSuffix(ed, suffix)
		return rel != "" && !strings.Contains(rel, ",")
	}
	return false
}

func projectAttributes(attrs []ldapAttr, requested []string, typesOnly bool) []ldapAttr {
	noAttrs, allUser, want := parseRequestedAttrs(requested)
	if noAttrs {
		return nil
	}
	var out []ldapAttr
	for _, a := range attrs {
		if len(a.vals) == 0 {
			continue
		}
		if !allUser && !want[strings.ToLower(a.name)] {
			continue
		}
		vals := a.vals
		if typesOnly {
			vals = nil
		}
		out = append(out, ldapAttr{name: a.name, vals: vals})
	}
	return out
}

func parseRequestedAttrs(requested []string) (noAttrs, allUser bool, want map[string]bool) {
	if len(requested) == 0 {
		return false, true, nil
	}
	want = make(map[string]bool, len(requested))
	for _, r := range requested {
		lr := strings.ToLower(strings.TrimSpace(r))
		switch lr {
		case "1.1":
			if len(requested) == 1 {
				return true, false, nil
			}
		case "*":
			allUser = true
		case "+":
			allUser = true
		default:
			want[lr] = true
		}
	}
	return false, allUser, want
}

func encodeSearchEntry(msgID int64, obj ldapObject, requested []string, typesOnly bool) []byte {
	attrs := projectAttributes(obj.attrs, requested, typesOnly)
	var attrList []byte
	for _, a := range attrs {
		var valSet []byte
		for _, v := range a.vals {
			valSet = append(valSet, encodeBEROctet(v)...)
		}
		var pair []byte
		pair = append(pair, encodeBEROctet(a.name)...)
		pair = append(pair, encodeBER(tagSet, valSet)...)
		attrList = append(attrList, encodeBER(tagSequence, pair)...)
	}
	var inner []byte
	inner = append(inner, encodeBEROctet(obj.dn)...)
	inner = append(inner, encodeBER(tagSequence, attrList)...)
	return encodeLDAPMessage(msgID, encodeBER(appSearchResultEntry, inner))
}
