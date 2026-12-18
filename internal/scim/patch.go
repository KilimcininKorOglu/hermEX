package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// ApplyUserPatch validates and atomically applies RFC 7644 §3.5.2 PATCH operations to a copy of user.
func ApplyUserPatch(cur User, req PatchRequest) (User, *Error) {
	if err := validatePatchRequest(req); err != nil {
		return User{}, err
	}
	next := cloneUser(cur)
	for idx := range req.Operations {
		if err := applyUserPatchOp(&next, req.Operations[idx]); err != nil {
			return User{}, err
		}
	}
	ensureUserSchemas(&next)
	return next, nil
}

// ApplyGroupPatch validates and atomically applies RFC 7644 §3.5.2 PATCH operations to a copy of group.
func ApplyGroupPatch(cur Group, req PatchRequest) (Group, *Error) {
	if err := validatePatchRequest(req); err != nil {
		return Group{}, err
	}
	next := cloneGroup(cur)
	for idx := range req.Operations {
		if err := applyGroupPatchOp(&next, req.Operations[idx]); err != nil {
			return Group{}, err
		}
	}
	if len(next.Schemas) == 0 {
		next.Schemas = []string{SchemaGroup}
	}
	return next, nil
}

func validatePatchRequest(req PatchRequest) *Error {
	if len(req.Schemas) > 0 && !containsCI(req.Schemas, SchemaPatchOp) {
		return NewError(http.StatusBadRequest, "invalidSyntax", "PATCH schemas must include PatchOp URN")
	}
	if len(req.Operations) == 0 {
		return NewError(http.StatusBadRequest, "invalidSyntax", "PATCH Operations must not be empty")
	}
	return nil
}

func normalizePatchOp(op string) (string, *Error) {
	low := strings.ToLower(strings.TrimSpace(op))
	switch low {
	case "add", "replace", "remove":
		return low, nil
	default:
		return "", NewError(http.StatusBadRequest, "invalidSyntax", fmt.Sprintf("unsupported PATCH op %q", op))
	}
}

func isReadOnlyPath(path string) bool {
	low := strings.ToLower(strings.TrimSpace(path))
	return low == "id" || low == "meta" || strings.HasPrefix(low, "meta.")
}

func applyUserPatchOp(u *User, op PatchOperation) *Error {
	kind, err := normalizePatchOp(op.Op)
	if err != nil {
		return err
	}
	path := strings.TrimSpace(op.Path)
	if kind == "remove" && path == "" {
		return NewError(http.StatusBadRequest, "noTarget", "remove operation requires a path")
	}
	if path != "" && isReadOnlyPath(path) {
		return NewError(http.StatusBadRequest, "mutability", fmt.Sprintf("attribute %q is readOnly", path))
	}
	if path == "" {
		return applyUserPathless(u, kind, op.Value)
	}
	if strings.Contains(path, "[") {
		return applyUserValuePath(u, kind, path, op.Value)
	}
	if kind == "remove" {
		return removeUserAttr(u, path)
	}
	return setUserAttr(u, path, op.Value)
}

func applyUserPathless(u *User, kind string, raw json.RawMessage) *Error {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return NewError(http.StatusBadRequest, "invalidValue", "pathless PATCH value must be a JSON object")
	}
	for k, v := range body {
		if isReadOnlyPath(k) {
			return NewError(http.StatusBadRequest, "mutability", fmt.Sprintf("attribute %q is readOnly", k))
		}
		if strings.EqualFold(k, "schemas") {
			continue
		}
		if kind == "add" && isMultiValuedUserAttr(k) {
			if err := appendUserMultiAttr(u, k, v); err != nil {
				return err
			}
			continue
		}
		if err := setUserAttr(u, k, v); err != nil {
			return err
		}
	}
	return nil
}

func isMultiValuedUserAttr(attr string) bool {
	low := strings.ToLower(strings.TrimSpace(attr))
	return low == "emails" || low == "phonenumbers"
}

func appendUserMultiAttr(u *User, attr string, raw json.RawMessage) *Error {
	items, err := decodeMultiValued(raw)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(attr)) {
	case "emails":
		u.Emails = mergeMultiValued(u.Emails, items)
	case "phonenumbers":
		u.PhoneNumbers = mergeMultiValued(u.PhoneNumbers, items)
	}
	return nil
}

func mergeMultiValued(existing, added []MultiValued) []MultiValued {
	out := append([]MultiValued(nil), existing...)
	for idx := range added {
		item := added[idx]
		if item.Primary {
			clearPrimary(out)
		}
		if !containsMultiVal(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func clearPrimary(items []MultiValued) {
	for idx := range items {
		items[idx].Primary = false
	}
}

func containsMultiVal(items []MultiValued, target MultiValued) bool {
	for idx := range items {
		if strings.EqualFold(items[idx].Value, target.Value) && strings.EqualFold(items[idx].Type, target.Type) {
			return true
		}
	}
	return false
}

func setUserAttr(u *User, path string, raw json.RawMessage) *Error {
	norm := strings.ToLower(strings.TrimSpace(path))
	if handled, err := setUserEnterpriseAttr(u, norm, raw); handled {
		return err
	}
	if handled, err := setUserNameAttr(u, norm, raw); handled {
		return err
	}
	return setUserScalarOrMultiAttr(u, norm, raw)
}

func setUserScalarOrMultiAttr(u *User, norm string, raw json.RawMessage) *Error {
	if dst := userStringFieldPtr(u, norm); dst != nil {
		return setStringField(dst, raw, norm)
	}
	switch norm {
	case "active":
		return setBoolField(&u.Active, raw, "active")
	case "emails":
		return replaceMultiField(&u.Emails, raw)
	case "phonenumbers":
		return replaceMultiField(&u.PhoneNumbers, raw)
	default:
		return NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported user attribute %q", norm))
	}
}

func userStringFieldPtr(u *User, norm string) *string {
	switch norm {
	case "username":
		return &u.UserName
	case "externalid":
		return &u.ExternalID
	case "displayname":
		return &u.DisplayName
	case "nickname":
		return &u.NickName
	case "title":
		return &u.Title
	case "preferredlanguage":
		return &u.PreferredLng
	case "timezone":
		return &u.Timezone
	case "password":
		return &u.Password
	default:
		return nil
	}
}

func setUserNameAttr(u *User, norm string, raw json.RawMessage) (bool, *Error) {
	if norm == "name" {
		var nm Name
		if err := json.Unmarshal(raw, &nm); err != nil {
			return true, NewError(http.StatusBadRequest, "invalidValue", "name must be an object")
		}
		u.Name = &nm
		return true, nil
	}
	if !strings.HasPrefix(norm, "name.") {
		return false, nil
	}
	if u.Name == nil {
		u.Name = &Name{}
	}
	switch strings.TrimPrefix(norm, "name.") {
	case "formatted":
		return true, setStringField(&u.Name.Formatted, raw, norm)
	case "givenname":
		return true, setStringField(&u.Name.GivenName, raw, norm)
	case "familyname":
		return true, setStringField(&u.Name.FamilyName, raw, norm)
	case "honorificprefix":
		return true, setStringField(&u.Name.HonorificPrefix, raw, norm)
	default:
		return true, NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported name sub-attribute %q", norm))
	}
}

func setUserEnterpriseAttr(u *User, norm string, raw json.RawMessage) (bool, *Error) {
	extPrefix := strings.ToLower(SchemaEnterpriseUser)
	if norm == extPrefix {
		var ent EnterpriseUser
		if err := json.Unmarshal(raw, &ent); err != nil {
			return true, NewError(http.StatusBadRequest, "invalidValue", "enterprise extension must be an object")
		}
		u.Enterprise = &ent
		return true, nil
	}
	if !strings.HasPrefix(norm, extPrefix+":") && !strings.HasPrefix(norm, extPrefix+".") {
		return false, nil
	}
	if u.Enterprise == nil {
		u.Enterprise = &EnterpriseUser{}
	}
	sub := norm[len(extPrefix)+1:]
	switch sub {
	case "organization":
		return true, setStringField(&u.Enterprise.Organization, raw, sub)
	case "department":
		return true, setStringField(&u.Enterprise.Department, raw, sub)
	default:
		return true, NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported enterprise attribute %q", sub))
	}
}

func removeUserAttr(u *User, path string) *Error {
	norm := strings.ToLower(strings.TrimSpace(path))
	if norm == "username" {
		return NewError(http.StatusBadRequest, "mutability", "userName is required and cannot be removed")
	}
	if handled, err := removeUserComplexAttr(u, norm); handled {
		return err
	}
	return removeUserScalarAttr(u, norm)
}

func removeUserComplexAttr(u *User, norm string) (bool, *Error) {
	extPrefix := strings.ToLower(SchemaEnterpriseUser)
	if norm == extPrefix {
		u.Enterprise = nil
		return true, nil
	}
	if strings.HasPrefix(norm, extPrefix+":") || strings.HasPrefix(norm, extPrefix+".") {
		return removeEnterpriseSub(u, norm[len(extPrefix)+1:])
	}
	if norm == "name" {
		u.Name = nil
		return true, nil
	}
	if sub, ok := strings.CutPrefix(norm, "name."); ok {
		return removeNameSub(u, sub)
	}
	return false, nil
}

func removeEnterpriseSub(u *User, sub string) (bool, *Error) {
	if u.Enterprise == nil {
		return true, nil
	}
	switch sub {
	case "organization":
		u.Enterprise.Organization = ""
	case "department":
		u.Enterprise.Department = ""
	default:
		return true, NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported enterprise attribute %q", sub))
	}
	return true, nil
}

func removeNameSub(u *User, sub string) (bool, *Error) {
	if u.Name == nil {
		return true, nil
	}
	switch sub {
	case "formatted":
		u.Name.Formatted = ""
	case "givenname":
		u.Name.GivenName = ""
	case "familyname":
		u.Name.FamilyName = ""
	case "honorificprefix":
		u.Name.HonorificPrefix = ""
	default:
		return true, NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported name sub-attribute %q", sub))
	}
	return true, nil
}

func removeUserScalarAttr(u *User, norm string) *Error {
	switch norm {
	case "externalid":
		u.ExternalID = ""
	case "displayname":
		u.DisplayName = ""
	case "nickname":
		u.NickName = ""
	case "title":
		u.Title = ""
	case "preferredlanguage":
		u.PreferredLng = ""
	case "timezone":
		u.Timezone = ""
	case "emails":
		u.Emails = nil
	case "phonenumbers":
		u.PhoneNumbers = nil
	default:
		return NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported user attribute %q", norm))
	}
	return nil
}

func applyUserValuePath(u *User, kind, path string, raw json.RawMessage) *Error {
	attr, filterRaw, sub, err := parsePatchValuePath(path)
	if err != nil {
		return err
	}
	flt, err := ParseFilter(filterRaw)
	if err != nil {
		return NewError(http.StatusBadRequest, "invalidPath", err.Detail)
	}
	switch strings.ToLower(attr) {
	case "emails":
		next, pErr := patchMultiSlice(u.Emails, kind, flt, sub, raw)
		if pErr != nil {
			return pErr
		}
		u.Emails = next
		return nil
	case "phonenumbers":
		next, pErr := patchMultiSlice(u.PhoneNumbers, kind, flt, sub, raw)
		if pErr != nil {
			return pErr
		}
		u.PhoneNumbers = next
		return nil
	default:
		return NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported valuePath attribute %q", attr))
	}
}

func patchMultiSlice(items []MultiValued, kind string, flt Filter, sub string, raw json.RawMessage) ([]MultiValued, *Error) {
	matched := false
	out := make([]MultiValued, 0, len(items))
	for idx := range items {
		m := map[string]any{
			"value":   items[idx].Value,
			"type":    items[idx].Type,
			"display": items[idx].Display,
			"primary": items[idx].Primary,
		}
		ok, fErr := flt.Match(m)
		if fErr != nil {
			return nil, fErr
		}
		if !ok {
			out = append(out, items[idx])
			continue
		}
		matched = true
		if kind == "remove" {
			continue
		}
		updated, uErr := updateMultiItem(items[idx], sub, raw)
		if uErr != nil {
			return nil, uErr
		}
		if updated.Primary {
			clearPrimary(out)
		}
		out = append(out, updated)
	}
	if !matched {
		return nil, NewError(http.StatusBadRequest, "noTarget", "valuePath filter matched no entries")
	}
	return out, nil
}

func updateMultiItem(item MultiValued, sub string, raw json.RawMessage) (MultiValued, *Error) {
	if sub == "" {
		var rep MultiValued
		if err := json.Unmarshal(raw, &rep); err != nil {
			return item, NewError(http.StatusBadRequest, "invalidValue", "expected complex object for valuePath replacement")
		}
		return rep, nil
	}
	switch strings.ToLower(sub) {
	case "value":
		return item, setStringField(&item.Value, raw, "value")
	case "type":
		return item, setStringField(&item.Type, raw, "type")
	case "display":
		return item, setStringField(&item.Display, raw, "display")
	case "primary":
		return item, setBoolField(&item.Primary, raw, "primary")
	default:
		return item, NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported sub-attribute %q", sub))
	}
}

func applyGroupPatchOp(g *Group, op PatchOperation) *Error {
	kind, err := normalizePatchOp(op.Op)
	if err != nil {
		return err
	}
	path := strings.TrimSpace(op.Path)
	if kind == "remove" && path == "" {
		return NewError(http.StatusBadRequest, "noTarget", "remove operation requires a path")
	}
	if path != "" && isReadOnlyPath(path) {
		return NewError(http.StatusBadRequest, "mutability", fmt.Sprintf("attribute %q is readOnly", path))
	}
	if path == "" {
		return applyGroupPathless(g, kind, op.Value)
	}
	if strings.Contains(path, "[") {
		return applyGroupValuePath(g, kind, path)
	}
	return applyGroupDirectAttr(g, kind, strings.ToLower(path), op.Value)
}

func applyGroupPathless(g *Group, kind string, raw json.RawMessage) *Error {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return NewError(http.StatusBadRequest, "invalidValue", "pathless PATCH value must be a JSON object")
	}
	for k, v := range body {
		if isReadOnlyPath(k) {
			return NewError(http.StatusBadRequest, "mutability", fmt.Sprintf("attribute %q is readOnly", k))
		}
		if strings.EqualFold(k, "schemas") {
			continue
		}
		if err := applyGroupDirectAttr(g, kind, strings.ToLower(k), v); err != nil {
			return err
		}
	}
	return nil
}

func applyGroupDirectAttr(g *Group, kind, norm string, raw json.RawMessage) *Error {
	switch norm {
	case "displayname":
		if kind == "remove" {
			return NewError(http.StatusBadRequest, "mutability", "displayName is required and cannot be removed")
		}
		return setStringField(&g.DisplayName, raw, "displayName")
	case "externalid":
		if kind == "remove" {
			g.ExternalID = ""
			return nil
		}
		return setStringField(&g.ExternalID, raw, "externalId")
	case "members":
		return applyGroupMembers(g, kind, raw)
	default:
		return NewError(http.StatusBadRequest, "invalidPath", fmt.Sprintf("unsupported group attribute %q", norm))
	}
}

func applyGroupMembers(g *Group, kind string, raw json.RawMessage) *Error {
	if kind == "remove" {
		if len(strings.TrimSpace(string(raw))) == 0 {
			g.Members = []Member{}
			return nil
		}
		rem, err := decodeMembers(raw)
		if err != nil {
			return err
		}
		g.Members = removeMembers(g.Members, rem)
		return nil
	}
	items, err := decodeMembers(raw)
	if err != nil {
		return err
	}
	if kind == "replace" {
		g.Members = dedupMembers(items)
		return nil
	}
	g.Members = dedupMembers(append(g.Members, items...))
	return nil
}

func applyGroupValuePath(g *Group, kind, path string) *Error {
	attr, filterRaw, _, err := parsePatchValuePath(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(attr, "members") || kind != "remove" {
		return NewError(http.StatusBadRequest, "invalidPath", "only members[filter] remove is supported")
	}
	flt, err := ParseFilter(filterRaw)
	if err != nil {
		return NewError(http.StatusBadRequest, "invalidPath", err.Detail)
	}
	matched := false
	next := make([]Member, 0, len(g.Members))
	for idx := range g.Members {
		m := map[string]any{"value": g.Members[idx].Value, "display": g.Members[idx].Display}
		ok, fErr := flt.Match(m)
		if fErr != nil {
			return fErr
		}
		if ok {
			matched = true
			continue
		}
		next = append(next, g.Members[idx])
	}
	if !matched {
		return NewError(http.StatusBadRequest, "noTarget", "members filter matched no entries")
	}
	g.Members = next
	return nil
}

func parsePatchValuePath(path string) (attr, filterRaw, sub string, err *Error) {
	open := strings.IndexByte(path, '[')
	closeIdx := strings.LastIndexByte(path, ']')
	if open <= 0 || closeIdx <= open {
		return "", "", "", NewError(http.StatusBadRequest, "invalidPath", "malformed valuePath filter")
	}
	attr = strings.TrimSpace(path[:open])
	filterRaw = strings.TrimSpace(path[open+1 : closeIdx])
	rest := strings.TrimSpace(path[closeIdx+1:])
	if rest != "" {
		if !strings.HasPrefix(rest, ".") {
			return "", "", "", NewError(http.StatusBadRequest, "invalidPath", "malformed sub-attribute after valuePath")
		}
		sub = strings.TrimSpace(rest[1:])
	}
	return attr, filterRaw, sub, nil
}

func setStringField(dst *string, raw json.RawMessage, field string) *Error {
	var val string
	if err := json.Unmarshal(raw, &val); err != nil {
		return NewError(http.StatusBadRequest, "invalidValue", fmt.Sprintf("%s must be a string", field))
	}
	*dst = val
	return nil
}

func setBoolField(dst *bool, raw json.RawMessage, field string) *Error {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		*dst = b
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		parsed, pErr := parseBoolString(s)
		if pErr == nil {
			*dst = parsed
			return nil
		}
	}
	return NewError(http.StatusBadRequest, "invalidValue", fmt.Sprintf("%s must be a boolean", field))
}

func replaceMultiField(dst *[]MultiValued, raw json.RawMessage) *Error {
	items, err := decodeMultiValued(raw)
	if err != nil {
		return err
	}
	*dst = items
	return nil
}

func decodeMultiValued(raw json.RawMessage) ([]MultiValued, *Error) {
	var list []MultiValued
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var single MultiValued
	if err := json.Unmarshal(raw, &single); err == nil {
		return []MultiValued{single}, nil
	}
	return nil, NewError(http.StatusBadRequest, "invalidValue", "expected object or array for multi-valued attribute")
}

func decodeMembers(raw json.RawMessage) ([]Member, *Error) {
	var list []Member
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var single Member
	if err := json.Unmarshal(raw, &single); err == nil {
		return []Member{single}, nil
	}
	return nil, NewError(http.StatusBadRequest, "invalidValue", "members must be an array or object")
}

func removeMembers(cur, rem []Member) []Member {
	drop := make(map[string]bool, len(rem))
	for idx := range rem {
		drop[strings.ToLower(strings.TrimSpace(rem[idx].Value))] = true
	}
	out := make([]Member, 0, len(cur))
	for idx := range cur {
		if !drop[strings.ToLower(strings.TrimSpace(cur[idx].Value))] {
			out = append(out, cur[idx])
		}
	}
	return out
}

func dedupMembers(items []Member) []Member {
	seen := make(map[string]bool, len(items))
	out := make([]Member, 0, len(items))
	for idx := range items {
		key := strings.ToLower(strings.TrimSpace(items[idx].Value))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, items[idx])
	}
	return out
}

func cloneUser(u User) User {
	cp := u
	cp.Schemas = append([]string(nil), u.Schemas...)
	cp.Emails = append([]MultiValued(nil), u.Emails...)
	cp.PhoneNumbers = append([]MultiValued(nil), u.PhoneNumbers...)
	if u.Name != nil {
		nm := *u.Name
		cp.Name = &nm
	}
	if u.Enterprise != nil {
		ent := *u.Enterprise
		cp.Enterprise = &ent
	}
	if u.Meta != nil {
		meta := *u.Meta
		cp.Meta = &meta
	}
	return cp
}

func cloneGroup(g Group) Group {
	cp := g
	cp.Schemas = append([]string(nil), g.Schemas...)
	cp.Members = append([]Member(nil), g.Members...)
	if g.Meta != nil {
		meta := *g.Meta
		cp.Meta = &meta
	}
	return cp
}

func containsCI(items []string, target string) bool {
	for idx := range items {
		if strings.EqualFold(items[idx], target) {
			return true
		}
	}
	return false
}

func ensureUserSchemas(u *User) {
	if !containsCI(u.Schemas, SchemaUser) {
		u.Schemas = append([]string{SchemaUser}, u.Schemas...)
	}
	if u.Enterprise != nil && !containsCI(u.Schemas, SchemaEnterpriseUser) {
		u.Schemas = append(u.Schemas, SchemaEnterpriseUser)
	}
}
