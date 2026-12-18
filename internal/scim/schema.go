// Package scim implements a SCIM 2.0 provisioning server per RFC 7643 and RFC 7644.
package scim

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const (
	// ContentType is the RFC 7644 media type for SCIM JSON payloads.
	ContentType = "application/scim+json; charset=utf-8"

	SchemaUser           = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaEnterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	SchemaGroup          = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaListResponse   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaSearchRequest  = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	SchemaPatchOp        = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError          = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaSPC            = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaResourceType   = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	SchemaSchema         = "urn:ietf:params:scim:schemas:core:2.0:Schema"

	// MaxResults caps page size returned by SCIM list and search queries.
	MaxResults = 200
	// DefaultResults is the default page size when count is omitted.
	DefaultResults = 100
	// MaxRequestBytes bounds incoming SCIM JSON request bodies.
	MaxRequestBytes = 2 << 20
)

// Meta describes RFC 7643 §3.1 common resource metadata.
type Meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
	Version      string `json:"version,omitempty"`
}

// Name holds RFC 7643 §4.1.1 complex user name sub-attributes.
type Name struct {
	Formatted       string `json:"formatted,omitempty"`
	FamilyName      string `json:"familyName,omitempty"`
	GivenName       string `json:"givenName,omitempty"`
	HonorificPrefix string `json:"honorificPrefix,omitempty"`
}

// MultiValued describes an RFC 7643 §2.4 multi-valued string entry.
type MultiValued struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// EnterpriseUser holds RFC 7643 §4.3 extension attributes mapped by hermEX.
type EnterpriseUser struct {
	Organization string `json:"organization,omitempty"`
	Department   string `json:"department,omitempty"`
}

// User represents an RFC 7643 §4.1 User resource with optional EnterpriseUser extension.
type User struct {
	Schemas      []string        `json:"schemas"`
	ID           string          `json:"id"`
	ExternalID   string          `json:"externalId,omitempty"`
	UserName     string          `json:"userName"`
	Name         *Name           `json:"name,omitempty"`
	DisplayName  string          `json:"displayName,omitempty"`
	NickName     string          `json:"nickName,omitempty"`
	Title        string          `json:"title,omitempty"`
	PreferredLng string          `json:"preferredLanguage,omitempty"`
	Timezone     string          `json:"timezone,omitempty"`
	Active       bool            `json:"active"`
	Password     string          `json:"password,omitempty"`
	Emails       []MultiValued   `json:"emails,omitempty"`
	PhoneNumbers []MultiValued   `json:"phoneNumbers,omitempty"`
	Enterprise   *EnterpriseUser `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitempty"`
	Meta         *Meta           `json:"meta,omitempty"`
}

// Member represents a Group member reference per RFC 7643 §4.2.
type Member struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
}

// Group represents an RFC 7643 §4.2 Group resource mapped to a distribution list.
type Group struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Members     []Member `json:"members"`
	Meta        *Meta    `json:"meta,omitempty"`
}

// ListResponse is the RFC 7644 §3.4.2 paginated list wrapper.
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// SearchRequest is the RFC 7644 §3.4.3 POST /.search body.
type SearchRequest struct {
	Schemas            []string `json:"schemas"`
	Attributes         []string `json:"attributes"`
	ExcludedAttributes []string `json:"excludedAttributes"`
	Filter             string   `json:"filter"`
	SortBy             string   `json:"sortBy"`
	SortOrder          string   `json:"sortOrder"`
	StartIndex         int      `json:"startIndex"`
	Count              *int     `json:"count"`
}

// PatchRequest is the RFC 7644 §3.5.2 PATCH request body.
type PatchRequest struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}

// PatchOperation is one atomic add, remove, or replace step in a PatchRequest.
type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// Error is the RFC 7644 §3.12 protocol error payload and Go error type.
type Error struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	SCIMType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
	Code     int      `json:"-"`
}

func (e *Error) Error() string {
	if e.SCIMType != "" {
		return fmt.Sprintf("scim %d (%s): %s", e.Code, e.SCIMType, e.Detail)
	}
	return fmt.Sprintf("scim %d: %s", e.Code, e.Detail)
}

// NewError builds a SCIM protocol Error with RFC 7644 status string formatting.
func NewError(code int, scimType, detail string) *Error {
	return &Error{
		Schemas:  []string{SchemaError},
		Status:   strconv.Itoa(code),
		SCIMType: scimType,
		Detail:   detail,
		Code:     code,
	}
}

// WeakETag returns the RFC 7644 §3.14 weak ETag string for a resource version.
func WeakETag(version uint64) string {
	if version == 0 {
		version = 1
	}
	return fmt.Sprintf(`W/"%d"`, version)
}

// writeJSON encodes payload using application/scim+json.
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", ContentType)
	w.WriteHeader(status)
	if status == http.StatusNoContent || payload == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		return
	}
}

// writeError writes an RFC 7644 Error payload with matching HTTP status code.
func writeError(w http.ResponseWriter, err *Error) {
	if err == nil {
		err = NewError(http.StatusInternalServerError, "", "internal server error")
	}
	if err.Code == 0 {
		err.Code = http.StatusInternalServerError
	}
	if len(err.Schemas) == 0 {
		err.Schemas = []string{SchemaError}
	}
	if err.Status == "" {
		err.Status = strconv.Itoa(err.Code)
	}
	writeJSON(w, err.Code, err)
}

// ServiceProviderConfig builds the RFC 7643 §5 discovery document.
func ServiceProviderConfig(baseURL string) map[string]any {
	return map[string]any{
		"schemas":        []string{SchemaSPC},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": MaxResults},
		"changePassword": map[string]any{"supported": true},
		"sort":           map[string]any{"supported": true},
		"etag":           map[string]any{"supported": true},
		"authenticationSchemes": []map[string]any{
			{
				"type":        "oauthbearertoken",
				"name":        "OAuth Bearer Token",
				"description": "Authenticate using a SCIM Bearer token minted in hermEX Admin.",
				"specUri":     "https://datatracker.ietf.org/doc/html/rfc6750",
				"primary":     true,
			},
		},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     strings.TrimRight(baseURL, "/") + "/ServiceProviderConfig",
		},
	}
}

// ResourceTypes builds the RFC 7643 §6 User and Group resource type descriptors.
func ResourceTypes(baseURL string) []map[string]any {
	base := strings.TrimRight(baseURL, "/")
	return []map[string]any{
		{
			"schemas":     []string{SchemaResourceType},
			"id":          "User",
			"name":        "User",
			"endpoint":    "/Users",
			"description": "User Account",
			"schema":      SchemaUser,
			"schemaExtensions": []map[string]any{
				{"schema": SchemaEnterpriseUser, "required": false},
			},
			"meta": map[string]any{
				"location":     base + "/ResourceTypes/User",
				"resourceType": "ResourceType",
			},
		},
		{
			"schemas":     []string{SchemaResourceType},
			"id":          "Group",
			"name":        "Group",
			"endpoint":    "/Groups",
			"description": "Distribution List Group",
			"schema":      SchemaGroup,
			"meta": map[string]any{
				"location":     base + "/ResourceTypes/Group",
				"resourceType": "ResourceType",
			},
		},
	}
}

// Schemas builds the RFC 7643 §7 schema definitions for User, EnterpriseUser, and Group.
func Schemas(baseURL string) []map[string]any {
	base := strings.TrimRight(baseURL, "/")
	return []map[string]any{
		userSchemaDef(base),
		enterpriseUserSchemaDef(base),
		groupSchemaDef(base),
	}
}

func attrDef(name, typ, mutability, returned string, required, multi, caseExact bool, subs []map[string]any) map[string]any {
	m := map[string]any{
		"name":        name,
		"type":        typ,
		"multiValued": multi,
		"required":    required,
		"caseExact":   caseExact,
		"mutability":  mutability,
		"returned":    returned,
		"uniqueness":  "none",
	}
	if len(subs) > 0 {
		m["subAttributes"] = subs
	}
	return m
}

func userSchemaDef(base string) map[string]any {
	userNameAttr := attrDef("userName", "string", "readWrite", "default", true, false, false, nil)
	userNameAttr["uniqueness"] = "server"
	return map[string]any{
		"id":          SchemaUser,
		"name":        "User",
		"description": "User Account",
		"attributes": []map[string]any{
			userNameAttr,
			attrDef("name", "complex", "readWrite", "default", false, false, false, []map[string]any{
				attrDef("formatted", "string", "readWrite", "default", false, false, false, nil),
				attrDef("familyName", "string", "readWrite", "default", false, false, false, nil),
				attrDef("givenName", "string", "readWrite", "default", false, false, false, nil),
				attrDef("honorificPrefix", "string", "readWrite", "default", false, false, false, nil),
			}),
			attrDef("displayName", "string", "readWrite", "default", false, false, false, nil),
			attrDef("nickName", "string", "readWrite", "default", false, false, false, nil),
			attrDef("title", "string", "readWrite", "default", false, false, false, nil),
			attrDef("preferredLanguage", "string", "readWrite", "default", false, false, false, nil),
			attrDef("timezone", "string", "readWrite", "default", false, false, false, nil),
			attrDef("active", "boolean", "readWrite", "default", false, false, false, nil),
			attrDef("password", "string", "writeOnly", "never", false, false, true, nil),
			attrDef("emails", "complex", "readWrite", "default", false, true, false, multiValSubs()),
			attrDef("phoneNumbers", "complex", "readWrite", "default", false, true, false, multiValSubs()),
		},
		"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + SchemaUser},
	}
}

func multiValSubs() []map[string]any {
	return []map[string]any{
		attrDef("value", "string", "readWrite", "default", false, false, false, nil),
		attrDef("type", "string", "readWrite", "default", false, false, false, nil),
		attrDef("display", "string", "readWrite", "default", false, false, false, nil),
		attrDef("primary", "boolean", "readWrite", "default", false, false, false, nil),
	}
}

func enterpriseUserSchemaDef(base string) map[string]any {
	return map[string]any{
		"id":          SchemaEnterpriseUser,
		"name":        "EnterpriseUser",
		"description": "Enterprise User Extension",
		"attributes": []map[string]any{
			attrDef("organization", "string", "readWrite", "default", false, false, false, nil),
			attrDef("department", "string", "readWrite", "default", false, false, false, nil),
		},
		"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + SchemaEnterpriseUser},
	}
}

func groupSchemaDef(base string) map[string]any {
	return map[string]any{
		"id":          SchemaGroup,
		"name":        "Group",
		"description": "Distribution List Group",
		"attributes": []map[string]any{
			attrDef("displayName", "string", "readWrite", "default", true, false, false, nil),
			attrDef("members", "complex", "readWrite", "default", false, true, false, []map[string]any{
				attrDef("value", "string", "readWrite", "default", false, false, false, nil),
				attrDef("$ref", "reference", "readWrite", "default", false, false, false, nil),
				attrDef("display", "string", "readWrite", "default", false, false, false, nil),
			}),
		},
		"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + SchemaGroup},
	}
}

// resourceToMap converts a typed SCIM resource into a mutable JSON map without password.
func resourceToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	delete(out, "password")
	return out, nil
}

// ProjectResource applies RFC 7644 §3.9 attributes/excludedAttributes filters.
// schemas and id are always preserved.
func ProjectResource(v any, attrs, excluded []string) (any, error) {
	if len(attrs) == 0 && len(excluded) == 0 {
		return v, nil
	}
	m, err := resourceToMap(v)
	if err != nil {
		return nil, err
	}
	if len(attrs) > 0 {
		return projectInclude(m, attrs), nil
	}
	return projectExclude(m, excluded), nil
}

func projectInclude(m map[string]any, attrs []string) map[string]any {
	out := map[string]any{}
	if s, ok := m["schemas"]; ok {
		out["schemas"] = s
	}
	if id, ok := m["id"]; ok {
		out["id"] = id
	}
	for idx := range attrs {
		applyIncludeAttr(out, m, strings.TrimSpace(attrs[idx]))
	}
	return out
}

func applyIncludeAttr(out, src map[string]any, path string) {
	if path == "" {
		return
	}
	key, sub := splitAttrTop(path)
	actualKey, val, ok := findMapKeyCI(src, key)
	if !ok {
		return
	}
	if sub == "" {
		out[actualKey] = val
		return
	}
	subMap, isMap := val.(map[string]any)
	if !isMap {
		return
	}
	subKey, subVal, subOK := findMapKeyCI(subMap, sub)
	if !subOK {
		return
	}
	dst, exists := out[actualKey].(map[string]any)
	if !exists {
		dst = map[string]any{}
		out[actualKey] = dst
	}
	dst[subKey] = subVal
}

func projectExclude(m map[string]any, excluded []string) map[string]any {
	out := maps.Clone(m)
	for idx := range excluded {
		applyExcludeAttr(out, strings.TrimSpace(excluded[idx]))
	}
	return out
}

func applyExcludeAttr(out map[string]any, path string) {
	if path == "" {
		return
	}
	key, sub := splitAttrTop(path)
	lowerKey := strings.ToLower(key)
	if lowerKey == "schemas" || lowerKey == "id" {
		return
	}
	actualKey, val, ok := findMapKeyCI(out, key)
	if !ok {
		return
	}
	if sub == "" {
		delete(out, actualKey)
		return
	}
	subMap, isMap := val.(map[string]any)
	if !isMap {
		return
	}
	subKey, _, subOK := findMapKeyCI(subMap, sub)
	if subOK {
		delete(subMap, subKey)
	}
}

func splitCSVParam(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for idx := range parts {
		if trimmed := strings.TrimSpace(parts[idx]); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitAttrTop(path string) (top, sub string) {
	// Keep schema URN intact (urn:ietf:params:...:User:department or Extension URN).
	p := strings.TrimSpace(path)
	if strings.HasPrefix(strings.ToLower(p), "urn:") {
		if last := strings.LastIndexByte(p, ':'); last > 0 && !strings.Contains(p[last+1:], ".") {
			return p[:last], p[last+1:]
		}
		if idx := strings.LastIndex(p, ":User."); idx >= 0 {
			return p[:idx+5], p[idx+6:]
		}
		return p, ""
	}
	head, rest, found := strings.Cut(p, ".")
	if found {
		return head, rest
	}
	return head, ""
}

func findMapKeyCI(m map[string]any, target string) (string, any, bool) {
	if v, ok := m[target]; ok {
		return target, v, true
	}
	keys := slices.Sorted(maps.Keys(m))
	for idx := range keys {
		k := keys[idx]
		if strings.EqualFold(k, target) {
			return k, m[k], true
		}
	}
	return "", nil, false
}
