package scim

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// AuthContext carries the resolved caller identity and tenant scope for one SCIM request.
type AuthContext struct {
	TokenID           int64
	TokenName         string
	ScopeType         string
	ScopeID           int64
	AllDomains        bool
	AllowedDomainIDs  map[int64]bool
	DefaultDomainID   int64
	DefaultDomainName string
	DeleteMode        string
	RemoteIP          string
}

// Backend adapts hermEX directory, store, session, and audit services to SCIM 2.0.
type Backend interface {
	Authenticate(ctx context.Context, rawToken string) (AuthContext, bool, error)
	ListUsers(ctx context.Context, auth AuthContext, baseURL string) ([]User, error)
	GetUser(ctx context.Context, auth AuthContext, id, baseURL string) (User, uint64, error)
	CreateUser(ctx context.Context, auth AuthContext, u User, baseURL string) (User, uint64, error)
	UpdateUser(ctx context.Context, auth AuthContext, id string, u User, baseURL string) (User, uint64, error)
	DeleteUser(ctx context.Context, auth AuthContext, id string) error
	ListGroups(ctx context.Context, auth AuthContext, baseURL string) ([]Group, error)
	GetGroup(ctx context.Context, auth AuthContext, id, baseURL string) (Group, uint64, error)
	CreateGroup(ctx context.Context, auth AuthContext, g Group, baseURL string) (Group, uint64, error)
	UpdateGroup(ctx context.Context, auth AuthContext, id string, g Group, baseURL string) (Group, uint64, error)
	DeleteGroup(ctx context.Context, auth AuthContext, id string) error
}

// ClientAddrFunc extracts the peer IP address from an HTTP request.
type ClientAddrFunc func(*http.Request) string

// Handler serves SCIM 2.0 endpoints under a configured path prefix (e.g. /scim/v2).
type Handler struct {
	backend    Backend
	prefix     string
	clientAddr ClientAddrFunc
	mux        *http.ServeMux
}

// NewHandler constructs an HTTP handler implementing RFC 7643 and RFC 7644 endpoints.
func NewHandler(backend Backend, prefix string, clientAddr ClientAddrFunc) *Handler {
	p := strings.TrimRight(prefix, "/")
	if p == "" {
		p = "/scim/v2"
	}
	if clientAddr == nil {
		clientAddr = func(r *http.Request) string { return r.RemoteAddr }
	}
	h := &Handler{
		backend:    backend,
		prefix:     p,
		clientAddr: clientAddr,
		mux:        http.NewServeMux(),
	}
	h.registerRoutes()
	return h
}

func (h *Handler) registerRoutes() {
	p := h.prefix
	h.mux.HandleFunc("GET "+p+"/ServiceProviderConfig", h.handleSPC)
	h.mux.HandleFunc("GET "+p+"/ResourceTypes", h.handleResourceTypes)
	h.mux.HandleFunc("GET "+p+"/ResourceTypes/{id}", h.handleResourceTypeByID)
	h.mux.HandleFunc("GET "+p+"/Schemas", h.handleSchemas)
	h.mux.HandleFunc("GET "+p+"/Schemas/{id}", h.handleSchemaByID)
	h.mux.HandleFunc("GET "+p+"/Me", h.handleMe)
	h.mux.HandleFunc("POST "+p+"/.search", h.handleRootSearch)

	h.mux.HandleFunc("GET "+p+"/Users", h.handleListUsers)
	h.mux.HandleFunc("POST "+p+"/Users", h.handleCreateUser)
	h.mux.HandleFunc("POST "+p+"/Users/.search", h.handleSearchUsers)
	h.mux.HandleFunc("GET "+p+"/Users/{id}", h.handleGetUser)
	h.mux.HandleFunc("PUT "+p+"/Users/{id}", h.handleReplaceUser)
	h.mux.HandleFunc("PATCH "+p+"/Users/{id}", h.handlePatchUser)
	h.mux.HandleFunc("DELETE "+p+"/Users/{id}", h.handleDeleteUser)

	h.mux.HandleFunc("GET "+p+"/Groups", h.handleListGroups)
	h.mux.HandleFunc("POST "+p+"/Groups", h.handleCreateGroup)
	h.mux.HandleFunc("POST "+p+"/Groups/.search", h.handleSearchGroups)
	h.mux.HandleFunc("GET "+p+"/Groups/{id}", h.handleGetGroup)
	h.mux.HandleFunc("PUT "+p+"/Groups/{id}", h.handleReplaceGroup)
	h.mux.HandleFunc("PATCH "+p+"/Groups/{id}", h.handlePatchGroup)
	h.mux.HandleFunc("DELETE "+p+"/Groups/{id}", h.handleDeleteGroup)
}

type authCtxKey struct{}

// ServeHTTP authenticates the Bearer token and dispatches to the matched SCIM endpoint.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.backend == nil {
		writeError(w, NewError(http.StatusNotImplemented, "", "SCIM provisioning is unavailable"))
		return
	}
	tok, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermex-scim"`)
		writeError(w, NewError(http.StatusUnauthorized, "", "missing bearer token"))
		return
	}
	auth, valid, err := h.backend.Authenticate(r.Context(), tok)
	if err != nil {
		writeError(w, NewError(http.StatusInternalServerError, "", "authentication failed"))
		return
	}
	if !valid {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermex-scim", error="invalid_token"`)
		writeError(w, NewError(http.StatusUnauthorized, "", "invalid or expired bearer token"))
		return
	}
	auth.RemoteIP = h.clientAddr(r)
	req := r.WithContext(context.WithValue(r.Context(), authCtxKey{}, auth))
	h.mux.ServeHTTP(w, req)
}

func authFromRequest(r *http.Request) AuthContext {
	auth, ok := r.Context().Value(authCtxKey{}).(AuthContext)
	if !ok {
		return AuthContext{}
	}
	return auth
}

func extractBearerToken(hdr string) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(hdr), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

func (h *Handler) baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return h.prefix
	}
	return scheme + "://" + host + h.prefix
}

func (h *Handler) handleSPC(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, ServiceProviderConfig(h.baseURL(r)))
}

func (h *Handler) handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.URL.Query().Get("filter")) != "" {
		writeError(w, NewError(http.StatusForbidden, "", "filtering on ResourceTypes is forbidden"))
		return
	}
	types := ResourceTypes(h.baseURL(r))
	items := make([]any, 0, len(types))
	for idx := range types {
		items = append(items, types[idx])
	}
	writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(items),
		StartIndex:   1,
		ItemsPerPage: len(items),
		Resources:    items,
	})
}

func (h *Handler) handleResourceTypeByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	types := ResourceTypes(h.baseURL(r))
	for idx := range types {
		name, ok := types[idx]["id"].(string)
		if ok && strings.EqualFold(name, id) {
			writeJSON(w, http.StatusOK, types[idx])
			return
		}
	}
	writeError(w, NewError(http.StatusNotFound, "", "resource type not found"))
}

func (h *Handler) handleSchemas(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.URL.Query().Get("filter")) != "" {
		writeError(w, NewError(http.StatusForbidden, "", "filtering on Schemas is forbidden"))
		return
	}
	defs := Schemas(h.baseURL(r))
	items := make([]any, 0, len(defs))
	for idx := range defs {
		items = append(items, defs[idx])
	}
	writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(items),
		StartIndex:   1,
		ItemsPerPage: len(items),
		Resources:    items,
	})
}

func (h *Handler) handleSchemaByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	defs := Schemas(h.baseURL(r))
	for idx := range defs {
		schemaID, ok := defs[idx]["id"].(string)
		if ok && strings.EqualFold(schemaID, id) {
			writeJSON(w, http.StatusOK, defs[idx])
			return
		}
	}
	writeError(w, NewError(http.StatusNotFound, "", "schema not found"))
}

func (h *Handler) handleMe(w http.ResponseWriter, _ *http.Request) {
	writeError(w, NewError(http.StatusNotImplemented, "", "/Me alias is not supported for service bearer tokens"))
}

func (h *Handler) handleRootSearch(w http.ResponseWriter, r *http.Request) {
	req, err := decodeSearchRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	auth := authFromRequest(r)
	base := h.baseURL(r)
	users, uErr := h.backend.ListUsers(r.Context(), auth, base)
	if uErr != nil {
		writeBackendError(w, uErr)
		return
	}
	groups, gErr := h.backend.ListGroups(r.Context(), auth, base)
	if gErr != nil {
		writeBackendError(w, gErr)
		return
	}
	all := make([]any, 0, len(users)+len(groups))
	for idx := range users {
		all = append(all, users[idx])
	}
	for idx := range groups {
		all = append(all, groups[idx])
	}
	h.writeFilteredList(w, all, req)
}

func decodeJSONBody(r *http.Request, dst any) *Error {
	limited := io.LimitReader(r.Body, MaxRequestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return NewError(http.StatusBadRequest, "invalidSyntax", "failed to read request body")
	}
	if len(raw) > MaxRequestBytes {
		return NewError(http.StatusRequestEntityTooLarge, "", "request payload exceeds maximum size")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return NewError(http.StatusBadRequest, "invalidSyntax", "request body is required")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return NewError(http.StatusBadRequest, "invalidSyntax", "invalid SCIM JSON payload")
	}
	return nil
}

func queryFromURL(r *http.Request) (SearchRequest, *Error) {
	q := r.URL.Query()
	req := SearchRequest{
		Filter:             q.Get("filter"),
		SortBy:             q.Get("sortBy"),
		SortOrder:          q.Get("sortOrder"),
		Attributes:         splitCSVParam(q.Get("attributes")),
		ExcludedAttributes: splitCSVParam(q.Get("excludedAttributes")),
	}
	if raw := strings.TrimSpace(q.Get("startIndex")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return SearchRequest{}, NewError(http.StatusBadRequest, "invalidValue", "startIndex must be an integer")
		}
		req.StartIndex = n
	}
	if raw := strings.TrimSpace(q.Get("count")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return SearchRequest{}, NewError(http.StatusBadRequest, "invalidValue", "count must be an integer")
		}
		req.Count = &n
	}
	return req, nil
}

func decodeSearchRequest(r *http.Request) (SearchRequest, *Error) {
	var req SearchRequest
	if err := decodeJSONBody(r, &req); err != nil {
		return SearchRequest{}, err
	}
	if len(req.Schemas) > 0 && !containsCI(req.Schemas, SchemaSearchRequest) {
		return SearchRequest{}, NewError(http.StatusBadRequest, "invalidSyntax", "invalid SearchRequest schema URI")
	}
	return req, nil
}

func (h *Handler) writeFilteredList(w http.ResponseWriter, items []any, req SearchRequest) {
	flt, err := ParseFilter(req.Filter)
	if err != nil {
		writeError(w, err)
		return
	}
	matched, err := filterResources(items, flt)
	if err != nil {
		writeError(w, err)
		return
	}
	sortResources(matched, req.SortBy, req.SortOrder)
	page, startIdx := paginateResources(matched, req.StartIndex, req.Count)
	projected, err := projectPage(page, req.Attributes, req.ExcludedAttributes)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(matched),
		StartIndex:   startIdx,
		ItemsPerPage: len(projected),
		Resources:    projected,
	})
}

type mappedResource struct {
	orig any
	doc  map[string]any
}

func filterResources(items []any, flt Filter) ([]mappedResource, *Error) {
	out := make([]mappedResource, 0, len(items))
	for idx := range items {
		doc, err := resourceToMap(items[idx])
		if err != nil {
			return nil, NewError(http.StatusInternalServerError, "", "failed to encode resource")
		}
		if flt != nil {
			ok, fErr := flt.Match(doc)
			if fErr != nil {
				return nil, fErr
			}
			if !ok {
				continue
			}
		}
		out = append(out, mappedResource{orig: items[idx], doc: doc})
	}
	return out, nil
}

func sortResources(items []mappedResource, sortBy, sortOrder string) {
	attr := strings.TrimSpace(sortBy)
	if attr == "" {
		return
	}
	desc := strings.EqualFold(strings.TrimSpace(sortOrder), "descending")
	slices.SortStableFunc(items, func(a, b mappedResource) int {
		va, okA := resolveAttrValue(a.doc, attr)
		vb, okB := resolveAttrValue(b.doc, attr)
		sa, sb := "", ""
		if okA && va != nil {
			sa = strings.ToLower(strings.TrimSpace(stringifySortVal(va)))
		}
		if okB && vb != nil {
			sb = strings.ToLower(strings.TrimSpace(stringifySortVal(vb)))
		}
		c := cmp.Compare(sa, sb)
		if desc {
			return -c
		}
		return c
	})
}

func stringifySortVal(v any) string {
	s, ok := v.(string)
	if ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func paginateResources(items []mappedResource, startIndex int, count *int) ([]mappedResource, int) {
	if startIndex < 1 {
		startIndex = 1
	}
	limit := DefaultResults
	if count != nil {
		limit = *count
	}
	if limit < 0 {
		limit = 0
	}
	if limit > MaxResults {
		limit = MaxResults
	}
	offset := startIndex - 1
	if offset >= len(items) || limit == 0 {
		return nil, startIndex
	}
	end := min(offset+limit, len(items))
	return items[offset:end], startIndex
}

func projectPage(items []mappedResource, attrs, excluded []string) ([]any, *Error) {
	out := make([]any, 0, len(items))
	for idx := range items {
		proj, err := ProjectResource(items[idx].orig, attrs, excluded)
		if err != nil {
			return nil, NewError(http.StatusInternalServerError, "", "failed to project resource")
		}
		out = append(out, proj)
	}
	return out, nil
}

func checkIfMatch(r *http.Request, currentVersion uint64) *Error {
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch == "" || ifMatch == "*" {
		return nil
	}
	etag := WeakETag(currentVersion)
	if !etagMatchesHeader(ifMatch, etag) {
		return NewError(http.StatusPreconditionFailed, "", "ETag precondition failed")
	}
	return nil
}

func checkIfNoneMatch(r *http.Request, currentVersion uint64) bool {
	inm := strings.TrimSpace(r.Header.Get("If-None-Match"))
	if inm == "" {
		return false
	}
	if inm == "*" {
		return true
	}
	return etagMatchesHeader(inm, WeakETag(currentVersion))
}

func etagMatchesHeader(hdr, current string) bool {
	parts := strings.Split(hdr, ",")
	curNorm := strings.TrimPrefix(strings.TrimSpace(current), "W/")
	for idx := range parts {
		p := strings.TrimPrefix(strings.TrimSpace(parts[idx]), "W/")
		if p == curNorm {
			return true
		}
	}
	return false
}

func writeBackendError(w http.ResponseWriter, err error) {
	if se, ok := errors.AsType[*Error](err); ok {
		writeError(w, se)
		return
	}
	writeError(w, NewError(http.StatusInternalServerError, "", "internal server error"))
}

// DeriveGroupAddress maps a SCIM Group displayName to a local distribution list address.
// Email-shaped names are kept lowercased; plain names become an ASCII slug at defaultDomain.
func DeriveGroupAddress(displayName, defaultDomain string) (string, *Error) {
	name := strings.TrimSpace(displayName)
	if name == "" {
		return "", NewError(http.StatusBadRequest, "invalidValue", "group displayName is required")
	}
	if strings.Contains(name, "@") {
		return strings.ToLower(name), nil
	}
	dom := strings.ToLower(strings.TrimSpace(defaultDomain))
	if dom == "" {
		return "", NewError(http.StatusBadRequest, "invalidValue", "displayName must be an email address when no default domain is configured")
	}
	slug := slugifyGroupName(name)
	if slug == "" {
		return "", NewError(http.StatusBadRequest, "invalidValue", "group displayName contains no usable address characters")
	}
	return slug + "@" + dom, nil
}

func slugifyGroupName(name string) string {
	buf := make([]rune, 0, len(name))
	prevDash := false
	for _, r := range strings.ToLower(name) {
		buf, prevDash = appendSlugRune(buf, transliterateRune(r), prevDash)
	}
	return strings.Trim(string(buf), "-._")
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func appendSlugRune(buf []rune, mapped rune, prevDash bool) ([]rune, bool) {
	if isASCIIAlnum(mapped) {
		return append(buf, mapped), false
	}
	if len(buf) == 0 || prevDash {
		return buf, prevDash
	}
	if mapped == '.' || mapped == '_' {
		return append(buf, mapped), true
	}
	return append(buf, '-'), true
}

func transliterateRune(r rune) rune {
	switch r {
	case 'ı', 'İ':
		return 'i'
	case 'ş', 'Ş':
		return 's'
	case 'ğ', 'Ğ':
		return 'g'
	case 'ç', 'Ç':
		return 'c'
	case 'ö', 'Ö':
		return 'o'
	case 'ü', 'Ü':
		return 'u'
	default:
		return r
	}
}
