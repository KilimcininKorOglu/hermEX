package scim

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	req, err := queryFromURL(r)
	if err != nil {
		writeError(w, err)
		return
	}
	users, bErr := h.backend.ListUsers(r.Context(), authFromRequest(r), h.baseURL(r))
	if bErr != nil {
		writeBackendError(w, bErr)
		return
	}
	items := make([]any, 0, len(users))
	for idx := range users {
		items = append(items, users[idx])
	}
	h.writeFilteredList(w, items, req)
}

func (h *Handler) handleSearchUsers(w http.ResponseWriter, r *http.Request) {
	req, err := decodeSearchRequest(r)
	if err != nil {
		writeError(w, err)
		return
	}
	users, bErr := h.backend.ListUsers(r.Context(), authFromRequest(r), h.baseURL(r))
	if bErr != nil {
		writeBackendError(w, bErr)
		return
	}
	items := make([]any, 0, len(users))
	for idx := range users {
		items = append(items, users[idx])
	}
	h.writeFilteredList(w, items, req)
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u, ver, err := h.backend.GetUser(r.Context(), authFromRequest(r), id, h.baseURL(r))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	etag := WeakETag(ver)
	w.Header().Set("ETag", etag)
	if checkIfNoneMatch(r, ver) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeProjectedSingle(w, r, http.StatusOK, u)
}

func decodeUserWithActive(r *http.Request, defaultActive bool) (User, *Error) {
	var raw map[string]json.RawMessage
	if err := decodeJSONBody(r, &raw); err != nil {
		return User{}, err
	}
	activeRaw, hasActive, activeKey := popRawKeyCI(raw, "active")
	if hasActive {
		delete(raw, activeKey)
	}
	reencoded, mErr := json.Marshal(raw)
	if mErr != nil {
		return User{}, NewError(http.StatusBadRequest, "invalidSyntax", "invalid SCIM JSON payload")
	}
	var in User
	if uErr := json.Unmarshal(reencoded, &in); uErr != nil {
		return User{}, NewError(http.StatusBadRequest, "invalidSyntax", "invalid SCIM User payload")
	}
	if !hasActive {
		in.Active = defaultActive
		return in, nil
	}
	if err := setBoolField(&in.Active, activeRaw, "active"); err != nil {
		return User{}, err
	}
	return in, nil
}

func popRawKeyCI(raw map[string]json.RawMessage, target string) (json.RawMessage, bool, string) {
	for k, v := range raw {
		if strings.EqualFold(k, target) {
			return v, true, k
		}
	}
	return nil, false, ""
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	in, err := decodeUserWithActive(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(in.Schemas) > 0 && !containsCI(in.Schemas, SchemaUser) {
		writeError(w, NewError(http.StatusBadRequest, "invalidSyntax", "schemas must include core User URN"))
		return
	}
	if strings.TrimSpace(in.UserName) == "" {
		writeError(w, NewError(http.StatusBadRequest, "invalidValue", "userName is required"))
		return
	}
	created, ver, bErr := h.backend.CreateUser(r.Context(), authFromRequest(r), in, h.baseURL(r))
	if bErr != nil {
		writeBackendError(w, bErr)
		return
	}
	w.Header().Set("ETag", WeakETag(ver))
	if created.Meta != nil && created.Meta.Location != "" {
		w.Header().Set("Location", created.Meta.Location)
	}
	writeProjectedSingle(w, r, http.StatusCreated, created)
}

func (h *Handler) handleReplaceUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	base := h.baseURL(r)
	cur, ver, err := h.backend.GetUser(r.Context(), auth, id, base)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if pErr := checkIfMatch(r, ver); pErr != nil {
		writeError(w, pErr)
		return
	}
	in, dErr := decodeUserWithActive(r, cur.Active)
	if dErr != nil {
		writeError(w, dErr)
		return
	}
	if in.ID != "" && !strings.EqualFold(in.ID, cur.ID) {
		writeError(w, NewError(http.StatusBadRequest, "mutability", "attribute 'id' is readOnly"))
		return
	}
	if strings.TrimSpace(in.UserName) == "" {
		in.UserName = cur.UserName
	}
	in.ID = cur.ID
	updated, nextVer, uErr := h.backend.UpdateUser(r.Context(), auth, id, in, base)
	if uErr != nil {
		writeBackendError(w, uErr)
		return
	}
	w.Header().Set("ETag", WeakETag(nextVer))
	writeProjectedSingle(w, r, http.StatusOK, updated)
}

func (h *Handler) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	base := h.baseURL(r)
	cur, ver, err := h.backend.GetUser(r.Context(), auth, id, base)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if pErr := checkIfMatch(r, ver); pErr != nil {
		writeError(w, pErr)
		return
	}
	var req PatchRequest
	if dErr := decodeJSONBody(r, &req); dErr != nil {
		writeError(w, dErr)
		return
	}
	next, pErr := ApplyUserPatch(cur, req)
	if pErr != nil {
		writeError(w, pErr)
		return
	}
	updated, nextVer, uErr := h.backend.UpdateUser(r.Context(), auth, id, next, base)
	if uErr != nil {
		writeBackendError(w, uErr)
		return
	}
	w.Header().Set("ETag", WeakETag(nextVer))
	writeProjectedSingle(w, r, http.StatusOK, updated)
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	_, ver, err := h.backend.GetUser(r.Context(), auth, id, h.baseURL(r))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if pErr := checkIfMatch(r, ver); pErr != nil {
		writeError(w, pErr)
		return
	}
	if dErr := h.backend.DeleteUser(r.Context(), auth, id); dErr != nil {
		writeBackendError(w, dErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeProjectedSingle(w http.ResponseWriter, r *http.Request, status int, resource any) {
	q := r.URL.Query()
	attrs := splitCSVParam(q.Get("attributes"))
	excluded := splitCSVParam(q.Get("excludedAttributes"))
	proj, err := ProjectResource(resource, attrs, excluded)
	if err != nil {
		writeError(w, NewError(http.StatusInternalServerError, "", "failed to project resource"))
		return
	}
	writeJSON(w, status, proj)
}
