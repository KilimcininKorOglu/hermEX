package scim

import (
	"net/http"
	"strings"
)

func (h *Handler) handleListGroups(w http.ResponseWriter, r *http.Request) {
	req, err := queryFromURL(r)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	groups, bErr := h.backend.ListGroups(r.Context(), authFromRequest(r), h.baseURL(r))
	if bErr != nil {
		writeBackendError(w, bErr)
		return
	}
	items := make([]any, 0, len(groups))
	for idx := range groups {
		items = append(items, groups[idx])
	}
	h.writeFilteredList(w, items, req)
}

func (h *Handler) handleSearchGroups(w http.ResponseWriter, r *http.Request) {
	req, err := decodeSearchRequest(r)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	groups, bErr := h.backend.ListGroups(r.Context(), authFromRequest(r), h.baseURL(r))
	if bErr != nil {
		writeBackendError(w, bErr)
		return
	}
	items := make([]any, 0, len(groups))
	for idx := range groups {
		items = append(items, groups[idx])
	}
	h.writeFilteredList(w, items, req)
}

func (h *Handler) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, ver, err := h.backend.GetGroup(r.Context(), authFromRequest(r), id, h.baseURL(r))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	w.Header().Set("ETag", WeakETag(ver))
	if checkIfNoneMatch(r, ver) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeProjectedSingle(w, r, http.StatusOK, g)
}

func (h *Handler) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var in Group
	if err := decodeJSONBody(r, &in); err != nil {
		writeError(w, err)
		return
	}
	if len(in.Schemas) > 0 && !containsCI(in.Schemas, SchemaGroup) {
		writeError(w, NewError(http.StatusBadRequest, "invalidSyntax", "schemas must include core Group URN"))
		return
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		writeError(w, NewError(http.StatusBadRequest, "invalidValue", "displayName is required"))
		return
	}
	created, ver, err := h.backend.CreateGroup(r.Context(), authFromRequest(r), in, h.baseURL(r))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	w.Header().Set("ETag", WeakETag(ver))
	if created.Meta != nil && created.Meta.Location != "" {
		w.Header().Set("Location", created.Meta.Location)
	}
	writeProjectedSingle(w, r, http.StatusCreated, created)
}

func (h *Handler) handleReplaceGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	base := h.baseURL(r)
	cur, ver, err := h.backend.GetGroup(r.Context(), auth, id, base)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if pErr := checkIfMatch(r, ver); pErr != nil {
		writeError(w, pErr)
		return
	}
	var in Group
	if dErr := decodeJSONBody(r, &in); dErr != nil {
		writeError(w, dErr)
		return
	}
	if in.ID != "" && !strings.EqualFold(in.ID, cur.ID) {
		writeError(w, NewError(http.StatusBadRequest, "mutability", "attribute 'id' is readOnly"))
		return
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		in.DisplayName = cur.DisplayName
	}
	in.ID = cur.ID
	updated, nextVer, uErr := h.backend.UpdateGroup(r.Context(), auth, id, in, base)
	if uErr != nil {
		writeBackendError(w, uErr)
		return
	}
	w.Header().Set("ETag", WeakETag(nextVer))
	writeProjectedSingle(w, r, http.StatusOK, updated)
}

func (h *Handler) handlePatchGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	base := h.baseURL(r)
	cur, ver, err := h.backend.GetGroup(r.Context(), auth, id, base)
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
	next, pErr := ApplyGroupPatch(cur, req)
	if pErr != nil {
		writeError(w, pErr)
		return
	}
	updated, nextVer, uErr := h.backend.UpdateGroup(r.Context(), auth, id, next, base)
	if uErr != nil {
		writeBackendError(w, uErr)
		return
	}
	w.Header().Set("ETag", WeakETag(nextVer))
	writeProjectedSingle(w, r, http.StatusOK, updated)
}

func (h *Handler) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := authFromRequest(r)
	_, ver, err := h.backend.GetGroup(r.Context(), auth, id, h.baseURL(r))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if pErr := checkIfMatch(r, ver); pErr != nil {
		writeError(w, pErr)
		return
	}
	if dErr := h.backend.DeleteGroup(r.Context(), auth, id); dErr != nil {
		writeBackendError(w, dErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
