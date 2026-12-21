package webmailapi

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

const maxQuickStepActions = 20

var validQuickStepTypes = map[string]bool{
	oxcfg.QuickStepMove:       true,
	oxcfg.QuickStepCopy:       true,
	oxcfg.QuickStepMarkRead:   true,
	oxcfg.QuickStepMarkUnread: true,
	oxcfg.QuickStepFlag:       true,
	oxcfg.QuickStepClearFlag:  true,
	oxcfg.QuickStepCategorize: true,
	oxcfg.QuickStepDelete:     true,
	oxcfg.QuickStepArchive:    true,
	oxcfg.QuickStepReply:      true,
	oxcfg.QuickStepForward:    true,
}

func (s *Server) handleGetQuickSteps(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	steps, err := st.ListQuickSteps()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "quick steps unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"quick_steps": steps})
}

func (s *Server) handlePostQuickStep(w http.ResponseWriter, r *http.Request) {
	var in oxcfg.QuickStep
	if err := decodeJSON(r, &in); err != nil || !validQuickStepInput(in) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid quick step"})
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	if !quickStepFoldersExist(st, in.Actions) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target folder"})
		return
	}
	created, err := st.CreateQuickStep(in, func(slug string) (int64, bool) { return resolveFolder(st, slug) })
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create quick step"})
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handlePutQuickStep(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	var in oxcfg.QuickStep
	if err := decodeJSON(r, &in); err != nil || !validQuickStepInput(in) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid quick step"})
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	if !quickStepFoldersExist(st, in.Actions) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target folder"})
		return
	}
	updated, err := st.UpdateQuickStep(id, in, func(slug string) (int64, bool) { return resolveFolder(st, slug) })
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "quick step not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update quick step"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteQuickStep(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	err = st.DeleteQuickStep(id)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "quick step not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete quick step"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRunQuickStep(w http.ResponseWriter, r *http.Request) {
	id, msgIDs, ok := parseRunQuickStepRequest(w, r)
	if !ok {
		return
	}
	st, ok := s.openStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	objIDs, ok := resolveQuickStepMessageIDs(st, msgIDs)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown message id"})
		return
	}
	res, err := st.ExecuteQuickStep(id, objIDs, func(slug string) (int64, bool) { return resolveFolder(st, slug) })
	if writeQuickStepRunErr(w, err) {
		return
	}
	writeQuickStepRunOK(w, res)
}

func parseRunQuickStepRequest(w http.ResponseWriter, r *http.Request) (int64, []string, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return 0, nil, false
	}
	var body struct {
		MessageIDs []string `json:"message_ids"`
	}
	if err := decodeJSON(r, &body); err != nil || len(body.MessageIDs) == 0 || len(body.MessageIDs) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid message_ids"})
		return 0, nil, false
	}
	return id, body.MessageIDs, true
}

func writeQuickStepRunErr(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "quick step not found"})
		return true
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not run quick step"})
	return true
}

func writeQuickStepRunOK(w http.ResponseWriter, res objectstore.QuickStepRunResult) {
	out := map[string]any{"processed": res.Processed}
	if res.MovedTo != "" {
		out["moved_to"] = res.MovedTo
	}
	if res.DraftUID > 0 {
		out["draft_id"] = messageID("drafts", res.DraftUID)
	}
	writeJSON(w, http.StatusOK, out)
}

func validQuickStepInput(qs oxcfg.QuickStep) bool {
	if strings.TrimSpace(qs.Name) == "" || len(qs.Name) > 255 {
		return false
	}
	if len(qs.Actions) == 0 || len(qs.Actions) > maxQuickStepActions {
		return false
	}
	if qs.Shortcut < 0 || qs.Shortcut > 11 {
		return false
	}
	for i := range qs.Actions {
		if !validQuickStepAction(qs.Actions[i]) {
			return false
		}
	}
	return true
}

func validQuickStepAction(a oxcfg.QuickStepAction) bool {
	if !validQuickStepTypes[a.Type] {
		return false
	}
	if (a.Type == oxcfg.QuickStepMove || a.Type == oxcfg.QuickStepCopy) && a.FolderSlug == "" && a.FolderEntryIDHex == "" {
		return false
	}
	return true
}

func quickStepFoldersExist(st *objectstore.Store, actions []oxcfg.QuickStepAction) bool {
	for i := range actions {
		a := actions[i]
		if (a.Type != oxcfg.QuickStepMove && a.Type != oxcfg.QuickStepCopy) || a.FolderSlug == "" {
			continue
		}
		if _, ok := resolveFolder(st, a.FolderSlug); !ok {
			return false
		}
	}
	return true
}

func resolveQuickStepMessageIDs(st *objectstore.Store, wireIDs []string) ([]int64, bool) {
	out := make([]int64, 0, len(wireIDs))
	for _, wid := range wireIDs {
		slug, uid, ok := parseMessageID(wid)
		if !ok {
			return nil, false
		}
		fid, ok := resolveFolder(st, slug)
		if !ok {
			return nil, false
		}
		info, err := st.MessageByUID(fid, uid)
		if err != nil {
			return nil, false
		}
		out = append(out, info.ID)
	}
	return out, true
}
