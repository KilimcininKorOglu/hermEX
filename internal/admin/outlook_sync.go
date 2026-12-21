package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

const maxAdminQuickStepActions = 20

var validAdminQuickStepTypes = map[string]bool{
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

type adminCategoryJSON struct {
	Name             string `json:"name"`
	Color            string `json:"color,omitempty"`
	ColorIndex       *int   `json:"color_index,omitempty"`
	KeyboardShortcut *int   `json:"keyboard_shortcut,omitempty"`
	GUID             string `json:"guid,omitempty"`
}

func (s *Server) lookupOutlookSyncUser(w http.ResponseWriter, r *http.Request) (directory.UserDetail, bool) {
	u, found, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return directory.UserDetail{}, false
	}
	return u, true
}

func writeOutlookSyncStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, objectstore.ErrInvalidInput):
		http.Error(w, "invalid input", http.StatusBadRequest)
	case errors.Is(err, objectstore.ErrNotSearchFolder):
		http.Error(w, "target is not a search folder", http.StatusBadRequest)
	case errors.Is(err, objectstore.ErrFolderExists):
		http.Error(w, "folder name already exists", http.StatusConflict)
	case errors.Is(err, objectstore.ErrNotFound), errors.Is(err, objectstore.ErrNotProvisioned):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func validAdminQuickStep(qs oxcfg.QuickStep) bool {
	name := strings.TrimSpace(qs.Name)
	if name == "" || len([]rune(name)) > 255 {
		return false
	}
	if len(qs.Actions) == 0 || len(qs.Actions) > maxAdminQuickStepActions {
		return false
	}
	if qs.Shortcut < 0 || qs.Shortcut > 11 {
		return false
	}
	for i := range qs.Actions {
		if !validAdminQuickStepAction(qs.Actions[i]) {
			return false
		}
	}
	return true
}

func validAdminQuickStepAction(a oxcfg.QuickStepAction) bool {
	if !validAdminQuickStepTypes[a.Type] {
		return false
	}
	if (a.Type == oxcfg.QuickStepMove || a.Type == oxcfg.QuickStepCopy) &&
		strings.TrimSpace(a.FolderSlug) == "" && strings.TrimSpace(a.FolderEntryIDHex) == "" {
		return false
	}
	return true
}

func adminCategoriesToList(in []adminCategoryJSON) (oxcfg.List, error) {
	cats := make([]oxcfg.Category, 0, len(in))
	for i := range in {
		c, err := convertAdminCategory(in[i])
		if err != nil {
			return oxcfg.List{}, err
		}
		cats = append(cats, c)
	}
	return objectstore.ValidateAndNormalizeCategoryList(oxcfg.List{Categories: cats})
}

func convertAdminCategory(e adminCategoryJSON) (oxcfg.Category, error) {
	if err := oxcfg.ValidateCategoryName(e.Name); err != nil {
		return oxcfg.Category{}, objectstore.ErrInvalidInput
	}
	colorIdx := oxcfg.NearestPalette(e.Color)
	if e.ColorIndex != nil {
		colorIdx = *e.ColorIndex
	}
	if colorIdx < -1 || colorIdx >= len(oxcfg.PaletteHex) {
		return oxcfg.Category{}, objectstore.ErrInvalidInput
	}
	shortcut := "0"
	if e.KeyboardShortcut != nil {
		if *e.KeyboardShortcut < 0 || *e.KeyboardShortcut > 11 {
			return oxcfg.Category{}, objectstore.ErrInvalidInput
		}
		shortcut = strconv.Itoa(*e.KeyboardShortcut)
	}
	return oxcfg.Category{
		Name:             strings.TrimSpace(e.Name),
		Color:            colorIdx,
		KeyboardShortcut: shortcut,
		GUID:             strings.TrimSpace(e.GUID),
	}, nil
}

func adminCategoriesFromList(l oxcfg.List) []adminCategoryJSON {
	out := make([]adminCategoryJSON, 0, len(l.Categories))
	for i := range l.Categories {
		c := l.Categories[i]
		idx := c.Color
		if idx < -1 || idx >= len(oxcfg.PaletteHex) {
			idx = -1
		}
		sc, err := strconv.Atoi(strings.TrimSpace(c.KeyboardShortcut))
		if err != nil || sc < 0 || sc > 11 {
			sc = 0
		}
		scVal := sc
		out = append(out, adminCategoryJSON{
			Name:             c.Name,
			Color:            oxcfg.HexForPalette(idx),
			ColorIndex:       &idx,
			KeyboardShortcut: &scVal,
			GUID:             c.GUID,
		})
	}
	return out
}

func (s *Server) auditOutlookSync(r *http.Request, action, target, outcome, detail string) {
	raw, err := json.Marshal(map[string]string{"detail": detail})
	if err != nil {
		raw = []byte("{}")
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "user",
		Action:      action,
		TargetType:  "user",
		Target:      target,
		Outcome:     outcome,
		DetailsJSON: string(raw),
	})
}

func (s *Server) handleListUserSearchFolders(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListSearchFolders(u.Maildir)
	if err != nil {
		s.fail(w, "could not list search folders", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []objectstore.SearchFolderSummary{}
	}
	writeJSON(w, map[string]any{"search_folders": items})
}

func (s *Server) handleCreateUserSearchFolder(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	var in objectstore.SearchFolderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	created, err := s.store.CreateSearchFolder(u.Maildir, in)
	if err != nil {
		s.auditOutlookSync(r, "user.search_folder.create", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.search_folder.create", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d name=%s", created.ID, created.Name))
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateUserSearchFolder(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	fid, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid search folder id", http.StatusBadRequest)
		return
	}
	var in objectstore.SearchFolderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	updated, err := s.store.UpdateSearchFolder(u.Maildir, fid, in)
	if err != nil {
		s.auditOutlookSync(r, "user.search_folder.update", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.search_folder.update", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d name=%s", updated.ID, updated.Name))
	writeJSON(w, updated)
}

func (s *Server) handleDeleteUserSearchFolder(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	fid, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid search folder id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteSearchFolder(u.Maildir, fid); err != nil {
		s.auditOutlookSync(r, "user.search_folder.delete", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.search_folder.delete", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d", fid))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListUserQuickSteps(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListQuickSteps(u.Maildir)
	if err != nil {
		s.fail(w, "could not list quick steps", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []oxcfg.QuickStep{}
	}
	writeJSON(w, map[string]any{"quick_steps": items})
}

func (s *Server) handleCreateUserQuickStep(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	var qs oxcfg.QuickStep
	if err := json.NewDecoder(r.Body).Decode(&qs); err != nil || !validAdminQuickStep(qs) {
		http.Error(w, "invalid quick step", http.StatusBadRequest)
		return
	}
	created, err := s.store.CreateQuickStep(u.Maildir, qs)
	if err != nil {
		s.auditOutlookSync(r, "user.quick_step.create", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.quick_step.create", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d name=%s", created.ID, created.Name))
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateUserQuickStep(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid quick step id", http.StatusBadRequest)
		return
	}
	var qs oxcfg.QuickStep
	if err := json.NewDecoder(r.Body).Decode(&qs); err != nil || !validAdminQuickStep(qs) {
		http.Error(w, "invalid quick step", http.StatusBadRequest)
		return
	}
	updated, err := s.store.UpdateQuickStep(u.Maildir, id, qs)
	if err != nil {
		s.auditOutlookSync(r, "user.quick_step.update", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.quick_step.update", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d name=%s", updated.ID, updated.Name))
	writeJSON(w, updated)
}

func (s *Server) handleDeleteUserQuickStep(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid quick step id", http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteQuickStep(u.Maildir, id); err != nil {
		s.auditOutlookSync(r, "user.quick_step.delete", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.quick_step.delete", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetUserCategories(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	l, found, err := s.store.GetCategoryList(u.Maildir)
	if err != nil {
		s.fail(w, "could not read categories", err, http.StatusInternalServerError)
		return
	}
	if !found {
		writeJSON(w, map[string]any{"categories": []adminCategoryJSON{}})
		return
	}
	writeJSON(w, map[string]any{"categories": adminCategoriesFromList(l)})
}

func (s *Server) handleSetUserCategories(w http.ResponseWriter, r *http.Request) {
	u, ok := s.lookupOutlookSyncUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Categories []adminCategoryJSON `json:"categories"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	list, err := adminCategoriesToList(body.Categories)
	if err != nil {
		http.Error(w, "invalid category list", http.StatusBadRequest)
		return
	}
	if err := s.store.SetCategoryList(u.Maildir, list); err != nil {
		s.auditOutlookSync(r, "user.categories.set", u.Username, directory.AuditOutcomeFailure, err.Error())
		writeOutlookSyncStoreErr(w, err)
		return
	}
	s.auditOutlookSync(r, "user.categories.set", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("count=%d", len(list.Categories)))
	writeJSON(w, map[string]any{"categories": adminCategoriesFromList(list)})
}

func (s *Server) outlookSyncPalette() []struct {
	Index int
	Hex   string
} {
	out := make([]struct {
		Index int
		Hex   string
	}, 0, len(oxcfg.PaletteHex)+1)
	out = append(out, struct {
		Index int
		Hex   string
	}{Index: -1, Hex: ""})
	for i, h := range oxcfg.PaletteHex {
		out = append(out, struct {
			Index int
			Hex   string
		}{Index: i, Hex: h})
	}
	return out
}

func (s *Server) buildOutlookSyncPanelData(r *http.Request, u directory.UserDetail, canWrite bool, errKey, okKey string) map[string]any {
	searchFolders, sfErr := s.store.ListSearchFolders(u.Maildir)
	quickSteps, qsErr := s.store.ListQuickSteps(u.Maildir)
	catList, hasCats, catErr := s.store.GetCategoryList(u.Maildir)
	if !hasCats {
		catList = oxcfg.List{}
	}
	readErr := ""
	if sfErr != nil || qsErr != nil || catErr != nil {
		readErr = "outlookSync.readFailed"
	}
	return map[string]any{
		"Nav":           "users",
		"CSRF":          csrfCookieValue(r),
		"User":          u,
		"Email":         u.Username,
		"CanWrite":      canWrite,
		"SearchFolders": searchFolders,
		"QuickSteps":    quickSteps,
		"Categories":    adminCategoriesFromList(catList),
		"Palette":       s.outlookSyncPalette(),
		"ReadError":     readErr,
		"Error":         errKey,
		"Saved":         okKey,
	}
}

func (s *Server) renderOutlookSyncPanel(w http.ResponseWriter, r *http.Request, u directory.UserDetail, canWrite bool, errKey, okKey string) {
	data := s.buildOutlookSyncPanelData(r, u, canWrite, errKey, okKey)
	s.render(w, r, "user-outlook-sync-panel", data)
}

func (s *Server) handleUIUserOutlookSync(w http.ResponseWriter, r *http.Request) {
	cl, u, canWrite, ok := s.uiRequireOutlookSyncPage(w, r)
	if !ok {
		return
	}
	data := s.buildOutlookSyncPanelData(r, u, canWrite, "", "")
	data["Login"] = cl.Login
	if r.Header.Get("HX-Request") == "true" {
		s.render(w, r, "user-outlook-sync-panel", data)
		return
	}
	s.render(w, r, "user_outlook_sync.html", data)
}

func parseSearchFolderForm(r *http.Request) objectstore.SearchFolderInput {
	rawFolders := strings.Split(r.PostFormValue("base_folders"), ",")
	var folders []string
	for _, f := range rawFolders {
		if t := strings.TrimSpace(f); t != "" {
			folders = append(folders, t)
		}
	}
	return objectstore.SearchFolderInput{
		Name:          r.PostFormValue("name"),
		From:          r.PostFormValue("from"),
		Subject:       r.PostFormValue("subject"),
		Body:          r.PostFormValue("body"),
		HasAttachment: r.PostFormValue("has_attachment") != "",
		BaseFolders:   folders,
	}
}

func (s *Server) handleUIUserCreateSearchFolder(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	in := parseSearchFolderForm(r)
	if _, err := s.store.CreateSearchFolder(u.Maildir, in); err != nil {
		s.auditOutlookSync(r, "user.search_folder.create", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.search_folder.create", u.Username, directory.AuditOutcomeSuccess, cl.Login+": "+in.Name)
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func (s *Server) handleUIUserUpdateSearchFolder(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	fid, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if _, err := s.store.UpdateSearchFolder(u.Maildir, fid, parseSearchFolderForm(r)); err != nil {
		s.auditOutlookSync(r, "user.search_folder.update", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.search_folder.update", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("%s: id=%d", cl.Login, fid))
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func (s *Server) handleUIUserDeleteSearchFolder(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	fid, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if err := s.store.DeleteSearchFolder(u.Maildir, fid); err != nil {
		s.auditOutlookSync(r, "user.search_folder.delete", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.search_folder.delete", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("%s: id=%d", cl.Login, fid))
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func parseQuickStepForm(r *http.Request) (oxcfg.QuickStep, bool) {
	var actions []oxcfg.QuickStepAction
	if err := json.Unmarshal([]byte(r.PostFormValue("actions_json")), &actions); err != nil {
		return oxcfg.QuickStep{}, false
	}
	ordinal, err := strconv.Atoi(strings.TrimSpace(defaultZero(r.PostFormValue("ordinal"))))
	if err != nil {
		return oxcfg.QuickStep{}, false
	}
	shortcut, err := strconv.Atoi(strings.TrimSpace(defaultZero(r.PostFormValue("shortcut"))))
	if err != nil {
		return oxcfg.QuickStep{}, false
	}
	qs := oxcfg.QuickStep{
		Name:     r.PostFormValue("name"),
		Tooltip:  r.PostFormValue("tooltip"),
		Ordinal:  ordinal,
		Shortcut: shortcut,
		Actions:  actions,
	}
	return qs, validAdminQuickStep(qs)
}

func defaultZero(v string) string {
	if strings.TrimSpace(v) == "" {
		return "0"
	}
	return v
}

func (s *Server) handleUIUserCreateQuickStep(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	qs, valid := parseQuickStepForm(r)
	if !valid {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if _, err := s.store.CreateQuickStep(u.Maildir, qs); err != nil {
		s.auditOutlookSync(r, "user.quick_step.create", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.quick_step.create", u.Username, directory.AuditOutcomeSuccess, cl.Login+": "+qs.Name)
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func (s *Server) handleUIUserUpdateQuickStep(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	qs, valid := parseQuickStepForm(r)
	if !valid {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if _, err := s.store.UpdateQuickStep(u.Maildir, id, qs); err != nil {
		s.auditOutlookSync(r, "user.quick_step.update", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.quick_step.update", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("%s: id=%d", cl.Login, id))
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func (s *Server) handleUIUserDeleteQuickStep(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if err := s.store.DeleteQuickStep(u.Maildir, id); err != nil {
		s.auditOutlookSync(r, "user.quick_step.delete", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.quick_step.delete", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("%s: id=%d", cl.Login, id))
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}

func (s *Server) handleUIUserSetCategories(w http.ResponseWriter, r *http.Request) {
	cl, u, ok := s.uiRequireOutlookSyncAction(w, r)
	if !ok {
		return
	}
	var cats []adminCategoryJSON
	if err := json.Unmarshal([]byte(r.PostFormValue("categories_json")), &cats); err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	list, err := adminCategoriesToList(cats)
	if err != nil {
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.invalidInput", "")
		return
	}
	if err := s.store.SetCategoryList(u.Maildir, list); err != nil {
		s.auditOutlookSync(r, "user.categories.set", u.Username, directory.AuditOutcomeFailure, cl.Login+": "+err.Error())
		s.renderOutlookSyncPanel(w, r, u, true, "outlookSync.saveFailed", "")
		return
	}
	s.auditOutlookSync(r, "user.categories.set", u.Username, directory.AuditOutcomeSuccess, fmt.Sprintf("%s: count=%d", cl.Login, len(list.Categories)))
	s.renderOutlookSyncPanel(w, r, u, true, "", "outlookSync.saved")
}
