package webmailapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
	"hermex/internal/oxvcard"
	"hermex/internal/podbridge"
)

type conflictFieldDiff struct {
	Field  string `json:"field"`
	Yours  string `json:"yours"`
	Server string `json:"server"`
}

type conflictPayload struct {
	Error            string              `json:"error"`
	CurrentETag      string              `json:"currentEtag"`
	CurrentChangeKey string              `json:"currentChangeKey"`
	CurrentItem      any                 `json:"currentItem,omitempty"`
	LastEditor       string              `json:"lastEditor,omitempty"`
	LastModified     int64               `json:"lastModified,omitempty"`
	Conflicts        []conflictFieldDiff `json:"conflicts"`
}

type lockExpectation struct {
	CN      uint64
	HasLock bool
}

type restoreRevisionReq struct {
	ExpectedETag      string `json:"expectedEtag"`
	ExpectedChangeKey string `json:"expectedChangeKey"`
}

func parseLockExpectation(r *http.Request, bodyETag, bodyChangeKey string) (lockExpectation, bool) {
	raw := strings.TrimSpace(r.Header.Get("If-Match"))
	if raw == "" {
		raw = strings.TrimSpace(bodyETag)
	}
	if raw == "" {
		raw = strings.TrimSpace(bodyChangeKey)
	}
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("expectedEtag"))
	}
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("expectedChangeKey"))
	}
	if raw == "" || raw == "*" {
		return lockExpectation{}, true
	}
	cn, ok := objectstore.ParseETagCN(raw)
	if !ok {
		return lockExpectation{}, false
	}
	return lockExpectation{CN: cn, HasLock: true}, true
}

func enforceLockIfRequired(w http.ResponseWriter, st *objectstore.Store, lock lockExpectation) bool {
	if lock.HasLock || !st.ShouldRequireLock() {
		return true
	}
	writeJSON(w, http.StatusPreconditionRequired, map[string]string{
		"error": "If-Match or expectedChangeKey is required",
	})
	return false
}

func checkDeleteLock(w http.ResponseWriter, st *objectstore.Store, id int64, lock lockExpectation, currentItem any) bool {
	if !enforceLockIfRequired(w, st, lock) {
		return false
	}
	if !lock.HasLock {
		return true
	}
	curCN, err := st.MessageChangeNumber(id)
	if errors.Is(err, objectstore.ErrNotFound) {
		return true
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not verify version"})
		return false
	}
	if curCN != lock.CN {
		writeVersionConflict(w, st, id, curCN, currentItem, nil)
		return false
	}
	return true
}

func stampETagHeader(w http.ResponseWriter, st *objectstore.Store, msgID int64) (string, string) {
	cn, err := st.MessageChangeNumber(msgID)
	if err != nil || cn == 0 {
		return "", ""
	}
	etag := objectstore.ETagFromCN(cn)
	w.Header().Set("ETag", etag)
	return etag, strconv.FormatUint(cn, 10)
}

func itemETagFields(st *objectstore.Store, msgID int64) (string, string) {
	cn, err := st.MessageChangeNumber(msgID)
	if err != nil || cn == 0 {
		return "", ""
	}
	return objectstore.ETagFromCN(cn), strconv.FormatUint(cn, 10)
}

func lastModifierMeta(st *objectstore.Store, msgID int64) (string, int64) {
	props, err := st.GetMessageProperties(msgID, mapi.PrLastModifierName, mapi.PrLastModificationTime)
	if err != nil {
		return "", 0
	}
	editor := propStr(props, mapi.PrLastModifierName)
	var modUnix int64
	if raw, ok := props.Get(mapi.PrLastModificationTime); ok {
		if nt, isUint := raw.(uint64); isUint && nt != 0 {
			modUnix = mapi.NTTimeToUnix(nt).Unix()
		}
	}
	return editor, modUnix
}

func writeVersionConflict(w http.ResponseWriter, st *objectstore.Store, msgID int64, curCN uint64, currentItem any, diffs []conflictFieldDiff) {
	etag := objectstore.ETagFromCN(curCN)
	if curCN > 0 {
		w.Header().Set("ETag", etag)
	}
	editor, modUnix := lastModifierMeta(st, msgID)
	if diffs == nil {
		diffs = []conflictFieldDiff{}
	}
	writeJSON(w, http.StatusConflict, conflictPayload{
		Error:            "conflict",
		CurrentETag:      etag,
		CurrentChangeKey: strconv.FormatUint(curCN, 10),
		CurrentItem:      currentItem,
		LastEditor:       editor,
		LastModified:     modUnix,
		Conflicts:        diffs,
	})
}

func writeRemoteConflict(w http.ResponseWriter, resp podbridge.PublicFolderResp, currentItem any, diffs []conflictFieldDiff) {
	if resp.CurrentETag != "" {
		w.Header().Set("ETag", resp.CurrentETag)
	}
	if diffs == nil {
		diffs = []conflictFieldDiff{}
	}
	writeJSON(w, http.StatusConflict, conflictPayload{
		Error:            "conflict",
		CurrentETag:      resp.CurrentETag,
		CurrentChangeKey: strconv.FormatUint(resp.CurrentCN, 10),
		CurrentItem:      currentItem,
		Conflicts:        diffs,
	})
}

func addDiff(diffs []conflictFieldDiff, field, yours, server string) []conflictFieldDiff {
	y := strings.TrimSpace(yours)
	sv := strings.TrimSpace(server)
	if y == sv {
		return diffs
	}
	return append(diffs, conflictFieldDiff{Field: field, Yours: yours, Server: server})
}

func diffContactFields(yours, server contactJSON) []conflictFieldDiff {
	pairs := [][3]string{
		{"name", yours.Name, server.Name},
		{"email", yours.Email, server.Email},
		{"email2", yours.Email2, server.Email2},
		{"phone", yours.Phone, server.Phone},
		{"mobilePhone", yours.MobilePhone, server.MobilePhone},
		{"homePhone", yours.HomePhone, server.HomePhone},
		{"company", yours.Company, server.Company},
		{"jobTitle", yours.JobTitle, server.JobTitle},
		{"department", yours.Department, server.Department},
		{"birthday", yours.Birthday, server.Birthday},
		{"workStreet", yours.WorkStreet, server.WorkStreet},
		{"workCity", yours.WorkCity, server.WorkCity},
		{"homeStreet", yours.HomeStreet, server.HomeStreet},
		{"homeCity", yours.HomeCity, server.HomeCity},
	}
	var diffs []conflictFieldDiff
	for _, p := range pairs {
		diffs = addDiff(diffs, p[0], p[1], p[2])
	}
	diffs = addDiff(diffs, "members", strings.Join(yours.Members, ", "), strings.Join(server.Members, ", "))
	return addDiff(diffs, "categories", strings.Join(yours.Categories, ", "), strings.Join(server.Categories, ", "))
}

func diffEventFields(yours, server eventJSON) []conflictFieldDiff {
	pairs := [][3]string{
		{"summary", yours.Summary, server.Summary},
		{"description", yours.Description, server.Description},
		{"location", yours.Location, server.Location},
		{"start", yours.Start, server.Start},
		{"end", yours.End, server.End},
		{"recurrence", yours.Recurrence, server.Recurrence},
		{"timezone", yours.Timezone, server.Timezone},
	}
	var diffs []conflictFieldDiff
	for _, p := range pairs {
		diffs = addDiff(diffs, p[0], p[1], p[2])
	}
	diffs = addDiff(diffs, "allDay", strconv.FormatBool(yours.AllDay), strconv.FormatBool(server.AllDay))
	diffs = addDiff(diffs, "attendees", strings.Join(yours.Attendees, ", "), strings.Join(server.Attendees, ", "))
	return addDiff(diffs, "categories", strings.Join(yours.Categories, ", "), strings.Join(server.Categories, ", "))
}

func diffTaskFields(yours, server taskJSON) []conflictFieldDiff {
	pairs := [][3]string{
		{"summary", yours.Summary, server.Summary},
		{"description", yours.Description, server.Description},
		{"start", yours.Start, server.Start},
		{"due", yours.Due, server.Due},
		{"recurrence", yours.Recurrence, server.Recurrence},
		{"owner", yours.Owner, server.Owner},
	}
	var diffs []conflictFieldDiff
	for _, p := range pairs {
		diffs = addDiff(diffs, p[0], p[1], p[2])
	}
	diffs = addDiff(diffs, "status", strconv.Itoa(yours.Status), strconv.Itoa(server.Status))
	diffs = addDiff(diffs, "percent", strconv.Itoa(yours.Percent), strconv.Itoa(server.Percent))
	return addDiff(diffs, "completed", strconv.FormatBool(yours.Completed), strconv.FormatBool(server.Completed))
}

func diffPostFields(yourSubj, yourBody, srvSubj, srvBody string) []conflictFieldDiff {
	var diffs []conflictFieldDiff
	diffs = addDiff(diffs, "subject", yourSubj, srvSubj)
	return addDiff(diffs, "body", yourBody, srvBody)
}

func loadCurrentContactJSON(st *objectstore.Store, id int64) (contactJSON, bool) {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return contactJSON{}, false
	}
	var c contactJSON
	if oxvcard.IsDistListClass(propString(msg, mapi.PrMessageClass)) {
		c = distListContact(st, id, msg)
	} else {
		parsed, ok := contactFromMessage(st, id, msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
		if !ok {
			return contactJSON{}, false
		}
		parsed.Categories = storedCategories(st, id)
		c = parsed
	}
	c.ETag, c.ChangeKey = itemETagFields(st, id)
	return c, true
}

func loadCurrentEventJSON(st *objectstore.Store, id int64) (eventJSON, bool) {
	sc := newEventWindowScan(st, &http.Request{URL: &url.URL{}})
	e, ics, ok := sc.event(id, "calendar")
	if !ok || ics == nil {
		return eventJSON{}, false
	}
	e.ETag, e.ChangeKey = itemETagFields(st, id)
	return e, true
}

func loadCurrentTaskJSON(st *objectstore.Store, id int64) (taskJSON, bool) {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return taskJSON{}, false
	}
	t, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return taskJSON{}, false
	}
	j := taskToJSON(t)
	j.UID = strconv.FormatInt(id, 10)
	j.ETag, j.ChangeKey = itemETagFields(st, id)
	return j, true
}

func parseLimitQuery(r *http.Request) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return 50
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 50
	}
	if n > 200 {
		return 200
	}
	return n
}

func decodeRestoreReq(w http.ResponseWriter, r *http.Request) (lockExpectation, bool) {
	var body restoreRevisionReq
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return lockExpectation{}, false
		}
	}
	lock, ok := parseLockExpectation(r, body.ExpectedETag, body.ExpectedChangeKey)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid If-Match header"})
		return lockExpectation{}, false
	}
	return lock, true
}

func (s *Server) handleListPIMRevisions(w http.ResponseWriter, r *http.Request, seg string, fid int64, kindCheck func(*objectstore.Store, int64) bool) {
	id, err := strconv.ParseInt(r.PathValue(seg), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	mb, ok := s.openPIMStore(w, r, fid, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !objectInKind(w, mb.st, id, kindCheck) || !s.guardPrivatePIM(w, mb, id) {
		return
	}
	writePIMRevisionsList(w, mb.st, id, parseLimitQuery(r))
}

func (s *Server) handleGetPIMRevision(w http.ResponseWriter, r *http.Request, seg string, fid int64, kindCheck func(*objectstore.Store, int64) bool) {
	id, revID, ok := parseItemAndRevIDs(w, r, seg)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, fid, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !objectInKind(w, mb.st, id, kindCheck) || !s.guardPrivatePIM(w, mb, id) {
		return
	}
	rev, err := mb.st.GetItemRevision(id, revID)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load revision"})
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

func (s *Server) handleRestorePIMRevision(w http.ResponseWriter, r *http.Request, seg string, fid int64, kindCheck func(*objectstore.Store, int64) bool, loadCurrent func(*objectstore.Store, int64) any) {
	id, revID, ok := parseItemAndRevIDs(w, r, seg)
	if !ok {
		return
	}
	lock, ok := decodeRestoreReq(w, r)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, fid, mapi.FrightsEditAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !objectInKind(w, mb.st, id, kindCheck) || !s.guardPrivatePIM(w, mb, id) || !enforceLockIfRequired(w, mb.st, lock) {
		return
	}
	newCN, err := mb.st.RestoreItemRevision(id, revID, lock.CN, lock.HasLock, mb.user)
	if vce, ok := errors.AsType[*objectstore.VersionConflictError](err); ok {
		writeVersionConflict(w, mb.st, id, vce.CurrentCN, loadCurrent(mb.st, id), nil)
		return
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not restore revision"})
		return
	}
	etag := objectstore.ETagFromCN(newCN)
	w.Header().Set("ETag", etag)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "etag": etag, "changeKey": strconv.FormatUint(newCN, 10), "item": loadCurrent(mb.st, id)})
}

func (s *Server) guardPrivatePIM(w http.ResponseWriter, mb *mailboxCtx, id int64) bool {
	if mb.canViewPrivateItem(id) {
		return true
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	return false
}

func parseItemAndRevIDs(w http.ResponseWriter, r *http.Request, seg string) (int64, int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(seg), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return 0, 0, false
	}
	revID, err := strconv.ParseInt(r.PathValue("revId"), 10, 64)
	if err != nil || revID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad revision id"})
		return 0, 0, false
	}
	return id, revID, true
}

func writePIMRevisionsList(w http.ResponseWriter, st *objectstore.Store, id int64, limit int) {
	revs, err := st.ListItemRevisions(id, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list revisions"})
		return
	}
	if revs == nil {
		revs = []objectstore.ItemRevisionMeta{}
	}
	etag, changeKey := stampETagHeader(w, st, id)
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revs, "etag": etag, "changeKey": changeKey})
}

func (s *Server) handleListContactRevisions(w http.ResponseWriter, r *http.Request) {
	s.handleListPIMRevisions(w, r, "id", mapi.PrivateFIDContacts, inFolder(mapi.PrivateFIDContacts))
}

func (s *Server) handleGetContactRevision(w http.ResponseWriter, r *http.Request) {
	s.handleGetPIMRevision(w, r, "id", mapi.PrivateFIDContacts, inFolder(mapi.PrivateFIDContacts))
}

func (s *Server) handleRestoreContactRevision(w http.ResponseWriter, r *http.Request) {
	s.handleRestorePIMRevision(w, r, "id", mapi.PrivateFIDContacts, inFolder(mapi.PrivateFIDContacts), func(st *objectstore.Store, id int64) any {
		c, ok := loadCurrentContactJSON(st, id)
		if !ok {
			return nil
		}
		return c
	})
}

func (s *Server) handleListEventRevisions(w http.ResponseWriter, r *http.Request) {
	s.handleListPIMRevisions(w, r, "uid", mapi.PrivateFIDCalendar, inCalendar)
}

func (s *Server) handleGetEventRevision(w http.ResponseWriter, r *http.Request) {
	s.handleGetPIMRevision(w, r, "uid", mapi.PrivateFIDCalendar, inCalendar)
}

func (s *Server) handleRestoreEventRevision(w http.ResponseWriter, r *http.Request) {
	s.handleRestorePIMRevision(w, r, "uid", mapi.PrivateFIDCalendar, inCalendar, func(st *objectstore.Store, id int64) any {
		e, ok := loadCurrentEventJSON(st, id)
		if !ok {
			return nil
		}
		return e
	})
}

func (s *Server) handleListTaskRevisions(w http.ResponseWriter, r *http.Request) {
	s.handleListPIMRevisions(w, r, "uid", mapi.PrivateFIDTasks, inFolder(mapi.PrivateFIDTasks))
}

func (s *Server) handleGetTaskRevision(w http.ResponseWriter, r *http.Request) {
	s.handleGetPIMRevision(w, r, "uid", mapi.PrivateFIDTasks, inFolder(mapi.PrivateFIDTasks))
}

func (s *Server) handleRestoreTaskRevision(w http.ResponseWriter, r *http.Request) {
	s.handleRestorePIMRevision(w, r, "uid", mapi.PrivateFIDTasks, inFolder(mapi.PrivateFIDTasks), func(st *objectstore.Store, id int64) any {
		t, ok := loadCurrentTaskJSON(st, id)
		if !ok {
			return nil
		}
		return t
	})
}

func (s *Server) handleListPublicPostRevisions(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	if _, allowed := s.publicRights(w, c.Email, fid); !allowed {
		return
	}
	limit := parseLimitQuery(r)
	if nodeID, remote := s.remoteDomainNode(publicOwner(c.Email)); remote {
		s.remoteListPublicRevisions(w, nodeID, c.Email, fid, uid, limit)
		return
	}
	st, ok := s.openCallerPublic(w, c.Email)
	if !ok {
		return
	}
	defer closeStore(st)
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	writePIMRevisionsList(w, st, info.ID, limit)
}

func (s *Server) remoteListPublicRevisions(w http.ResponseWriter, nodeID int, email string, fid int64, uid uint32, limit int) {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "list_revisions", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid, Limit: limit,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list revisions"})
		return
	}
	if !resp.Exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	revs := resp.Revisions
	if revs == nil {
		revs = []objectstore.ItemRevisionMeta{}
	}
	if resp.ETag != "" {
		w.Header().Set("ETag", resp.ETag)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": revs, "etag": resp.ETag, "changeKey": strconv.FormatUint(resp.ChangeNumber, 10)})
}

func (s *Server) handleGetPublicPostRevision(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	revID, err := strconv.ParseInt(r.PathValue("revId"), 10, 64)
	if err != nil || revID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad revision id"})
		return
	}
	if _, allowed := s.publicRights(w, c.Email, fid); !allowed {
		return
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(c.Email)); remote {
		s.remoteGetPublicRevision(w, nodeID, c.Email, fid, uid, revID)
		return
	}
	s.localGetPublicRevision(w, c.Email, fid, uid, revID)
}

func (s *Server) remoteGetPublicRevision(w http.ResponseWriter, nodeID int, email string, fid int64, uid uint32, revID int64) {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "get_revision", Domain: publicOwner(email), Caller: email, FID: fid, UID: uid, RevisionID: revID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load revision"})
		return
	}
	if !resp.Exists || resp.Revision == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	writeJSON(w, http.StatusOK, resp.Revision)
}

func (s *Server) localGetPublicRevision(w http.ResponseWriter, email string, fid int64, uid uint32, revID int64) {
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return
	}
	defer closeStore(st)
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	rev, err := st.GetItemRevision(info.ID, revID)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load revision"})
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

func (s *Server) handleRestorePublicPostRevision(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	fid, uid, ok := parseFIDAndUIDParams(w, r)
	if !ok {
		return
	}
	revID, err := strconv.ParseInt(r.PathValue("revId"), 10, 64)
	if err != nil || revID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad revision id"})
		return
	}
	lock, ok := decodeRestoreReq(w, r)
	if !ok || !s.authorizePublicEdit(w, c.Email, fid, uid) {
		return
	}
	if nodeID, remote := s.remoteDomainNode(publicOwner(c.Email)); remote {
		s.remoteRestorePublicRevision(w, nodeID, c.Email, fid, uid, revID, lock)
		return
	}
	s.localRestorePublicRevision(w, c.Email, fid, uid, revID, lock)
}

func (s *Server) remoteRestorePublicRevision(w http.ResponseWriter, nodeID int, email string, fid int64, uid uint32, revID int64, lock lockExpectation) {
	resp, err := s.Bridge.PublicFolderCall(context.Background(), nodeID, podbridge.PublicFolderReq{
		Op: "restore_revision", Domain: publicOwner(email), Caller: email,
		FID: fid, UID: uid, RevisionID: revID,
		ExpectedCN: lock.CN, HasExpected: lock.HasLock,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not restore revision"})
		return
	}
	if resp.RequireLock {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "If-Match or expectedChangeKey is required"})
		return
	}
	if resp.Conflict {
		detail, msgID, found := s.loadPublicMessageDetail(email, fid, uid)
		var curAny any
		if found && msgID >= 0 {
			curAny = detail
		}
		writeRemoteConflict(w, resp, curAny, nil)
		return
	}
	if !resp.Exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	if resp.ETag != "" {
		w.Header().Set("ETag", resp.ETag)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "etag": resp.ETag, "changeKey": strconv.FormatUint(resp.ChangeNumber, 10)})
}

func (s *Server) localRestorePublicRevision(w http.ResponseWriter, email string, fid int64, uid uint32, revID int64, lock lockExpectation) {
	st, ok := s.openCallerPublic(w, email)
	if !ok {
		return
	}
	defer closeStore(st)
	if !enforceLockIfRequired(w, st, lock) {
		return
	}
	info, err := st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	newCN, err := st.RestoreItemRevision(info.ID, revID, lock.CN, lock.HasLock, email)
	if vce, ok := errors.AsType[*objectstore.VersionConflictError](err); ok {
		detail, msgID, found := s.loadPublicMessageDetail(email, fid, uid)
		var curAny any
		if found && msgID >= 0 {
			curAny = detail
		}
		writeVersionConflict(w, st, info.ID, vce.CurrentCN, curAny, nil)
		return
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not restore revision"})
		return
	}
	etag := objectstore.ETagFromCN(newCN)
	w.Header().Set("ETag", etag)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "etag": etag, "changeKey": strconv.FormatUint(newCN, 10)})
}
