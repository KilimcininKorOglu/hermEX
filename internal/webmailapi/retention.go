package webmailapi

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type retentionTagJSON struct {
	ID            int64  `json:"id"`
	GUID          string `json:"guid"`
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	TagType       string `json:"tagType"`
	CategoryName  string `json:"categoryName,omitempty"`
	RetentionDays int    `json:"retentionDays"`
	Action        string `json:"action"`
	IsVisible     bool   `json:"isVisible"`
}

type folderRetentionJSON struct {
	PolicyTag     string `json:"policyTag,omitempty"`
	RetentionDays int32  `json:"retentionDays,omitempty"`
	ArchiveTag    string `json:"archiveTag,omitempty"`
	ArchiveDays   int32  `json:"archiveDays,omitempty"`
}

type retentionSetReq struct {
	ID         string  `json:"id,omitempty"`
	PolicyTag  *string `json:"policyTag"`
	ArchiveTag *string `json:"archiveTag"`
	Clear      bool    `json:"clear,omitempty"`
}

func clampRetentionDays(days int) int32 {
	if days <= 0 {
		return 0
	}
	if days > math.MaxInt32 {
		return math.MaxInt32
	}
	// #nosec G115 -- range bounded [0, math.MaxInt32] above
	return int32(days)
}

func (s *Server) lookupEffectiveRetention(user string) (*directory.EffectiveRetentionPolicy, bool, error) {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		if rp, ok := providers[i].(directory.RetentionPolicyProvider); ok && rp != nil {
			eff, found, err := rp.GetEffectiveUserRetention(user)
			if err != nil {
				return nil, false, err
			}
			if found {
				return eff, true, nil
			}
		}
	}
	return nil, false, nil
}

// handleGetRetentionTags returns the authenticated user's effective MRM
// retention policy tags, hold state, and stamped folder retention assignments.
func (s *Server) handleGetRetentionTags(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	eff, hasEff, err := s.lookupEffectiveRetention(c.Email)
	if err != nil {
		logError("retention-tags", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "retention policy lookup failed"})
		return
	}
	if !hasEff {
		eff = nil
	}
	tags, policyName, source, hold, holdComment := serializePolicySummary(eff)
	folderRetention := collectFolderRetentionMap(st)
	writeJSON(w, http.StatusOK, map[string]any{
		"policyName":      policyName,
		"source":          source,
		"hold":            hold,
		"holdComment":     holdComment,
		"tags":            tags,
		"folderRetention": folderRetention,
	})
}

func serializePolicySummary(eff *directory.EffectiveRetentionPolicy) ([]retentionTagJSON, string, string, bool, string) {
	tags := []retentionTagJSON{}
	if eff == nil {
		return tags, "", "", false, ""
	}
	for i := range eff.Policy.Tags {
		t := eff.Policy.Tags[i]
		tags = append(tags, retentionTagJSON{
			ID:            t.ID,
			GUID:          strings.ToUpper(t.GUID),
			Name:          t.Name,
			Description:   t.Description,
			TagType:       t.TagType,
			CategoryName:  t.CategoryName,
			RetentionDays: t.RetentionDays,
			Action:        t.Action,
			IsVisible:     t.IsVisible,
		})
	}
	return tags, eff.Policy.Name, eff.Source, eff.Hold, eff.HoldComment
}

// handleSetFolderRetention sets or clears explicit MRM retention/archive tags
// on a folder in the user's primary mailbox or Online Archive (?mailbox=archive).
func (s *Server) handleSetFolderRetention(w http.ResponseWriter, r *http.Request) {
	var req retentionSetReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	fid, found := resolveFolder(st, r.PathValue("folder"))
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "folder not found"})
		return
	}
	eff, hasEff, err := s.lookupEffectiveRetention(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "retention policy lookup failed"})
		return
	}
	if !hasEff {
		eff = nil
	}
	cur, err := st.GetFolderRetention(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read folder retention"})
		return
	}
	next, errMsg := applyRetentionSelection(eff, cur, req, time.Time{}, false)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	if err := st.SetFolderRetention(fid, next); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update folder retention"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"folder":        slugOf(fid),
		"policyTag":     next.PolicyTag,
		"retentionDays": next.RetentionPeriod,
		"archiveTag":    next.ArchiveTag,
		"archiveDays":   next.ArchivePeriod,
	})
}

// handleSetMessageRetention sets or clears explicit MRM retention/archive tags
// on a single message.
func (s *Server) handleSetMessageRetention(w http.ResponseWriter, r *http.Request) {
	var req retentionSetReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	id := resolveRetentionTargetID(r, req)
	mb, fid, uid, ok := s.locateMailbox(w, r, id, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	m, err := mb.st.MessageByUID(fid, uid)
	if err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "message lookup failed"})
		return
	}
	eff, hasEff, err := s.lookupEffectiveRetention(mb.identity())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "retention policy lookup failed"})
		return
	}
	if !hasEff {
		eff = nil
	}
	cur, err := mb.st.GetMessageRetention(m.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read message retention"})
		return
	}
	next, errMsg := applyRetentionSelection(eff, cur, req, m.InternalDate, true)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	if err := mb.st.SetMessageRetention(m.ID, next); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update message retention"})
		return
	}
	writeJSON(w, http.StatusOK, retentionResultJSON(slugOf(fid), uid, next))
}

func resolveRetentionTargetID(r *http.Request, req retentionSetReq) string {
	if id := strings.TrimSpace(r.PathValue("id")); id != "" {
		return id
	}
	if id := strings.TrimSpace(req.ID); id != "" {
		return id
	}
	return strings.TrimSpace(r.URL.Query().Get("id"))
}

func retentionResultJSON(folder string, uid uint32, stamp objectstore.RetentionStamp) map[string]any {
	res := map[string]any{
		"ok":            true,
		"id":            messageID(folder, uid),
		"policyTag":     stamp.PolicyTag,
		"retentionDays": stamp.RetentionPeriod,
		"archiveTag":    stamp.ArchiveTag,
	}
	if !stamp.RetentionDate.IsZero() {
		res["retentionDate"] = stamp.RetentionDate.UTC().Format(time.RFC3339)
	}
	if !stamp.ArchiveDate.IsZero() {
		res["archiveDate"] = stamp.ArchiveDate.UTC().Format(time.RFC3339)
	}
	return res
}

func applyRetentionSelection(
	eff *directory.EffectiveRetentionPolicy,
	cur objectstore.RetentionStamp,
	req retentionSetReq,
	msgDate time.Time,
	isMessage bool,
) (objectstore.RetentionStamp, string) {
	if req.Clear {
		return objectstore.RetentionStamp{}, ""
	}
	next := cur
	start := cur.StartDate
	if start.IsZero() && !msgDate.IsZero() {
		start = msgDate.UTC()
	}
	if req.PolicyTag != nil {
		if errMsg := updatePolicyTrack(&next, eff, *req.PolicyTag, start, isMessage); errMsg != "" {
			return cur, errMsg
		}
	}
	if req.ArchiveTag != nil {
		if errMsg := updateArchiveTrack(&next, eff, *req.ArchiveTag, start, isMessage); errMsg != "" {
			return cur, errMsg
		}
	}
	return next, ""
}

func updatePolicyTrack(st *objectstore.RetentionStamp, eff *directory.EffectiveRetentionPolicy, guid string, start time.Time, isMessage bool) string {
	trimmed := strings.TrimSpace(guid)
	if trimmed == "" {
		st.PolicyTag = ""
		st.HasPolicyTag = false
		st.RetentionPeriod = 0
		st.RetentionDate = time.Time{}
		st.RetentionFlags &^= mapi.RetentionFlagExplicitTag | mapi.RetentionFlagUserOverride
		return ""
	}
	tag, ok := findTagByGUID(eff, trimmed)
	if !ok {
		return "retention tag not found in user policy"
	}
	if tag.Action == directory.RetentionActionMoveToArchive {
		return "archive tag cannot be set as retention policy tag"
	}
	st.PolicyTag = strings.ToUpper(tag.GUID)
	st.HasPolicyTag = true
	st.RetentionPeriod = clampRetentionDays(tag.RetentionDays)
	if isMessage {
		st.StartDate = start
		st.RetentionFlags = (st.RetentionFlags &^ mapi.RetentionFlagAutoTag) | mapi.RetentionFlagExplicitTag | mapi.RetentionFlagUserOverride
		st.RetentionDate = computeExpiry(start, tag.RetentionDays)
	}
	return ""
}

func updateArchiveTrack(st *objectstore.RetentionStamp, eff *directory.EffectiveRetentionPolicy, guid string, start time.Time, isMessage bool) string {
	trimmed := strings.TrimSpace(guid)
	if trimmed == "" {
		st.ArchiveTag = ""
		st.HasArchiveTag = false
		st.ArchivePeriod = 0
		st.ArchiveDate = time.Time{}
		st.RetentionFlags &^= mapi.RetentionFlagExplicitArchiveTag
		return ""
	}
	tag, ok := findTagByGUID(eff, trimmed)
	if !ok {
		return "archive tag not found in user policy"
	}
	if tag.Action != directory.RetentionActionMoveToArchive {
		return "selected tag is not an archive move tag"
	}
	st.ArchiveTag = strings.ToUpper(tag.GUID)
	st.HasArchiveTag = true
	st.ArchivePeriod = clampRetentionDays(tag.RetentionDays)
	if isMessage {
		st.StartDate = start
		st.RetentionFlags = (st.RetentionFlags &^ mapi.RetentionFlagAutoTag) | mapi.RetentionFlagExplicitArchiveTag
		st.ArchiveDate = computeExpiry(start, tag.RetentionDays)
	}
	return ""
}

func findTagByGUID(eff *directory.EffectiveRetentionPolicy, guid string) (directory.RetentionTag, bool) {
	if eff == nil {
		return directory.RetentionTag{}, false
	}
	for i := range eff.Policy.Tags {
		t := eff.Policy.Tags[i]
		if strings.EqualFold(t.GUID, guid) {
			return t, true
		}
	}
	return directory.RetentionTag{}, false
}

func computeExpiry(start time.Time, days int) time.Time {
	if start.IsZero() || days <= 0 {
		return time.Time{}
	}
	return start.UTC().AddDate(0, 0, days)
}

func collectFolderRetentionMap(st *objectstore.Store) map[string]folderRetentionJSON {
	out := make(map[string]folderRetentionJSON)
	folders, err := st.ListFolders()
	if err != nil {
		return out
	}
	for i := range folders {
		f := folders[i]
		slug, ok := folderSlugFor(f.ID)
		if !ok {
			continue
		}
		stamp, err := st.GetFolderRetention(f.ID)
		if err != nil || (!stamp.HasPolicyTag && !stamp.HasArchiveTag) {
			continue
		}
		out[slug] = folderRetentionJSON{
			PolicyTag:     stamp.PolicyTag,
			RetentionDays: stamp.RetentionPeriod,
			ArchiveTag:    stamp.ArchiveTag,
			ArchiveDays:   stamp.ArchivePeriod,
		}
	}
	return out
}

func applyRowRetention(row *mailJSON, st *objectstore.Store, msgID int64) {
	stamp, err := st.GetMessageRetention(msgID)
	if err != nil {
		return
	}
	row.PolicyTag = stamp.PolicyTag
	row.RetentionDays = stamp.RetentionPeriod
	row.ArchiveTag = stamp.ArchiveTag
	if !stamp.RetentionDate.IsZero() {
		row.RetentionDate = stamp.RetentionDate.UTC().Format(time.RFC3339)
	}
	if !stamp.ArchiveDate.IsZero() {
		row.ArchiveDate = stamp.ArchiveDate.UTC().Format(time.RFC3339)
	}
}

func addDetailRetention(d *mailDetailJSON, st *objectstore.Store, msgID int64) {
	stamp, err := st.GetMessageRetention(msgID)
	if err != nil {
		return
	}
	d.PolicyTag = stamp.PolicyTag
	d.RetentionDays = stamp.RetentionPeriod
	d.ArchiveTag = stamp.ArchiveTag
	if !stamp.RetentionDate.IsZero() {
		d.RetentionDate = stamp.RetentionDate.UTC().Format(time.RFC3339)
	}
	if !stamp.ArchiveDate.IsZero() {
		d.ArchiveDate = stamp.ArchiveDate.UTC().Format(time.RFC3339)
	}
}
