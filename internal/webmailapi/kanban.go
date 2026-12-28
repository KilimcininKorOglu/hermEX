package webmailapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type kanbanSettingsProvider interface {
	GetKanbanSettings() (directory.KanbanSettings, bool, error)
}

type kanbanSettingsJSON struct {
	Enabled          bool   `json:"enabled"`
	SyncFollowupFlag bool   `json:"syncFollowupFlag"`
	IncludeFlagged   bool   `json:"includeFlagged"`
	TodoLabel        string `json:"todoLabel"`
	WaitingLabel     string `json:"waitingLabel"`
	DoneLabel        string `json:"doneLabel"`
	MaxItems         int    `json:"maxItems"`
}

type kanbanCardJSON struct {
	ID             string   `json:"id"`
	Folder         string   `json:"folder"`
	Column         string   `json:"column"`
	Subject        string   `json:"subject"`
	From           string   `json:"from"`
	Date           string   `json:"date"`
	Read           bool     `json:"read"`
	Labels         []string `json:"labels"`
	FollowupStatus int32    `json:"followupStatus"`
	FollowupColor  int32    `json:"followupColor,omitempty"`
	FollowupDue    string   `json:"followupDue,omitempty"`
}

type kanbanColumnsJSON struct {
	Todo    []kanbanCardJSON `json:"todo"`
	Waiting []kanbanCardJSON `json:"waiting"`
	Done    []kanbanCardJSON `json:"done"`
}

type kanbanBoardJSON struct {
	Settings  kanbanSettingsJSON `json:"settings"`
	Columns   kanbanColumnsJSON  `json:"columns"`
	Truncated bool               `json:"truncated,omitempty"`
}

type kanbanMoveRequest struct {
	ID     string `json:"id"`
	Column string `json:"column"`
}

func (s *Server) effectiveKanbanSettings() directory.KanbanSettings {
	providers := []any{s.auth, s.accounts}
	for i := range providers {
		p, ok := providers[i].(kanbanSettingsProvider)
		if !ok {
			continue
		}
		st, found, err := p.GetKanbanSettings()
		if err != nil {
			logError("kanban-settings-read", err, logging.Fields{})
			return directory.DefaultKanbanSettings()
		}
		if found {
			return st
		}
		return directory.DefaultKanbanSettings()
	}
	return directory.DefaultKanbanSettings()
}

func toKanbanSettingsJSON(st directory.KanbanSettings) kanbanSettingsJSON {
	return kanbanSettingsJSON{
		Enabled:          st.Enabled,
		SyncFollowupFlag: st.SyncFollowupFlag,
		IncludeFlagged:   st.IncludeFlagged,
		TodoLabel:        st.TodoLabel,
		WaitingLabel:     st.WaitingLabel,
		DoneLabel:        st.DoneLabel,
		MaxItems:         st.MaxItems,
	}
}

func (s *Server) handleGetKanbanSettingsWebmail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, toKanbanSettingsJSON(s.effectiveKanbanSettings()))
}

func (s *Server) handleGetKanbanBoard(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	policy := s.effectiveKanbanSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "follow-up board is disabled by policy"})
		return
	}
	cols, truncated := scanKanbanBoard(mb, policy)
	writeJSON(w, http.StatusOK, kanbanBoardJSON{
		Settings:  toKanbanSettingsJSON(policy),
		Columns:   cols,
		Truncated: truncated,
	})
}

func scanKanbanBoard(mb *mailboxCtx, policy directory.KanbanSettings) (kanbanColumnsJSON, bool) {
	cols := kanbanColumnsJSON{
		Todo:    []kanbanCardJSON{},
		Waiting: []kanbanCardJSON{},
		Done:    []kanbanCardJSON{},
	}
	fids := kanbanFolderIDs(mb)
	total := 0
	for i := range fids {
		added, capped := appendFolderKanbanCards(mb.st, fids[i], policy, &cols, policy.MaxItems-total)
		total += added
		if capped {
			return cols, true
		}
	}
	sortKanbanCards(cols.Todo)
	sortKanbanCards(cols.Waiting)
	sortKanbanCards(cols.Done)
	return cols, false
}

func kanbanFolderIDs(mb *mailboxCtx) []int64 {
	candidates := []int64{
		int64(mapi.PrivateFIDInbox),
		int64(mapi.PrivateFIDArchive),
		int64(mapi.PrivateFIDSentItems),
	}
	_, rssIDs, rssErr := mb.st.RSSFolderIDs()
	if rssErr != nil {
		mb.st.LogSwallowedError("kanban.rss_ids", rssErr)
	}
	if custom, err := userFolders(mb.st); err == nil {
		for i := range custom {
			if rssIDs[custom[i].ID] {
				continue
			}
			candidates = append(candidates, custom[i].ID)
		}
	}
	if !mb.shared {
		return candidates
	}
	allowed := make([]int64, 0, len(candidates))
	for i := range candidates {
		perm, err := mb.st.ResolvePermission(candidates[i], mb.user)
		if err == nil && perm&mapi.FrightsReadAny != 0 {
			allowed = append(allowed, candidates[i])
		}
	}
	return allowed
}

func appendFolderKanbanCards(st *objectstore.Store, fid int64, policy directory.KanbanSettings, cols *kanbanColumnsJSON, remaining int) (int, bool) {
	if remaining <= 0 {
		return 0, true
	}
	msgs, err := st.ListMessages(fid)
	if err != nil || len(msgs) == 0 {
		return 0, false
	}
	ids := make([]int64, len(msgs))
	for i := range msgs {
		ids[i] = msgs[i].ID
	}
	labelsByID, lErr := st.CategoriesOf(ids)
	if lErr != nil {
		st.LogSwallowedError("kanban.labels", lErr)
	}
	slug := slugOf(fid)
	added := 0
	for i := range msgs {
		card, matched := buildKanbanCard(st, slug, msgs[i], labelsByID[msgs[i].ID], policy)
		if !matched {
			continue
		}
		if added >= remaining {
			return added, true
		}
		pushKanbanCard(cols, card)
		added++
	}
	return added, false
}

func buildKanbanCard(st *objectstore.Store, folderSlug string, m objectstore.MessageInfo, labels []string, policy directory.KanbanSettings) (kanbanCardJSON, bool) {
	flag, fErr := st.GetFollowupFlag(m.ID)
	if fErr != nil {
		st.LogSwallowedError("kanban.followup", fErr)
	}
	col := classifyKanbanColumn(labels, flag.Status, policy)
	if col == "" {
		return kanbanCardJSON{}, false
	}
	props, pErr := st.GetMessageProperties(m.ID, mapi.PrSubject, mapi.PrSenderName, mapi.PrSenderEmailAddress)
	if pErr != nil {
		st.LogSwallowedError("kanban.props", pErr)
	}
	cardLabels := labels
	if cardLabels == nil {
		cardLabels = []string{}
	}
	due := ""
	if !flag.DueBy.IsZero() {
		due = flag.DueBy.UTC().Format(time.RFC3339)
	}
	return kanbanCardJSON{
		ID:             messageID(folderSlug, m.UID),
		Folder:         folderSlug,
		Column:         col,
		Subject:        propStr(props, mapi.PrSubject),
		From:           senderDisplayOf(props),
		Date:           m.InternalDate.UTC().Format(time.RFC3339),
		Read:           m.Flags&objectstore.FlagSeen != 0,
		Labels:         cardLabels,
		FollowupStatus: flag.Status,
		FollowupColor:  flag.Color,
		FollowupDue:    due,
	}, true
}

func senderDisplayOf(props mapi.PropertyValues) string {
	name := strings.TrimSpace(propStr(props, mapi.PrSenderName))
	addr := strings.TrimSpace(propStr(props, mapi.PrSenderEmailAddress))
	if name != "" && addr != "" && !strings.EqualFold(name, addr) {
		return name + " <" + addr + ">"
	}
	if name != "" {
		return name
	}
	return addr
}

func classifyKanbanColumn(labels []string, flagStatus int32, policy directory.KanbanSettings) string {
	if hasLabelFold(labels, policy.DoneLabel) {
		return "done"
	}
	if hasLabelFold(labels, policy.WaitingLabel) {
		return "waiting"
	}
	if hasLabelFold(labels, policy.TodoLabel) {
		return "todo"
	}
	if policy.IncludeFlagged && flagStatus == objectstore.FlagStatusFlagged {
		return "todo"
	}
	return ""
}

func hasLabelFold(labels []string, want string) bool {
	for i := range labels {
		if strings.EqualFold(strings.TrimSpace(labels[i]), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func pushKanbanCard(cols *kanbanColumnsJSON, card kanbanCardJSON) {
	switch card.Column {
	case "waiting":
		cols.Waiting = append(cols.Waiting, card)
	case "done":
		cols.Done = append(cols.Done, card)
	default:
		cols.Todo = append(cols.Todo, card)
	}
}

func sortKanbanCards(cards []kanbanCardJSON) {
	sort.SliceStable(cards, func(i, j int) bool {
		return cards[i].Date > cards[j].Date
	})
}

func validKanbanColumn(col string) bool {
	return col == "todo" || col == "waiting" || col == "done" || col == "none"
}

func (s *Server) handleMoveKanbanCard(w http.ResponseWriter, r *http.Request) {
	policy := s.effectiveKanbanSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "follow-up board is disabled by policy"})
		return
	}
	var req kanbanMoveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	col := strings.ToLower(strings.TrimSpace(req.Column))
	if !validKanbanColumn(col) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid column"})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !rejectReadOnlyKanbanFolder(w, mb.st, fid) {
		return
	}
	s.applyKanbanMove(w, mb.st, fid, uid, req.ID, col, policy)
}

func rejectReadOnlyKanbanFolder(w http.ResponseWriter, st *objectstore.Store, fid int64) bool {
	isRSS, err := st.IsRSSFolder(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect folder"})
		return false
	}
	if isRSS {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "folder is read-only"})
		return false
	}
	return true
}

func (s *Server) applyKanbanMove(w http.ResponseWriter, st *objectstore.Store, fid int64, uid uint32, id, col string, policy directory.KanbanSettings) {
	info, err := st.MessageByUID(fid, uid)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load message"})
		return
	}
	existing, cErr := st.GetCategories(info.ID)
	if cErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read labels"})
		return
	}
	nextLabels := syncBoardLabels(existing, col, policy)
	if sErr := st.SetCategories(info.ID, nextLabels); sErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save labels"})
		return
	}
	flagStatus := syncBoardFollowupFlag(st, info.ID, col, policy.SyncFollowupFlag)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"id":         id,
		"column":     col,
		"labels":     nextLabels,
		"flagStatus": flagStatus,
	})
}

func syncBoardLabels(existing []string, col string, policy directory.KanbanSettings) []string {
	out := make([]string, 0, len(existing)+1)
	for i := range existing {
		lbl := strings.TrimSpace(existing[i])
		if lbl == "" || isBoardLabel(lbl, policy) {
			continue
		}
		out = append(out, existing[i])
	}
	switch col {
	case "todo":
		out = append(out, policy.TodoLabel)
	case "waiting":
		out = append(out, policy.WaitingLabel)
	case "done":
		out = append(out, policy.DoneLabel)
	}
	return out
}

func isBoardLabel(lbl string, policy directory.KanbanSettings) bool {
	return strings.EqualFold(lbl, policy.TodoLabel) ||
		strings.EqualFold(lbl, policy.WaitingLabel) ||
		strings.EqualFold(lbl, policy.DoneLabel)
}

func syncBoardFollowupFlag(st *objectstore.Store, msgID int64, col string, enabled bool) int32 {
	cur, err := st.GetFollowupFlag(msgID)
	if err != nil {
		st.LogSwallowedError("kanban.flag_read", err)
	}
	if !enabled {
		return cur.Status
	}
	if col == "none" {
		if cErr := st.ClearFollowupFlag(msgID); cErr != nil {
			st.LogSwallowedError("kanban.flag_clear", cErr)
		}
		return objectstore.FlagStatusNone
	}
	next := targetBoardFlag(cur, col)
	if sErr := st.SetFollowupFlag(msgID, next); sErr != nil {
		st.LogSwallowedError("kanban.flag_write", sErr)
		return cur.Status
	}
	return next.Status
}

func targetBoardFlag(cur objectstore.FollowupFlag, col string) objectstore.FollowupFlag {
	next := cur
	if col == "done" {
		next.Status = objectstore.FlagStatusComplete
		next.Complete = time.Now().UTC()
		return next
	}
	next.Status = objectstore.FlagStatusFlagged
	if next.Color == 0 {
		if col == "waiting" {
			next.Color = objectstore.FlagColorYellow
		} else {
			next.Color = objectstore.FlagColorRed
		}
	}
	return next
}
