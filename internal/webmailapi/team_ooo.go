package webmailapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type teamOOOSettingsProvider interface {
	GetTeamOOOSettings() (directory.TeamOOOSettings, bool, error)
}

type teamOOOLeaveStore interface {
	CreateLeaveRequest(in directory.LeaveRequest, maxLeaveDays int) (directory.LeaveRequest, error)
	GetLeaveRequest(id int64) (directory.LeaveRequest, bool, error)
	ListLeaveRequests(f directory.LeaveRequestFilter) ([]directory.LeaveRequest, error)
	DecideLeaveRequest(id int64, nextStatus, decidedBy, note string) (directory.LeaveRequest, bool, error)
	SetLeaveCalendarEventID(id, eventID int64) error
	DomainID(domain string) (int64, bool, error)
}

type teamOOODirSources interface {
	ListDepartmentsForCaller(caller string) ([]string, error)
	ListDepartmentMembers(caller, dept string) ([]directory.GALEntry, error)
	ListVisibleMListsForCaller(caller string) ([]directory.MListInfo, error)
	ListMembers(listname string) ([]string, error)
	ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error)
	GetTeamWorkspace(idOrAddr string) (directory.TeamWorkspace, bool, error)
	GetUserHierarchy(username string) (directory.UserHierarchy, bool, error)
}

type teamOOOSettingsJSON struct {
	Enabled                 bool `json:"enabled"`
	RequireManagerApproval  bool `json:"requireManagerApproval"`
	AutoCreateCalendarEvent bool `json:"autoCreateCalendarEvent"`
	AutoEnableOOF           bool `json:"autoEnableOof"`
	ShowWorkingElsewhere    bool `json:"showWorkingElsewhere"`
	MaxWindowDays           int  `json:"maxWindowDays"`
	MaxMembers              int  `json:"maxMembers"`
	MaxLeaveDays            int  `json:"maxLeaveDays"`
}

type teamOOOSourceItem struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Count int    `json:"count,omitempty"`
}

type teamOOOSourcesJSON struct {
	Departments []teamOOOSourceItem `json:"departments"`
	Groups      []teamOOOSourceItem `json:"groups"`
	Workspaces  []teamOOOSourceItem `json:"workspaces"`
}

type teamOOOEntryJSON struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	LeaveType string `json:"leaveType,omitempty"`
	Status    string `json:"status"`
	StartDate string `json:"startDate"`
	EndDate   string `json:"endDate"`
	Title     string `json:"title,omitempty"`
	Detail    string `json:"detail,omitempty"`
	CanDecide bool   `json:"canDecide,omitempty"`
	RequestID int64  `json:"requestId,omitempty"`
}

type teamOOOMemberRow struct {
	Email       string             `json:"email"`
	DisplayName string             `json:"displayName"`
	Entries     []teamOOOEntryJSON `json:"entries"`
}

type teamOOOBoardJSON struct {
	SourceType string             `json:"sourceType"`
	SourceID   string             `json:"sourceId"`
	StartDate  string             `json:"startDate"`
	EndDate    string             `json:"endDate"`
	Members    []teamOOOMemberRow `json:"members"`
	Truncated  bool               `json:"truncated,omitempty"`
}

type leaveRequestJSON struct {
	ID              int64  `json:"id"`
	UserEmail       string `json:"userEmail"`
	ApproverEmail   string `json:"approverEmail"`
	LeaveType       string `json:"leaveType"`
	StartDate       string `json:"startDate"`
	EndDate         string `json:"endDate"`
	Reason          string `json:"reason"`
	Status          string `json:"status"`
	DecisionNote    string `json:"decisionNote,omitempty"`
	DecidedBy       string `json:"decidedBy,omitempty"`
	CalendarEventID int64  `json:"calendarEventId,omitempty"`
	CreatedAt       int64  `json:"createdAt"`
	DecidedAt       int64  `json:"decidedAt"`
}

type createLeaveBody struct {
	LeaveType string `json:"leaveType"`
	StartDate string `json:"startDate"`
	EndDate   string `json:"endDate"`
	Reason    string `json:"reason"`
}

type decideLeaveBody struct {
	Decision string `json:"decision"`
	Note     string `json:"note"`
}

func (s *Server) effectiveTeamOOOSettings() directory.TeamOOOSettings {
	providers := []any{s.auth, s.accounts}
	for i := range providers {
		p, ok := providers[i].(teamOOOSettingsProvider)
		if !ok {
			continue
		}
		st, found, err := p.GetTeamOOOSettings()
		if err != nil {
			logError("team-ooo-settings-read", err, logging.Fields{})
			return directory.DefaultTeamOOOSettings()
		}
		if found {
			return st
		}
		return directory.DefaultTeamOOOSettings()
	}
	return directory.DefaultTeamOOOSettings()
}

func (s *Server) teamOOOLeaveRepo() (teamOOOLeaveStore, bool) {
	if r, ok := s.auth.(teamOOOLeaveStore); ok {
		return r, true
	}
	if r, ok := s.accounts.(teamOOOLeaveStore); ok {
		return r, true
	}
	return nil, false
}

func (s *Server) teamOOOSourceRepo() (teamOOODirSources, bool) {
	if r, ok := s.auth.(teamOOODirSources); ok {
		return r, true
	}
	if r, ok := s.accounts.(teamOOODirSources); ok {
		return r, true
	}
	return nil, false
}

func toTeamOOOSettingsJSON(st directory.TeamOOOSettings) teamOOOSettingsJSON {
	return teamOOOSettingsJSON{
		Enabled:                 st.Enabled,
		RequireManagerApproval:  st.RequireManagerApproval,
		AutoCreateCalendarEvent: st.AutoCreateCalendarEvent,
		AutoEnableOOF:           st.AutoEnableOOF,
		ShowWorkingElsewhere:    st.ShowWorkingElsewhere,
		MaxWindowDays:           st.MaxWindowDays,
		MaxMembers:              st.MaxMembers,
		MaxLeaveDays:            st.MaxLeaveDays,
	}
}

func toLeaveRequestJSON(lr directory.LeaveRequest) leaveRequestJSON {
	return leaveRequestJSON{
		ID:              lr.ID,
		UserEmail:       lr.UserEmail,
		ApproverEmail:   lr.ApproverEmail,
		LeaveType:       lr.LeaveType,
		StartDate:       lr.StartDate,
		EndDate:         lr.EndDate,
		Reason:          lr.Reason,
		Status:          lr.Status,
		DecisionNote:    lr.DecisionNote,
		DecidedBy:       lr.DecidedBy,
		CalendarEventID: lr.CalendarEventID,
		CreatedAt:       lr.CreatedAt,
		DecidedAt:       lr.DecidedAt,
	}
}

func leaveSummary(leaveType string) string {
	switch leaveType {
	case directory.LeaveTypeSick:
		return "Sick leave"
	case directory.LeaveTypePersonal:
		return "Personal leave"
	case directory.LeaveTypeRemote:
		return "Remote work"
	case directory.LeaveTypeHoliday:
		return "Holiday"
	default:
		return "Out of office (Vacation)"
	}
}

// SyncLeaveCalendarEvent creates a BusyOOF (or BusyWorkingElsewhere for remote)
// all-day calendar event for an approved leave request and optionally enables OOF.
func SyncLeaveCalendarEvent(mailboxPath string, lr directory.LeaveRequest, policy directory.TeamOOOSettings) (int64, error) {
	if strings.TrimSpace(mailboxPath) == "" || !policy.AutoCreateCalendarEvent {
		return 0, nil
	}
	startT, err := directory.ParseLeaveDate(lr.StartDate)
	if err != nil {
		return 0, err
	}
	endT, err := directory.ParseLeaveDate(lr.EndDate)
	if err != nil {
		return 0, err
	}
	endExclusive := endT.Add(24 * time.Hour)
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return 0, err
	}
	defer closeStore(st)
	busy := int(mapi.BusyOOF)
	if lr.LeaveType == directory.LeaveTypeRemote {
		busy = int(mapi.BusyWorkingElsewhere)
	}
	ev := eventJSON{
		Summary:     leaveSummary(lr.LeaveType),
		Description: lr.Reason,
		Start:       startT.Format("2006-01-02"),
		End:         endExclusive.Format("2006-01-02"),
		AllDay:      true,
		BusyStatus:  &busy,
	}
	eventID, err := storeEvent(st, ev, int64(mapi.PrivateFIDCalendar), "")
	if err != nil {
		return 0, err
	}
	if policy.AutoEnableOOF && lr.LeaveType != directory.LeaveTypeRemote {
		enableLeaveOOFWindow(st, startT.Unix(), endExclusive.Unix(), lr.Reason)
	}
	return eventID, nil
}

func enableLeaveOOFWindow(st *objectstore.Store, startUnix, endUnix int64, reason string) {
	cur, err := st.GetOOFSettings()
	if err != nil {
		st.LogSwallowedError("team_ooo.oof_read", err)
		return
	}
	if cur.Enabled && cur.Start > 0 {
		return
	}
	cur.Enabled = true
	cur.Start = startUnix
	cur.End = endUnix
	if strings.TrimSpace(cur.InternalReply) == "" {
		msg := strings.TrimSpace(reason)
		if msg == "" {
			msg = "Out of office"
		}
		cur.InternalReply = msg
	}
	if err := st.SetOOFSettings(cur); err != nil {
		st.LogSwallowedError("team_ooo.oof_write", err)
	}
}

// RemoveLeaveCalendarEvent soft-deletes the calendar event linked to a cancelled leave request.
func RemoveLeaveCalendarEvent(mailboxPath string, eventID int64) error {
	if eventID <= 0 || strings.TrimSpace(mailboxPath) == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return err
	}
	defer closeStore(st)
	if err := st.SoftDeleteObject(eventID); err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		return err
	}
	return nil
}

func (s *Server) handleGetTeamOOOSettingsWebmail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, toTeamOOOSettingsJSON(s.effectiveTeamOOOSettings()))
}

func (s *Server) handleGetTeamOOOSources(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	src, hasSrc := s.teamOOOSourceRepo()
	if !hasSrc {
		writeJSON(w, http.StatusOK, teamOOOSourcesJSON{
			Departments: []teamOOOSourceItem{},
			Groups:      []teamOOOSourceItem{},
			Workspaces:  []teamOOOSourceItem{},
		})
		return
	}
	out := teamOOOSourcesJSON{
		Departments: loadDeptSources(src, c.Email),
		Groups:      loadGroupSources(src, c.Email),
		Workspaces:  loadWorkspaceSources(src, c.Email),
	}
	writeJSON(w, http.StatusOK, out)
}

func loadDeptSources(src teamOOODirSources, caller string) []teamOOOSourceItem {
	depts, err := src.ListDepartmentsForCaller(caller)
	if err != nil {
		logError("team-ooo-depts", err, logging.Fields{"user": caller})
		return []teamOOOSourceItem{}
	}
	out := make([]teamOOOSourceItem, 0, len(depts))
	for i := range depts {
		out = append(out, teamOOOSourceItem{ID: depts[i], Label: depts[i]})
	}
	return out
}

func loadGroupSources(src teamOOODirSources, caller string) []teamOOOSourceItem {
	lists, err := src.ListVisibleMListsForCaller(caller)
	if err != nil {
		logError("team-ooo-groups", err, logging.Fields{"user": caller})
		return []teamOOOSourceItem{}
	}
	out := make([]teamOOOSourceItem, 0, len(lists))
	for i := range lists {
		out = append(out, teamOOOSourceItem{ID: lists[i].Listname, Label: lists[i].Listname})
	}
	return out
}

func loadWorkspaceSources(src teamOOODirSources, caller string) []teamOOOSourceItem {
	wss, err := src.ListTeamWorkspacesForMember(caller)
	if err != nil {
		logError("team-ooo-workspaces", err, logging.Fields{"user": caller})
		return []teamOOOSourceItem{}
	}
	out := make([]teamOOOSourceItem, 0, len(wss))
	for i := range wss {
		if wss[i].Status == directory.WorkspaceStatusArchived {
			continue
		}
		out = append(out, teamOOOSourceItem{ID: wss[i].ID, Label: wss[i].Name, Count: len(wss[i].Members)})
	}
	return out
}

func (s *Server) handleGetTeamOOOBoard(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	policy := s.effectiveTeamOOOSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Team OOO board is disabled by policy"})
		return
	}
	startStr, endStr, startT, endT, err := parseBoardWindow(r, policy.MaxWindowDays)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	srcType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sourceType")))
	srcID := strings.TrimSpace(r.URL.Query().Get("sourceId"))
	members, truncated, err := s.resolveTeamOOOMembers(c.Email, srcType, srcID, policy.MaxMembers)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rows := s.buildTeamOOORows(c.Email, members, startStr, endStr, startT, endT, policy)
	writeJSON(w, http.StatusOK, teamOOOBoardJSON{
		SourceType: srcType,
		SourceID:   srcID,
		StartDate:  startStr,
		EndDate:    endStr,
		Members:    rows,
		Truncated:  truncated,
	})
}

func parseBoardWindow(r *http.Request, maxDays int) (startStr, endStr string, startT, endT time.Time, err error) {
	q := r.URL.Query()
	startStr = strings.TrimSpace(q.Get("start"))
	endStr = strings.TrimSpace(q.Get("end"))
	if startStr == "" || endStr == "" {
		now := time.Now().UTC()
		startT = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		endT = startT.AddDate(0, 0, 13)
		return startT.Format("2006-01-02"), endT.Format("2006-01-02"), startT, endT, nil
	}
	startT, err = directory.ParseLeaveDate(startStr)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, err
	}
	endT, err = directory.ParseLeaveDate(endStr)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, err
	}
	if endT.Before(startT) {
		return "", "", time.Time{}, time.Time{}, errors.New("end date must be on or after start date")
	}
	days := int(endT.Sub(startT)/(24*time.Hour)) + 1
	if days > maxDays {
		return "", "", time.Time{}, time.Time{}, fmt.Errorf("date window exceeds %d days", maxDays)
	}
	return startStr, endStr, startT, endT, nil
}

type teamMemberRef struct {
	email       string
	displayName string
}

func (s *Server) resolveTeamOOOMembers(caller, srcType, srcID string, maxMembers int) ([]teamMemberRef, bool, error) {
	if srcID == "" {
		return nil, false, errors.New("sourceId is required")
	}
	src, hasSrc := s.teamOOOSourceRepo()
	if !hasSrc {
		return []teamMemberRef{}, false, nil
	}
	raw, err := s.lookupSourceMembers(src, caller, srcType, srcID)
	if err != nil {
		return nil, false, err
	}
	return s.filterReachableMembers(caller, raw, maxMembers), len(raw) > maxMembers, nil
}

func (s *Server) lookupSourceMembers(src teamOOODirSources, caller, srcType, srcID string) ([]teamMemberRef, error) {
	switch srcType {
	case "department":
		entries, err := src.ListDepartmentMembers(caller, srcID)
		if err != nil {
			return nil, err
		}
		out := make([]teamMemberRef, 0, len(entries))
		for i := range entries {
			out = append(out, teamMemberRef{email: entries[i].Address, displayName: entries[i].DisplayName})
		}
		return out, nil
	case "group":
		return s.lookupGroupMembers(caller, src, srcID)
	case "workspace":
		return lookupWorkspaceMembers(src, caller, srcID)
	default:
		return nil, errors.New("invalid sourceType")
	}
}

func (s *Server) lookupGroupMembers(caller string, src teamOOODirSources, listAddr string) ([]teamMemberRef, error) {
	if reach, err := directory.MayReach(s.accounts, listAddr, caller); err != nil || !reach {
		return []teamMemberRef{}, nil
	}
	addrs, err := src.ListMembers(listAddr)
	if err != nil {
		return nil, err
	}
	out := make([]teamMemberRef, 0, len(addrs))
	for i := range addrs {
		out = append(out, teamMemberRef{email: addrs[i], displayName: addrs[i]})
	}
	return out, nil
}

func lookupWorkspaceMembers(src teamOOODirSources, caller, wsID string) ([]teamMemberRef, error) {
	ws, found, err := src.GetTeamWorkspace(wsID)
	if err != nil || !found {
		return []teamMemberRef{}, err
	}
	if !isMemberOfWorkspace(ws, caller) {
		return []teamMemberRef{}, nil
	}
	out := make([]teamMemberRef, 0, len(ws.Members))
	for i := range ws.Members {
		out = append(out, teamMemberRef{email: ws.Members[i].Email, displayName: ws.Members[i].Email})
	}
	return out, nil
}

func isMemberOfWorkspace(ws directory.TeamWorkspace, email string) bool {
	for i := range ws.Members {
		if strings.EqualFold(ws.Members[i].Email, email) {
			return true
		}
	}
	return false
}

func (s *Server) filterReachableMembers(caller string, raw []teamMemberRef, maxMembers int) []teamMemberRef {
	seen := make(map[string]bool, len(raw))
	out := make([]teamMemberRef, 0, min(len(raw), maxMembers))
	for i := range raw {
		email := strings.ToLower(strings.TrimSpace(raw[i].email))
		if email == "" || seen[email] {
			continue
		}
		seen[email] = true
		reach, err := directory.MayReach(s.accounts, caller, email)
		if err != nil || !reach {
			continue
		}
		name := strings.TrimSpace(raw[i].displayName)
		if name == "" {
			name = email
		}
		out = append(out, teamMemberRef{email: email, displayName: name})
		if len(out) >= maxMembers {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].email < out[j].email })
	return out
}

func (s *Server) buildTeamOOORows(caller string, members []teamMemberRef, startStr, endStr string, startT, endT time.Time, policy directory.TeamOOOSettings) []teamOOOMemberRow {
	emails := make([]string, 0, len(members))
	for i := range members {
		emails = append(emails, members[i].email)
	}
	leavesByUser := s.loadLeavesByUser(emails, startStr, endStr)
	endExclusive := endT.Add(24 * time.Hour)
	rows := make([]teamOOOMemberRow, 0, len(members))
	for i := range members {
		m := members[i]
		entries, canDetail := s.collectMailboxOOOEntries(caller, m.email, startT, endExclusive, policy)
		entries = append(entries, filterLeaveEntriesForViewer(caller, m.email, leavesByUser[m.email], canDetail)...)
		rows = append(rows, teamOOOMemberRow{
			Email:       m.email,
			DisplayName: m.displayName,
			Entries:     entries,
		})
	}
	return rows
}

func (s *Server) loadLeavesByUser(emails []string, startStr, endStr string) map[string][]directory.LeaveRequest {
	out := make(map[string][]directory.LeaveRequest)
	repo, hasRepo := s.teamOOOLeaveRepo()
	if !hasRepo || len(emails) == 0 {
		return out
	}
	list, err := repo.ListLeaveRequests(directory.LeaveRequestFilter{
		UserEmails: emails,
		StartDate:  startStr,
		EndDate:    endStr,
		Limit:      1000,
	})
	if err != nil {
		logError("team-ooo-leaves", err, nil)
		return out
	}
	for i := range list {
		key := strings.ToLower(list[i].UserEmail)
		out[key] = append(out[key], list[i])
	}
	return out
}

func filterLeaveEntriesForViewer(caller, member string, list []directory.LeaveRequest, canReadAny bool) []teamOOOEntryJSON {
	out := make([]teamOOOEntryJSON, 0, len(list))
	for i := range list {
		if entry, visible := leaveEntryForViewer(caller, member, list[i], canReadAny); visible {
			out = append(out, entry)
		}
	}
	return out
}

func leaveEntryVisible(status string, isSelf, isApprover bool) bool {
	if status == directory.LeaveStatusRejected || status == directory.LeaveStatusCancelled {
		return false
	}
	return status != directory.LeaveStatusPending || isSelf || isApprover
}

func leaveEntryForViewer(caller, member string, lr directory.LeaveRequest, canReadAny bool) (teamOOOEntryJSON, bool) {
	isSelf := strings.EqualFold(caller, member)
	isApprover := lr.ApproverEmail != "" && strings.EqualFold(caller, lr.ApproverEmail)
	if !leaveEntryVisible(lr.Status, isSelf, isApprover) {
		return teamOOOEntryJSON{}, false
	}
	entry := teamOOOEntryJSON{
		ID:        fmt.Sprintf("leave-%d", lr.ID),
		Source:    "leave",
		LeaveType: lr.LeaveType,
		Status:    lr.Status,
		StartDate: lr.StartDate,
		EndDate:   lr.EndDate,
		CanDecide: lr.Status == directory.LeaveStatusPending && isApprover,
		RequestID: lr.ID,
	}
	if isSelf || isApprover || canReadAny {
		entry.Title = leaveSummary(lr.LeaveType)
		entry.Detail = lr.Reason
	}
	return entry, true
}

func (s *Server) collectMailboxOOOEntries(caller, member string, startT, endExclusive time.Time, policy directory.TeamOOOSettings) ([]teamOOOEntryJSON, bool) {
	isSelf := strings.EqualFold(caller, member)
	mbPath, ok := s.accounts.Resolve(member)
	if !ok || strings.TrimSpace(mbPath) == "" {
		return []teamOOOEntryJSON{}, isSelf
	}
	st, ok := openOtherMailbox(mbPath, "team-ooo-open", member)
	if !ok {
		return []teamOOOEntryJSON{}, isSelf
	}
	defer closeStore(st)
	canDetail := isSelf || hasCalendarReadAny(st, caller)
	out := make([]teamOOOEntryJSON, 0)
	out = append(out, readOOFEntry(st, member, startT, endExclusive, canDetail)...)
	out = append(out, readCalendarOOOEntries(st, member, startT, endExclusive, policy.ShowWorkingElsewhere, canDetail)...)
	return out, canDetail
}

func hasCalendarReadAny(st *objectstore.Store, caller string) bool {
	perm, err := st.ResolvePermission(int64(mapi.PrivateFIDCalendar), caller)
	if err != nil {
		return false
	}
	return perm&mapi.FrightsReadAny != 0
}

func readOOFEntry(st *objectstore.Store, member string, startT, endExclusive time.Time, canDetail bool) []teamOOOEntryJSON {
	oof, err := st.GetOOFSettings()
	if err != nil || !oof.Enabled {
		return []teamOOOEntryJSON{}
	}
	if oof.Start <= 0 || oof.End <= 0 {
		return []teamOOOEntryJSON{}
	}
	oStart := time.Unix(oof.Start, 0).UTC()
	oEnd := time.Unix(oof.End, 0).UTC()
	if !oStart.Before(endExclusive) || !oEnd.After(startT) {
		return []teamOOOEntryJSON{}
	}
	entry := teamOOOEntryJSON{
		ID:        "oof-" + member,
		Source:    "oof",
		Status:    "active",
		StartDate: oStart.Format("2006-01-02"),
		EndDate:   inclusiveEndDate(oStart, oEnd),
	}
	if canDetail {
		entry.Title = "Auto-reply (OOF)"
		entry.Detail = oof.InternalReply
	}
	return []teamOOOEntryJSON{entry}
}

func readCalendarOOOEntries(st *objectstore.Store, member string, startT, endExclusive time.Time, showRemote, canDetail bool) []teamOOOEntryJSON {
	events, err := ews.CalendarFreeBusy(st, startT, endExclusive, canDetail)
	if err != nil {
		return []teamOOOEntryJSON{}
	}
	out := make([]teamOOOEntryJSON, 0)
	for i := range events {
		ev := events[i]
		src := calendarOOOSource(ev.Status, showRemote)
		if src == "" {
			continue
		}
		evStart, err1 := time.Parse(time.RFC3339, ev.StartTime)
		evEnd, err2 := time.Parse(time.RFC3339, ev.EndTime)
		if err1 != nil || err2 != nil {
			continue
		}
		item := teamOOOEntryJSON{
			ID:        fmt.Sprintf("cal-%s-%d", member, i),
			Source:    src,
			Status:    "confirmed",
			StartDate: evStart.UTC().Format("2006-01-02"),
			EndDate:   inclusiveEndDate(evStart.UTC(), evEnd.UTC()),
		}
		if canDetail && ev.Details != nil {
			item.Title = ev.Details.Subject
		}
		out = append(out, item)
	}
	return out
}

func calendarOOOSource(status int32, showRemote bool) string {
	if status == mapi.BusyOOF {
		return "calendar_oof"
	}
	if status == mapi.BusyWorkingElsewhere && showRemote {
		return "working_elsewhere"
	}
	return ""
}

func inclusiveEndDate(startT, endExclusive time.Time) string {
	if endExclusive.After(startT) && endExclusive.Hour() == 0 && endExclusive.Minute() == 0 && endExclusive.Second() == 0 {
		last := endExclusive.Add(-time.Second)
		if !last.Before(startT) {
			return last.Format("2006-01-02")
		}
	}
	return endExclusive.Format("2006-01-02")
}

func (s *Server) handleListLeaveRequestsWebmail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	repo, hasRepo := s.teamOOOLeaveRepo()
	if !hasRepo {
		writeJSON(w, http.StatusOK, map[string]any{"requests": []leaveRequestJSON{}})
		return
	}
	filter := directory.LeaveRequestFilter{UserEmails: []string{c.Email}, Limit: 200}
	if strings.EqualFold(r.URL.Query().Get("scope"), "approvals") {
		filter = directory.LeaveRequestFilter{ApproverEmail: c.Email, Limit: 200}
	}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		filter.Status = st
	}
	rows, err := repo.ListLeaveRequests(filter)
	if err != nil {
		logError("team-ooo-list-requests", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list requests"})
		return
	}
	out := make([]leaveRequestJSON, 0, len(rows))
	for i := range rows {
		out = append(out, toLeaveRequestJSON(rows[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": out})
}

func (s *Server) handleCreateLeaveRequestWebmail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	policy := s.effectiveTeamOOOSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Team OOO is disabled by policy"})
		return
	}
	repo, hasRepo := s.teamOOOLeaveRepo()
	if !hasRepo {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "leave requests require SQL directory"})
		return
	}
	var body createLeaveBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	domID, err := resolveUserDomainID(repo, c.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	approver := s.resolveLeaveApprover(c.Email)
	created, err := repo.CreateLeaveRequest(directory.LeaveRequest{
		DomainID:      domID,
		UserEmail:     c.Email,
		ApproverEmail: approver,
		LeaveType:     body.LeaveType,
		StartDate:     body.StartDate,
		EndDate:       body.EndDate,
		Reason:        body.Reason,
	}, policy.MaxLeaveDays)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !policy.RequireManagerApproval {
		created = s.autoApproveLeave(repo, created, policy, c.Email)
	}
	writeJSON(w, http.StatusCreated, toLeaveRequestJSON(created))
}

func resolveUserDomainID(repo teamOOOLeaveStore, email string) (int64, error) {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return 0, errors.New("invalid user email")
	}
	domID, ok, err := repo.DomainID(email[at+1:])
	if err != nil || !ok {
		return 0, errors.New("user domain not found")
	}
	return domID, nil
}

func (s *Server) resolveLeaveApprover(userEmail string) string {
	src, hasSrc := s.teamOOOSourceRepo()
	if !hasSrc {
		return ""
	}
	h, found, err := src.GetUserHierarchy(userEmail)
	if err != nil || !found {
		return ""
	}
	mgr := strings.ToLower(strings.TrimSpace(h.ManagerEmail))
	if mgr == "" || strings.EqualFold(mgr, userEmail) {
		return ""
	}
	return mgr
}

func (s *Server) autoApproveLeave(repo teamOOOLeaveStore, lr directory.LeaveRequest, policy directory.TeamOOOSettings, actor string) directory.LeaveRequest {
	approved, ok, err := repo.DecideLeaveRequest(lr.ID, directory.LeaveStatusApproved, actor, "Auto-approved")
	if err != nil || !ok {
		return lr
	}
	s.syncApprovedLeaveCalendar(repo, &approved, policy)
	return approved
}

func (s *Server) syncApprovedLeaveCalendar(repo teamOOOLeaveStore, lr *directory.LeaveRequest, policy directory.TeamOOOSettings) {
	mbPath, ok := s.accounts.Resolve(lr.UserEmail)
	if !ok {
		return
	}
	eventID, err := SyncLeaveCalendarEvent(mbPath, *lr, policy)
	if err != nil {
		logError("team-ooo-sync-cal", err, logging.Fields{"request_id": lr.ID})
		return
	}
	if eventID > 0 {
		lr.CalendarEventID = eventID
		if sErr := repo.SetLeaveCalendarEventID(lr.ID, eventID); sErr != nil {
			logError("team-ooo-save-event-id", sErr, logging.Fields{"request_id": lr.ID})
		}
	}
}

func (s *Server) handleDecideLeaveRequestWebmail(w http.ResponseWriter, r *http.Request) {
	c, repo, id, ok := s.requireLeaveActionContext(w, r)
	if !ok {
		return
	}
	decision, note, ok := decodeLeaveDecision(w, r)
	if !ok {
		return
	}
	cur, found, err := repo.GetLeaveRequest(id)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "leave request not found"})
		return
	}
	if !canDecideLeaveRequest(cur, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the assigned approver can decide this request"})
		return
	}
	s.applyWebmailLeaveDecision(w, repo, cur, c.Email, decision, note)
}

func decodeLeaveDecision(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	var body decideLeaveBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return "", "", false
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	if decision != directory.LeaveStatusApproved && decision != directory.LeaveStatusRejected {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "decision must be approved or rejected"})
		return "", "", false
	}
	return decision, body.Note, true
}

func canDecideLeaveRequest(cur directory.LeaveRequest, caller string) bool {
	return cur.ApproverEmail != "" && strings.EqualFold(cur.ApproverEmail, caller) && !strings.EqualFold(cur.UserEmail, caller)
}

func (s *Server) applyWebmailLeaveDecision(w http.ResponseWriter, repo teamOOOLeaveStore, cur directory.LeaveRequest, actor, decision, note string) {
	updated, ok, err := repo.DecideLeaveRequest(cur.ID, decision, actor, note)
	if errors.Is(err, directory.ErrLeaveInvalidState) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "request is no longer pending"})
		return
	}
	if err != nil || !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update request"})
		return
	}
	if decision == directory.LeaveStatusApproved {
		s.syncApprovedLeaveCalendar(repo, &updated, s.effectiveTeamOOOSettings())
	}
	writeJSON(w, http.StatusOK, toLeaveRequestJSON(updated))
}

func (s *Server) handleCancelLeaveRequestWebmail(w http.ResponseWriter, r *http.Request) {
	c, repo, id, ok := s.requireLeaveActionContext(w, r)
	if !ok {
		return
	}
	cur, found, err := repo.GetLeaveRequest(id)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "leave request not found"})
		return
	}
	if !canCancelLeaveRequest(cur, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	updated, ok, err := repo.DecideLeaveRequest(id, directory.LeaveStatusCancelled, c.Email, "")
	if errors.Is(err, directory.ErrLeaveInvalidState) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "request cannot be cancelled"})
		return
	}
	if err != nil || !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not cancel request"})
		return
	}
	s.removeCancelledLeaveEvent(cur)
	writeJSON(w, http.StatusOK, toLeaveRequestJSON(updated))
}

func canCancelLeaveRequest(cur directory.LeaveRequest, caller string) bool {
	if strings.EqualFold(cur.UserEmail, caller) {
		return true
	}
	return cur.ApproverEmail != "" && strings.EqualFold(cur.ApproverEmail, caller)
}

func (s *Server) removeCancelledLeaveEvent(cur directory.LeaveRequest) {
	if cur.CalendarEventID <= 0 {
		return
	}
	mbPath, foundMB := s.accounts.Resolve(cur.UserEmail)
	if !foundMB {
		return
	}
	if rErr := RemoveLeaveCalendarEvent(mbPath, cur.CalendarEventID); rErr != nil {
		logError("team-ooo-remove-cal", rErr, logging.Fields{"request_id": cur.ID})
	}
}

func (s *Server) requireLeaveActionContext(w http.ResponseWriter, r *http.Request) (sessionClaims, teamOOOLeaveStore, int64, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, 0, false
	}
	repo, hasRepo := s.teamOOOLeaveRepo()
	if !hasRepo {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "leave requests require SQL directory"})
		return sessionClaims{}, nil, 0, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request id"})
		return sessionClaims{}, nil, 0, false
	}
	return c, repo, id, true
}
