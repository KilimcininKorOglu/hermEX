package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Policy bounds and defaults for the Team OOO Overlay Board and leave approval flow.
const (
	DefaultTeamOOOMaxWindowDays = 92
	MinTeamOOOMaxWindowDays     = 7
	MaxTeamOOOMaxWindowDays     = 366
	DefaultTeamOOOMaxMembers    = 50
	MinTeamOOOMaxMembers        = 1
	MaxTeamOOOMaxMembers        = 200
	DefaultTeamOOOMaxLeaveDays  = 60
	MinTeamOOOMaxLeaveDays      = 1
	MaxTeamOOOMaxLeaveDays      = 366

	LeaveTypeVacation = "vacation"
	LeaveTypeSick     = "sick"
	LeaveTypePersonal = "personal"
	LeaveTypeRemote   = "remote"
	LeaveTypeHoliday  = "holiday"

	LeaveStatusPending   = "pending"
	LeaveStatusApproved  = "approved"
	LeaveStatusRejected  = "rejected"
	LeaveStatusCancelled = "cancelled"
)

// ErrLeaveInvalidState signals a transition disallowed by the request's current status.
var ErrLeaveInvalidState = errors.New("directory: leave request cannot transition from current status")

// TeamOOOSettings stores operator policy for Team OOO boards and leave requests.
type TeamOOOSettings struct {
	Enabled                 bool  `json:"enabled"`
	RequireManagerApproval  bool  `json:"require_manager_approval"`
	AutoCreateCalendarEvent bool  `json:"auto_create_calendar_event"`
	AutoEnableOOF           bool  `json:"auto_enable_oof"`
	ShowWorkingElsewhere    bool  `json:"show_working_elsewhere"`
	MaxWindowDays           int   `json:"max_window_days"`
	MaxMembers              int   `json:"max_members"`
	MaxLeaveDays            int   `json:"max_leave_days"`
	UpdatedAt               int64 `json:"updated_at"`
}

// LeaveRequest represents one user leave or remote-work request record.
type LeaveRequest struct {
	ID              int64  `json:"id"`
	DomainID        int64  `json:"domain_id"`
	UserEmail       string `json:"user_email"`
	ApproverEmail   string `json:"approver_email"`
	LeaveType       string `json:"leave_type"`
	StartDate       string `json:"start_date"`
	EndDate         string `json:"end_date"`
	Reason          string `json:"reason"`
	Status          string `json:"status"`
	DecisionNote    string `json:"decision_note"`
	DecidedBy       string `json:"decided_by"`
	CalendarEventID int64  `json:"calendar_event_id"`
	CreatedAt       int64  `json:"created_at"`
	DecidedAt       int64  `json:"decided_at"`
}

// LeaveRequestFilter narrows leave request queries.
type LeaveRequestFilter struct {
	DomainID      int64
	DomainIDs     []int64
	UserEmails    []string
	ApproverEmail string
	Status        string
	StartDate     string
	EndDate       string
	Limit         int
}

// DefaultTeamOOOSettings returns the built-in policy active before an operator saves overrides.
func DefaultTeamOOOSettings() TeamOOOSettings {
	return TeamOOOSettings{
		Enabled:                 true,
		RequireManagerApproval:  true,
		AutoCreateCalendarEvent: true,
		AutoEnableOOF:           false,
		ShowWorkingElsewhere:    true,
		MaxWindowDays:           DefaultTeamOOOMaxWindowDays,
		MaxMembers:              DefaultTeamOOOMaxMembers,
		MaxLeaveDays:            DefaultTeamOOOMaxLeaveDays,
	}
}

// ValidateTeamOOOSettings checks numeric policy bounds.
func ValidateTeamOOOSettings(s TeamOOOSettings) error {
	if s.MaxWindowDays < MinTeamOOOMaxWindowDays || s.MaxWindowDays > MaxTeamOOOMaxWindowDays {
		return fmt.Errorf("directory: max_window_days must be between %d and %d", MinTeamOOOMaxWindowDays, MaxTeamOOOMaxWindowDays)
	}
	if s.MaxMembers < MinTeamOOOMaxMembers || s.MaxMembers > MaxTeamOOOMaxMembers {
		return fmt.Errorf("directory: max_members must be between %d and %d", MinTeamOOOMaxMembers, MaxTeamOOOMaxMembers)
	}
	if s.MaxLeaveDays < MinTeamOOOMaxLeaveDays || s.MaxLeaveDays > MaxTeamOOOMaxLeaveDays {
		return fmt.Errorf("directory: max_leave_days must be between %d and %d", MinTeamOOOMaxLeaveDays, MaxTeamOOOMaxLeaveDays)
	}
	return nil
}

// ValidLeaveType reports whether t is a supported leave request category.
func ValidLeaveType(t string) bool {
	switch t {
	case LeaveTypeVacation, LeaveTypeSick, LeaveTypePersonal, LeaveTypeRemote, LeaveTypeHoliday:
		return true
	default:
		return false
	}
}

// ParseLeaveDate parses a YYYY-MM-DD calendar date in UTC.
func ParseLeaveDate(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("directory: invalid date %q (want YYYY-MM-DD)", raw)
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("directory: invalid date %q (want YYYY-MM-DD)", raw)
	}
	return t.UTC(), nil
}

// GetTeamOOOSettings reads the global Team OOO policy row.
func (d *SQLDirectory) GetTeamOOOSettings() (TeamOOOSettings, bool, error) {
	var s TeamOOOSettings
	err := d.db.QueryRow(
		`SELECT enabled, require_manager_approval, auto_create_calendar_event, auto_enable_oof,
		        show_working_elsewhere, max_window_days, max_members, max_leave_days, updated_at
		   FROM team_ooo_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.RequireManagerApproval, &s.AutoCreateCalendarEvent, &s.AutoEnableOOF,
		&s.ShowWorkingElsewhere, &s.MaxWindowDays, &s.MaxMembers, &s.MaxLeaveDays, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultTeamOOOSettings(), false, nil
	}
	if err != nil {
		return DefaultTeamOOOSettings(), false, err
	}
	return s, true, nil
}

// SetTeamOOOSettings validates and upserts the global Team OOO policy row.
func (d *SQLDirectory) SetTeamOOOSettings(s TeamOOOSettings) error {
	if err := ValidateTeamOOOSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO team_ooo_settings (
		   id, enabled, require_manager_approval, auto_create_calendar_event, auto_enable_oof,
		   show_working_elsewhere, max_window_days, max_members, max_leave_days, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   require_manager_approval = VALUES(require_manager_approval),
		   auto_create_calendar_event = VALUES(auto_create_calendar_event),
		   auto_enable_oof = VALUES(auto_enable_oof),
		   show_working_elsewhere = VALUES(show_working_elsewhere),
		   max_window_days = VALUES(max_window_days),
		   max_members = VALUES(max_members),
		   max_leave_days = VALUES(max_leave_days),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.RequireManagerApproval, s.AutoCreateCalendarEvent, s.AutoEnableOOF,
		s.ShowWorkingElsewhere, s.MaxWindowDays, s.MaxMembers, s.MaxLeaveDays, time.Now().Unix(),
	)
	return err
}

func validateNewLeaveRequest(in LeaveRequest, maxLeaveDays int) (LeaveRequest, error) {
	out := in
	out.UserEmail = strings.ToLower(strings.TrimSpace(in.UserEmail))
	out.ApproverEmail = strings.ToLower(strings.TrimSpace(in.ApproverEmail))
	out.LeaveType = strings.ToLower(strings.TrimSpace(in.LeaveType))
	out.Reason = capString(strings.TrimSpace(in.Reason), 500)
	if out.UserEmail == "" || out.DomainID <= 0 {
		return LeaveRequest{}, errors.New("directory: user_email and domain_id are required")
	}
	if out.LeaveType == "" {
		out.LeaveType = LeaveTypeVacation
	}
	if !ValidLeaveType(out.LeaveType) {
		return LeaveRequest{}, fmt.Errorf("directory: invalid leave_type %q", out.LeaveType)
	}
	if err := validateLeaveDateRange(out.StartDate, out.EndDate, maxLeaveDays); err != nil {
		return LeaveRequest{}, err
	}
	out.Status = LeaveStatusPending
	return out, nil
}

func validateLeaveDateRange(startRaw, endRaw string, maxLeaveDays int) error {
	startT, err := ParseLeaveDate(startRaw)
	if err != nil {
		return err
	}
	endT, err := ParseLeaveDate(endRaw)
	if err != nil {
		return err
	}
	if endT.Before(startT) {
		return errors.New("directory: end_date must be on or after start_date")
	}
	days := int(endT.Sub(startT)/(24*time.Hour)) + 1
	if maxLeaveDays > 0 && days > maxLeaveDays {
		return fmt.Errorf("directory: leave duration (%d days) exceeds maximum (%d days)", days, maxLeaveDays)
	}
	return nil
}

// CreateLeaveRequest validates and inserts a new pending leave request.
func (d *SQLDirectory) CreateLeaveRequest(in LeaveRequest, maxLeaveDays int) (LeaveRequest, error) {
	lr, err := validateNewLeaveRequest(in, maxLeaveDays)
	if err != nil {
		return LeaveRequest{}, err
	}
	lr.CreatedAt = time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO leave_requests (
		   domain_id, user_email, approver_email, leave_type, start_date, end_date,
		   reason, status, decision_note, decided_by, calendar_event_id, created_at, decided_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', 0, ?, 0)`,
		lr.DomainID, lr.UserEmail, lr.ApproverEmail, lr.LeaveType, lr.StartDate, lr.EndDate,
		lr.Reason, lr.Status, lr.CreatedAt,
	)
	if err != nil {
		return LeaveRequest{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return LeaveRequest{}, err
	}
	lr.ID = id
	return lr, nil
}

const selectLeaveCols = `id, domain_id, user_email, approver_email, leave_type, start_date, end_date,
	reason, status, decision_note, decided_by, calendar_event_id, created_at, decided_at`

func scanLeaveRequest(rs rowScanner) (LeaveRequest, error) {
	var lr LeaveRequest
	err := rs.Scan(
		&lr.ID, &lr.DomainID, &lr.UserEmail, &lr.ApproverEmail, &lr.LeaveType,
		&lr.StartDate, &lr.EndDate, &lr.Reason, &lr.Status, &lr.DecisionNote,
		&lr.DecidedBy, &lr.CalendarEventID, &lr.CreatedAt, &lr.DecidedAt,
	)
	return lr, err
}

// GetLeaveRequest loads one leave request by primary key.
func (d *SQLDirectory) GetLeaveRequest(id int64) (LeaveRequest, bool, error) {
	lr, err := scanLeaveRequest(d.db.QueryRow(
		`SELECT `+selectLeaveCols+` FROM leave_requests WHERE id = ?`, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return LeaveRequest{}, false, nil
	}
	if err != nil {
		return LeaveRequest{}, false, err
	}
	return lr, true, nil
}

func buildLeaveWhere(f LeaveRequestFilter) (string, []any) {
	var conds []string
	var args []any
	conds, args = appendLeaveScopeConds(conds, args, f)
	conds, args = appendLeaveAttrConds(conds, args, f)
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func appendLeaveScopeConds(conds []string, args []any, f LeaveRequestFilter) ([]string, []any) {
	if f.DomainID > 0 {
		conds = append(conds, "domain_id = ?")
		args = append(args, f.DomainID)
	}
	if len(f.DomainIDs) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.DomainIDs)), ",")
		conds = append(conds, "domain_id IN ("+ph+")")
		for i := range f.DomainIDs {
			args = append(args, f.DomainIDs[i])
		}
	}
	if len(f.UserEmails) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.UserEmails)), ",")
		conds = append(conds, "LOWER(user_email) IN ("+ph+")")
		for i := range f.UserEmails {
			args = append(args, strings.ToLower(strings.TrimSpace(f.UserEmails[i])))
		}
	}
	return conds, args
}

func appendLeaveAttrConds(conds []string, args []any, f LeaveRequestFilter) ([]string, []any) {
	if app := strings.ToLower(strings.TrimSpace(f.ApproverEmail)); app != "" {
		conds = append(conds, "LOWER(approver_email) = ?")
		args = append(args, app)
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	if f.StartDate != "" && f.EndDate != "" {
		conds = append(conds, "start_date <= ? AND end_date >= ?")
		args = append(args, f.EndDate, f.StartDate)
	}
	return conds, args
}

// ListLeaveRequests returns leave requests matching filter ordered by start_date descending.
func (d *SQLDirectory) ListLeaveRequests(f LeaveRequestFilter) (out []LeaveRequest, err error) {
	where, args := buildLeaveWhere(f)
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		// #nosec G202 -- selectLeaveCols and where are static literals; values are parameterized
		`SELECT `+selectLeaveCols+` FROM leave_requests`+where+` ORDER BY start_date DESC, id DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]LeaveRequest, 0)
	for rows.Next() {
		lr, sErr := scanLeaveRequest(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, lr)
	}
	return out, rows.Err()
}

// DecideLeaveRequest transitions a leave request atomically to approved, rejected, or cancelled.
func (d *SQLDirectory) DecideLeaveRequest(id int64, nextStatus, decidedBy, note string) (LeaveRequest, bool, error) {
	st := strings.ToLower(strings.TrimSpace(nextStatus))
	actor := strings.ToLower(strings.TrimSpace(decidedBy))
	cleanNote := capString(strings.TrimSpace(note), 500)
	now := time.Now().UTC().Unix()
	var res sql.Result
	var err error
	switch st {
	case LeaveStatusApproved, LeaveStatusRejected:
		res, err = d.db.Exec(
			`UPDATE leave_requests SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
			  WHERE id = ? AND status = ?`,
			st, actor, cleanNote, now, id, LeaveStatusPending,
		)
	case LeaveStatusCancelled:
		res, err = d.db.Exec(
			`UPDATE leave_requests SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
			  WHERE id = ? AND status IN (?, ?)`,
			st, actor, cleanNote, now, id, LeaveStatusPending, LeaveStatusApproved,
		)
	default:
		return LeaveRequest{}, false, fmt.Errorf("directory: invalid leave decision %q", nextStatus)
	}
	if err != nil {
		return LeaveRequest{}, false, err
	}
	aff, err := res.RowsAffected()
	if err != nil {
		return LeaveRequest{}, false, err
	}
	if aff == 0 {
		_, found, gErr := d.GetLeaveRequest(id)
		if gErr != nil {
			return LeaveRequest{}, false, gErr
		}
		if !found {
			return LeaveRequest{}, false, nil
		}
		return LeaveRequest{}, true, ErrLeaveInvalidState
	}
	return d.GetLeaveRequest(id)
}

// SetLeaveCalendarEventID stores or clears the linked mailbox calendar event ID.
func (d *SQLDirectory) SetLeaveCalendarEventID(id, eventID int64) error {
	_, err := d.db.Exec(`UPDATE leave_requests SET calendar_event_id = ? WHERE id = ?`, eventID, id)
	return err
}

// ListDepartmentsForCaller returns distinct department names visible in caller's org/ABP scope.
func (d *SQLDirectory) ListDepartmentsForCaller(caller string) ([]string, error) {
	seen := make(map[string]string)
	entries, err := d.SearchGAL(caller, "", 50000, HideFromGAL)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		props, pErr := d.GetUserProperties(entries[i].Address)
		if pErr != nil {
			continue
		}
		if dept := strings.TrimSpace(props[0x3A18001F]); dept != "" {
			seen[strings.ToLower(dept)] = dept
		}
	}
	if tree, hErr := d.BuildHABTree(caller); hErr == nil {
		collectHABDeptNames(tree.Departments, seen)
	}
	out := make([]string, 0, len(seen))
	for _, name := range seen {
		out = append(out, name)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out, nil
}

func collectHABDeptNames(nodes []*HABTreeNode, seen map[string]string) {
	for i := range nodes {
		if n := strings.TrimSpace(nodes[i].Name); n != "" {
			seen[strings.ToLower(n)] = n
		}
		collectHABDeptNames(nodes[i].Children, seen)
	}
}

// ListDepartmentMembers returns visible GAL users matching dept by attribute or HAB group name.
func (d *SQLDirectory) ListDepartmentMembers(caller, dept string) ([]GALEntry, error) {
	want := strings.ToLower(strings.TrimSpace(dept))
	if want == "" {
		return []GALEntry{}, nil
	}
	entries, err := d.SearchGAL(caller, "", 50000, HideFromGAL)
	if err != nil {
		return nil, err
	}
	byEmail := make(map[string]GALEntry, len(entries))
	picked := make(map[string]GALEntry)
	for i := range entries {
		low := strings.ToLower(strings.TrimSpace(entries[i].Address))
		byEmail[low] = entries[i]
		props, pErr := d.GetUserProperties(entries[i].Address)
		if pErr == nil && strings.EqualFold(strings.TrimSpace(props[0x3A18001F]), want) {
			picked[low] = entries[i]
		}
	}
	if tree, hErr := d.BuildHABTree(caller); hErr == nil {
		collectHABDeptMembers(tree.Departments, want, byEmail, picked)
	}
	out := make([]GALEntry, 0, len(picked))
	for _, e := range picked {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Address) < strings.ToLower(out[j].Address) })
	return out, nil
}

func collectHABDeptMembers(nodes []*HABTreeNode, want string, byEmail, picked map[string]GALEntry) {
	for i := range nodes {
		if strings.EqualFold(strings.TrimSpace(nodes[i].Name), want) {
			for j := range nodes[i].Members {
				low := strings.ToLower(strings.TrimSpace(nodes[i].Members[j].Email))
				if entry, ok := byEmail[low]; ok {
					picked[low] = entry
				}
			}
		}
		collectHABDeptMembers(nodes[i].Children, want, byEmail, picked)
	}
}

// ListVisibleMListsForCaller returns mailing lists in the caller's domain or organization scope.
func (d *SQLDirectory) ListVisibleMListsForCaller(caller string) ([]MListInfo, error) {
	row, found, err := d.scopeRow(caller)
	if err != nil || !found {
		return []MListInfo{}, err
	}
	domIDs := []int64{row.domainID}
	if row.orgID > 0 {
		if orgDoms, oErr := d.orgDomainIDs(row.orgID); oErr == nil && len(orgDoms) > 0 {
			domIDs = orgDoms
		}
	}
	out := make([]MListInfo, 0)
	for i := range domIDs {
		lists, lErr := d.ListMListsInDomain(domIDs[i])
		if lErr != nil {
			return nil, lErr
		}
		out = append(out, lists...)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Listname) < strings.ToLower(out[j].Listname) })
	return out, nil
}

func (d *SQLDirectory) orgDomainIDs(orgID int64) (out []int64, err error) {
	rows, err := d.db.Query(`SELECT id FROM domains WHERE org_id = ?`, orgID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			return nil, sErr
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
