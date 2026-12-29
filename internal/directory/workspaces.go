package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Team workspace role, status, and category constants.
const (
	WorkspaceRoleOwner  = "owner"
	WorkspaceRoleMember = "member"
	WorkspaceRoleViewer = "viewer"

	WorkspaceStatusActive   = "active"
	WorkspaceStatusArchived = "archived"

	WorkspaceCategoryProject = "project"
	WorkspaceCategoryClient  = "client"
	WorkspaceCategoryTeam    = "team"
)

// ErrWorkspaceNotFound signals a missing team workspace record.
var ErrWorkspaceNotFound = errors.New("directory: team workspace not found")

var reWorkspaceSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$|^[a-z0-9]$`)

// TeamWorkspace groups a shared mailbox, calendar, contacts, and tasks under one identity.
type TeamWorkspace struct {
	ID            string                `json:"id"`
	DomainID      int64                 `json:"domain_id"`
	DomainName    string                `json:"domain_name"`
	Address       string                `json:"address"`
	Name          string                `json:"name"`
	Slug          string                `json:"slug"`
	Category      string                `json:"category"`
	ClientName    string                `json:"client_name"`
	Description   string                `json:"description"`
	Status        string                `json:"status"`
	CopyToMembers bool                  `json:"copy_to_members"`
	MemberSendAs  bool                  `json:"member_send_as"`
	AutoSentCopy  bool                  `json:"auto_sent_copy"`
	CreatedBy     string                `json:"created_by"`
	CreatedAt     int64                 `json:"created_at"`
	UpdatedAt     int64                 `json:"updated_at"`
	ArchivedAt    int64                 `json:"archived_at"`
	Members       []TeamWorkspaceMember `json:"members"`
	CallerRole    string                `json:"caller_role,omitempty"`
}

// TeamWorkspaceMember describes one user's membership and role in a workspace.
type TeamWorkspaceMember struct {
	WorkspaceID string `json:"workspace_id,omitempty"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	CopyInbox   bool   `json:"copy_inbox"`
	AddedBy     string `json:"added_by,omitempty"`
	AddedAt     int64  `json:"added_at,omitempty"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
}

// TeamWorkspaceFilter narrows workspace listing queries by scope and status.
type TeamWorkspaceFilter struct {
	All       bool
	DomainIDs []int64
	Status    string
	Category  string
	Query     string
	Limit     int
}

// TeamWorkspaceUpdate carries mutable metadata and policy flags for a workspace.
type TeamWorkspaceUpdate struct {
	Name          *string
	Category      *string
	ClientName    *string
	Description   *string
	CopyToMembers *bool
	MemberSendAs  *bool
	AutoSentCopy  *bool
}

func newWorkspaceID() (string, error) {
	buf := make([]byte, 16)
	n, err := rand.Read(buf)
	if err != nil {
		return "", err
	}
	if n != len(buf) {
		return "", errors.New("directory: short random read for workspace id")
	}
	return "ws_" + hex.EncodeToString(buf), nil
}

func validWorkspaceRole(role string) bool {
	return role == WorkspaceRoleOwner || role == WorkspaceRoleMember || role == WorkspaceRoleViewer
}

func validWorkspaceStatus(status string) bool {
	return status == WorkspaceStatusActive || status == WorkspaceStatusArchived
}

func validWorkspaceCategory(cat string) bool {
	return cat == WorkspaceCategoryProject || cat == WorkspaceCategoryClient || cat == WorkspaceCategoryTeam
}

func normalizeWorkspaceSlug(raw string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if !reWorkspaceSlug.MatchString(slug) {
		return "", fmt.Errorf("directory: invalid workspace slug %q", raw)
	}
	return slug, nil
}

func normalizeWorkspaceMembers(in []TeamWorkspaceMember, actor string, now int64) ([]TeamWorkspaceMember, error) {
	seen := make(map[string]int, len(in))
	out := make([]TeamWorkspaceMember, 0, len(in))
	for i := range in {
		email := strings.ToLower(strings.TrimSpace(in[i].Email))
		if email == "" || !strings.Contains(email, "@") {
			return nil, fmt.Errorf("directory: invalid workspace member email %q", in[i].Email)
		}
		role := strings.ToLower(strings.TrimSpace(in[i].Role))
		if role == "" {
			role = WorkspaceRoleMember
		}
		if !validWorkspaceRole(role) {
			return nil, fmt.Errorf("directory: invalid workspace role %q", in[i].Role)
		}
		m := TeamWorkspaceMember{
			Email:     email,
			Role:      role,
			CopyInbox: in[i].CopyInbox,
			AddedBy:   actor,
			AddedAt:   now,
			UpdatedAt: now,
		}
		if idx, dup := seen[email]; dup {
			out[idx] = m
			continue
		}
		seen[email] = len(out)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

func resolveWorkspaceAddress(ws *TeamWorkspace) error {
	ws.DomainName = strings.ToLower(strings.TrimSpace(ws.DomainName))
	ws.Address = strings.ToLower(strings.TrimSpace(ws.Address))
	if ws.Slug == "" && ws.Address != "" {
		if at := strings.IndexByte(ws.Address, '@'); at > 0 {
			ws.Slug = ws.Address[:at]
			if ws.DomainName == "" {
				ws.DomainName = ws.Address[at+1:]
			}
		}
	}
	slug, err := normalizeWorkspaceSlug(ws.Slug)
	if err != nil {
		return err
	}
	ws.Slug = slug
	if ws.Address == "" {
		if ws.DomainName == "" {
			return errors.New("directory: workspace domain_name or address is required")
		}
		ws.Address = slug + "@" + ws.DomainName
		return nil
	}
	at := strings.LastIndexByte(ws.Address, '@')
	if at <= 0 || at == len(ws.Address)-1 {
		return fmt.Errorf("directory: invalid workspace address %q", ws.Address)
	}
	ws.DomainName = ws.Address[at+1:]
	return nil
}

func prepareNewWorkspace(in TeamWorkspace, now int64) (TeamWorkspace, error) {
	ws := in
	ws.Name = strings.TrimSpace(ws.Name)
	if ws.Name == "" {
		return TeamWorkspace{}, errors.New("directory: workspace name is required")
	}
	if err := resolveWorkspaceAddress(&ws); err != nil {
		return TeamWorkspace{}, err
	}
	ws.Category = strings.ToLower(strings.TrimSpace(ws.Category))
	if ws.Category == "" {
		ws.Category = WorkspaceCategoryProject
	}
	if !validWorkspaceCategory(ws.Category) {
		return TeamWorkspace{}, fmt.Errorf("directory: invalid workspace category %q", ws.Category)
	}
	ws.Status = WorkspaceStatusActive
	ws.ClientName = capString(strings.TrimSpace(ws.ClientName), 128)
	ws.Description = capString(strings.TrimSpace(ws.Description), 512)
	ws.Name = capString(ws.Name, 128)
	ws.CreatedBy = strings.ToLower(strings.TrimSpace(ws.CreatedBy))
	if ws.ID == "" {
		id, err := newWorkspaceID()
		if err != nil {
			return TeamWorkspace{}, err
		}
		ws.ID = id
	}
	ws.CreatedAt = now
	ws.UpdatedAt = now
	ws.ArchivedAt = 0
	members, err := normalizeWorkspaceMembers(ws.Members, ws.CreatedBy, now)
	if err != nil {
		return TeamWorkspace{}, err
	}
	ws.Members = members
	return ws, nil
}

// CreateTeamWorkspaceRecord inserts a new workspace row and its initial member rows.
func (d *SQLDirectory) CreateTeamWorkspaceRecord(in TeamWorkspace) (out TeamWorkspace, err error) {
	now := time.Now().UTC().Unix()
	ws, err := prepareNewWorkspace(in, now)
	if err != nil {
		return TeamWorkspace{}, err
	}
	if err = d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`, ws.DomainName).Scan(&ws.DomainID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TeamWorkspace{}, fmt.Errorf("directory: domain %q not found", ws.DomainName)
		}
		return TeamWorkspace{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return TeamWorkspace{}, err
	}
	defer rollbackTx(tx, &err)
	if err = insertWorkspaceRow(tx, ws); err != nil {
		return TeamWorkspace{}, err
	}
	if err = insertWorkspaceMembers(tx, ws.ID, ws.Members); err != nil {
		return TeamWorkspace{}, err
	}
	if err = tx.Commit(); err != nil {
		return TeamWorkspace{}, err
	}
	for i := range ws.Members {
		ws.Members[i].WorkspaceID = ws.ID
	}
	return ws, nil
}

func insertWorkspaceRow(tx *sql.Tx, ws TeamWorkspace) error {
	res, err := tx.Exec(`
INSERT INTO team_workspaces (
	id, domain_id, domain_name, address, name, slug, category, client_name,
	description, status, copy_to_members, member_send_as, auto_sent_copy,
	created_by, created_at, updated_at, archived_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ws.ID, ws.DomainID, ws.DomainName, ws.Address, ws.Name, ws.Slug, ws.Category,
		ws.ClientName, ws.Description, ws.Status, boolInt(ws.CopyToMembers),
		boolInt(ws.MemberSendAs), boolInt(ws.AutoSentCopy), ws.CreatedBy,
		ws.CreatedAt, ws.UpdatedAt, ws.ArchivedAt,
	)
	if err != nil {
		return err
	}
	return checkAffected(res)
}

func checkAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrWorkspaceNotFound
	}
	return nil
}

func insertWorkspaceMembers(tx *sql.Tx, wsID string, members []TeamWorkspaceMember) error {
	for i := range members {
		m := members[i]
		if _, err := tx.Exec(`
INSERT INTO team_workspace_members (workspace_id, member_email, role, copy_inbox, added_by, added_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
			wsID, m.Email, m.Role, boolInt(m.CopyInbox), m.AddedBy, m.AddedAt, m.UpdatedAt,
		); err != nil {
			return err
		}
	}
	return nil
}

const selectWorkspaceCols = `
id, domain_id, domain_name, address, name, slug, category, client_name,
description, status, copy_to_members, member_send_as, auto_sent_copy,
created_by, created_at, updated_at, archived_at`

func scanWorkspace(row interface{ Scan(...any) error }) (TeamWorkspace, error) {
	var ws TeamWorkspace
	var copyMem, memSend, autoSent int
	err := row.Scan(
		&ws.ID, &ws.DomainID, &ws.DomainName, &ws.Address, &ws.Name, &ws.Slug,
		&ws.Category, &ws.ClientName, &ws.Description, &ws.Status,
		&copyMem, &memSend, &autoSent, &ws.CreatedBy, &ws.CreatedAt,
		&ws.UpdatedAt, &ws.ArchivedAt,
	)
	if err != nil {
		return TeamWorkspace{}, err
	}
	ws.CopyToMembers = copyMem != 0
	ws.MemberSendAs = memSend != 0
	ws.AutoSentCopy = autoSent != 0
	return ws, nil
}

func (d *SQLDirectory) loadWorkspaceMembers(wsID string) (out []TeamWorkspaceMember, err error) {
	rows, err := d.db.Query(`
SELECT workspace_id, member_email, role, copy_inbox, added_by, added_at, updated_at
  FROM team_workspace_members
 WHERE workspace_id = ?
 ORDER BY member_email ASC`, wsID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]TeamWorkspaceMember, 0)
	for rows.Next() {
		var m TeamWorkspaceMember
		var cp int
		if err = rows.Scan(&m.WorkspaceID, &m.Email, &m.Role, &cp, &m.AddedBy, &m.AddedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.CopyInbox = cp != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetTeamWorkspace loads one workspace by ID or email address with its members.
func (d *SQLDirectory) GetTeamWorkspace(idOrAddr string) (TeamWorkspace, bool, error) {
	key := strings.ToLower(strings.TrimSpace(idOrAddr))
	if key == "" {
		return TeamWorkspace{}, false, nil
	}
	ws, err := scanWorkspace(d.db.QueryRow(
		`SELECT `+selectWorkspaceCols+` FROM team_workspaces WHERE id = ? OR address = ?`, key, key,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return TeamWorkspace{}, false, nil
	}
	if err != nil {
		return TeamWorkspace{}, false, err
	}
	members, err := d.loadWorkspaceMembers(ws.ID)
	if err != nil {
		return TeamWorkspace{}, false, err
	}
	ws.Members = members
	return ws, true, nil
}

func buildWorkspaceWhere(f TeamWorkspaceFilter) (string, []any, bool) {
	if !f.All && len(f.DomainIDs) == 0 {
		return "", nil, false
	}
	var conds []string
	var args []any
	if !f.All {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.DomainIDs)), ",")
		conds = append(conds, "domain_id IN ("+ph+")")
		for _, id := range f.DomainIDs {
			args = append(args, id)
		}
	}
	conds, args = appendWorkspaceFilterConds(conds, args, f)
	if len(conds) == 0 {
		return "", args, true
	}
	return " WHERE " + strings.Join(conds, " AND "), args, true
}

func appendWorkspaceFilterConds(conds []string, args []any, f TeamWorkspaceFilter) ([]string, []any) {
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	if cat := strings.ToLower(strings.TrimSpace(f.Category)); cat != "" {
		conds = append(conds, "category = ?")
		args = append(args, cat)
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(name) LIKE ? OR LOWER(address) LIKE ? OR LOWER(client_name) LIKE ?)")
		args = append(args, like, like, like)
	}
	return conds, args
}

// ListTeamWorkspaces returns workspaces matching the scope and filter, with members loaded.
func (d *SQLDirectory) ListTeamWorkspaces(f TeamWorkspaceFilter) (out []TeamWorkspace, err error) {
	where, args, ok := buildWorkspaceWhere(f)
	if !ok {
		return []TeamWorkspace{}, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	args = append(args, limit)
	rows, err := d.db.Query(
		// #nosec G202 -- selectWorkspaceCols and where are static literals; values are parameterized
		`SELECT `+selectWorkspaceCols+` FROM team_workspaces`+where+` ORDER BY name ASC, address ASC LIMIT ?`, args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]TeamWorkspace, 0)
	for rows.Next() {
		ws, sErr := scanWorkspace(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, ws)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return d.attachMembers(out)
}

// ListTeamWorkspacesForMember lists every workspace memberEmail belongs to, tagged with CallerRole.
func (d *SQLDirectory) ListTeamWorkspacesForMember(memberEmail string) (out []TeamWorkspace, err error) {
	email := strings.ToLower(strings.TrimSpace(memberEmail))
	if email == "" {
		return []TeamWorkspace{}, nil
	}
	rows, err := d.db.Query(`
SELECT w.id, w.domain_id, w.domain_name, w.address, w.name, w.slug, w.category,
       w.client_name, w.description, w.status, w.copy_to_members, w.member_send_as,
       w.auto_sent_copy, w.created_by, w.created_at, w.updated_at, w.archived_at, m.role
  FROM team_workspaces w
  JOIN team_workspace_members m ON m.workspace_id = w.id
 WHERE m.member_email = ?
 ORDER BY w.status ASC, w.name ASC, w.address ASC`, email)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]TeamWorkspace, 0)
	for rows.Next() {
		ws, sErr := scanWorkspaceWithRole(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, ws)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return d.attachMembers(out)
}

func scanWorkspaceWithRole(rows *sql.Rows) (TeamWorkspace, error) {
	var ws TeamWorkspace
	var copyMem, memSend, autoSent int
	err := rows.Scan(
		&ws.ID, &ws.DomainID, &ws.DomainName, &ws.Address, &ws.Name, &ws.Slug,
		&ws.Category, &ws.ClientName, &ws.Description, &ws.Status,
		&copyMem, &memSend, &autoSent, &ws.CreatedBy, &ws.CreatedAt,
		&ws.UpdatedAt, &ws.ArchivedAt, &ws.CallerRole,
	)
	if err != nil {
		return TeamWorkspace{}, err
	}
	ws.CopyToMembers = copyMem != 0
	ws.MemberSendAs = memSend != 0
	ws.AutoSentCopy = autoSent != 0
	return ws, nil
}

func (d *SQLDirectory) attachMembers(list []TeamWorkspace) ([]TeamWorkspace, error) {
	for i := range list {
		members, err := d.loadWorkspaceMembers(list[i].ID)
		if err != nil {
			return nil, err
		}
		list[i].Members = members
	}
	return list, nil
}

func applyWorkspaceUpdate(ws *TeamWorkspace, u TeamWorkspaceUpdate) error {
	if u.Name != nil {
		name := capString(strings.TrimSpace(*u.Name), 128)
		if name == "" {
			return errors.New("directory: workspace name cannot be empty")
		}
		ws.Name = name
	}
	if u.Category != nil {
		cat := strings.ToLower(strings.TrimSpace(*u.Category))
		if !validWorkspaceCategory(cat) {
			return fmt.Errorf("directory: invalid workspace category %q", *u.Category)
		}
		ws.Category = cat
	}
	applyWorkspaceUpdateFlags(ws, u)
	return nil
}

func applyWorkspaceUpdateFlags(ws *TeamWorkspace, u TeamWorkspaceUpdate) {
	if u.ClientName != nil {
		ws.ClientName = capString(strings.TrimSpace(*u.ClientName), 128)
	}
	if u.Description != nil {
		ws.Description = capString(strings.TrimSpace(*u.Description), 512)
	}
	if u.CopyToMembers != nil {
		ws.CopyToMembers = *u.CopyToMembers
	}
	if u.MemberSendAs != nil {
		ws.MemberSendAs = *u.MemberSendAs
	}
	if u.AutoSentCopy != nil {
		ws.AutoSentCopy = *u.AutoSentCopy
	}
}

// UpdateTeamWorkspace updates mutable workspace fields and returns the refreshed record.
func (d *SQLDirectory) UpdateTeamWorkspace(idOrAddr string, u TeamWorkspaceUpdate) (TeamWorkspace, bool, error) {
	ws, found, err := d.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return TeamWorkspace{}, found, err
	}
	if err = applyWorkspaceUpdate(&ws, u); err != nil {
		return TeamWorkspace{}, false, err
	}
	ws.UpdatedAt = time.Now().UTC().Unix()
	res, err := d.db.Exec(`
UPDATE team_workspaces
   SET name = ?, category = ?, client_name = ?, description = ?,
       copy_to_members = ?, member_send_as = ?, auto_sent_copy = ?, updated_at = ?
 WHERE id = ?`,
		ws.Name, ws.Category, ws.ClientName, ws.Description,
		boolInt(ws.CopyToMembers), boolInt(ws.MemberSendAs), boolInt(ws.AutoSentCopy),
		ws.UpdatedAt, ws.ID,
	)
	if err != nil {
		return TeamWorkspace{}, false, err
	}
	if err = checkAffected(res); err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return TeamWorkspace{}, false, nil
		}
		return TeamWorkspace{}, false, err
	}
	return ws, true, nil
}

// SetTeamWorkspaceStatus transitions a workspace between active and archived states.
func (d *SQLDirectory) SetTeamWorkspaceStatus(idOrAddr, status string) (TeamWorkspace, bool, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if !validWorkspaceStatus(status) {
		return TeamWorkspace{}, false, fmt.Errorf("directory: invalid workspace status %q", status)
	}
	ws, found, err := d.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return TeamWorkspace{}, found, err
	}
	now := time.Now().UTC().Unix()
	archivedAt := int64(0)
	if status == WorkspaceStatusArchived {
		archivedAt = now
		if ws.ArchivedAt > 0 {
			archivedAt = ws.ArchivedAt
		}
	}
	res, err := d.db.Exec(
		`UPDATE team_workspaces SET status = ?, archived_at = ?, updated_at = ? WHERE id = ?`,
		status, archivedAt, now, ws.ID,
	)
	if err != nil {
		return TeamWorkspace{}, false, err
	}
	if err = checkAffected(res); err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return TeamWorkspace{}, false, nil
		}
		return TeamWorkspace{}, false, err
	}
	ws.Status = status
	ws.ArchivedAt = archivedAt
	ws.UpdatedAt = now
	return ws, true, nil
}

// SetTeamWorkspaceMembers atomically replaces workspace membership and returns removed addresses.
func (d *SQLDirectory) SetTeamWorkspaceMembers(idOrAddr string, members []TeamWorkspaceMember, actor string) (out TeamWorkspace, removed []string, found bool, err error) {
	ws, ok, gErr := d.GetTeamWorkspace(idOrAddr)
	if gErr != nil || !ok {
		return TeamWorkspace{}, nil, ok, gErr
	}
	now := time.Now().UTC().Unix()
	clean, err := normalizeWorkspaceMembers(members, strings.ToLower(strings.TrimSpace(actor)), now)
	if err != nil {
		return TeamWorkspace{}, nil, false, err
	}
	removed = diffRemovedMembers(ws.Members, clean)
	if err = d.replaceWorkspaceMembersTx(ws.ID, clean, now); err != nil {
		return TeamWorkspace{}, nil, false, err
	}
	for i := range clean {
		clean[i].WorkspaceID = ws.ID
	}
	ws.Members = clean
	ws.UpdatedAt = now
	return ws, removed, true, nil
}

func diffRemovedMembers(prev, next []TeamWorkspaceMember) []string {
	keep := make(map[string]bool, len(next))
	for i := range next {
		keep[next[i].Email] = true
	}
	var removed []string
	for i := range prev {
		if !keep[prev[i].Email] {
			removed = append(removed, prev[i].Email)
		}
	}
	sort.Strings(removed)
	return removed
}

func (d *SQLDirectory) replaceWorkspaceMembersTx(wsID string, members []TeamWorkspaceMember, now int64) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err = tx.Exec(`DELETE FROM team_workspace_members WHERE workspace_id = ?`, wsID); err != nil {
		return err
	}
	if err = insertWorkspaceMembers(tx, wsID, members); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE team_workspaces SET updated_at = ? WHERE id = ?`, now, wsID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteTeamWorkspaceRecord removes a workspace row and cascades member deletions.
func (d *SQLDirectory) DeleteTeamWorkspaceRecord(idOrAddr string) (TeamWorkspace, bool, error) {
	ws, found, err := d.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return TeamWorkspace{}, found, err
	}
	res, err := d.db.Exec(`DELETE FROM team_workspaces WHERE id = ?`, ws.ID)
	if err != nil {
		return TeamWorkspace{}, false, err
	}
	if err = checkAffected(res); err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return TeamWorkspace{}, false, nil
		}
		return TeamWorkspace{}, false, err
	}
	return ws, true, nil
}

// WorkspaceCopyRecipients implements WorkspaceCopyResolver, returning active member
// addresses that should receive a copy when mail lands in an active workspace with
// copy_to_members enabled.
func (d *SQLDirectory) WorkspaceCopyRecipients(address string) (out []string, err error) {
	addr := strings.ToLower(strings.TrimSpace(address))
	if addr == "" {
		return nil, nil
	}
	rows, err := d.db.Query(`
SELECT m.member_email
  FROM team_workspaces w
  JOIN team_workspace_members m ON m.workspace_id = w.id
 WHERE w.address = ?
   AND w.status = 'active'
   AND w.copy_to_members = 1
   AND m.copy_inbox = 1
 ORDER BY m.member_email ASC`, addr)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var email string
		if err = rows.Scan(&email); err != nil {
			return nil, err
		}
		out = append(out, email)
	}
	return out, rows.Err()
}
