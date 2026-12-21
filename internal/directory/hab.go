package directory

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"
)

// HABGroup represents a department node in the Hierarchical Address Book tree.
type HABGroup struct {
	ID             int64  `json:"id"`
	ScopeType      string `json:"scope_type"`
	ScopeID        int64  `json:"scope_id"`
	ParentID       *int64 `json:"parent_id,omitempty"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	Description    string `json:"description"`
	SeniorityIndex int    `json:"seniority_index"`
	AutoDepartment string `json:"auto_department"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// HABGroupInput carries writable fields for creating or updating an HAB node.
type HABGroupInput struct {
	ScopeType      string `json:"scope_type"`
	ScopeID        int64  `json:"scope_id"`
	ParentID       *int64 `json:"parent_id,omitempty"`
	Name           string `json:"name"`
	Email          string `json:"email"`
	Description    string `json:"description"`
	SeniorityIndex int    `json:"seniority_index"`
	AutoDepartment string `json:"auto_department"`
	Enabled        bool   `json:"enabled"`
}

// HABMemberInput describes one explicit HAB group member assignment.
type HABMemberInput struct {
	Email          string `json:"email"`
	SeniorityIndex int    `json:"seniority_index"`
}

// HABMember is a resolved HAB group member enriched with display metadata.
type HABMember struct {
	Email          string `json:"email"`
	DisplayName    string `json:"display_name"`
	Title          string `json:"title,omitempty"`
	Department     string `json:"department,omitempty"`
	Office         string `json:"office,omitempty"`
	SeniorityIndex int    `json:"seniority_index"`
}

// UserHierarchy stores a user's manager link and SeniorityIndex for Org Chart and NSPI.
type UserHierarchy struct {
	Username       string `json:"username"`
	ManagerEmail   string `json:"manager_email"`
	SeniorityIndex int    `json:"seniority_index"`
	UpdatedAt      int64  `json:"updated_at"`
}

// UserHABMeta exposes HAB attributes consumed by NSPI and OAB builders.
type UserHABMeta struct {
	SeniorityIndex      int
	IsHierarchicalGroup bool
	ManagerEmail        string
}

// HABTreeNode is one node in the hierarchical department tree returned to clients.
type HABTreeNode struct {
	ID             int64          `json:"id"`
	Name           string         `json:"name"`
	Email          string         `json:"email,omitempty"`
	Description    string         `json:"description,omitempty"`
	SeniorityIndex int            `json:"seniority_index"`
	AutoDepartment string         `json:"auto_department,omitempty"`
	Members        []HABMember    `json:"members"`
	Children       []*HABTreeNode `json:"children"`
}

// OrgChartNode is one node in the manager/direct-reports hierarchy.
type OrgChartNode struct {
	Email          string          `json:"email"`
	DisplayName    string          `json:"display_name"`
	Title          string          `json:"title,omitempty"`
	Department     string          `json:"department,omitempty"`
	ManagerEmail   string          `json:"manager_email,omitempty"`
	SeniorityIndex int             `json:"seniority_index"`
	Reports        []*OrgChartNode `json:"reports"`
}

// HABDirectory combines the department tree and manager Org Chart visible to a caller.
type HABDirectory struct {
	Departments []*HABTreeNode  `json:"departments"`
	OrgChart    []*OrgChartNode `json:"org_chart"`
}

func validateHABInput(in *HABGroupInput) error {
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType == "" {
		in.ScopeType = RuleScopeOrg
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.Description = strings.TrimSpace(in.Description)
	in.AutoDepartment = strings.TrimSpace(in.AutoDepartment)
	if in.Name == "" || len(in.Name) > 128 {
		return errors.New("hab group name must be 1..128 characters")
	}
	if (in.ScopeType != RuleScopeOrg && in.ScopeType != RuleScopeDomain) || in.ScopeID <= 0 {
		return errors.New("hab scope_type must be org or domain with positive scope_id")
	}
	if len(in.Description) > 512 {
		return errors.New("hab description must be at most 512 characters")
	}
	return nil
}

// CreateHABGroup inserts a new HAB department group node.
func (d *SQLDirectory) CreateHABGroup(in HABGroupInput) (int64, error) {
	if err := validateHABInput(&in); err != nil {
		return 0, err
	}
	if in.ParentID != nil && *in.ParentID > 0 {
		if err := d.verifyHABParent(0, *in.ParentID, in.ScopeType, in.ScopeID); err != nil {
			return 0, err
		}
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO hab_groups
		 (scope_type, scope_id, parent_id, name, email, description, seniority_index, auto_department, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ScopeType, in.ScopeID, nullableParentID(in.ParentID), in.Name, in.Email,
		in.Description, in.SeniorityIndex, in.AutoDepartment, boolToInt(in.Enabled), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateHABGroup updates an HAB department node and prevents cycles.
func (d *SQLDirectory) UpdateHABGroup(id int64, in HABGroupInput) (bool, error) {
	if err := validateHABInput(&in); err != nil {
		return false, err
	}
	if _, found, err := d.GetHABGroup(id); err != nil || !found {
		return found, err
	}
	if in.ParentID != nil && *in.ParentID > 0 {
		if err := d.verifyHABParent(id, *in.ParentID, in.ScopeType, in.ScopeID); err != nil {
			return false, err
		}
	}
	res, err := d.db.Exec(
		`UPDATE hab_groups
		 SET scope_type = ?, scope_id = ?, parent_id = ?, name = ?, email = ?, description = ?,
		     seniority_index = ?, auto_department = ?, enabled = ?, updated_at = ?
		 WHERE id = ?`,
		in.ScopeType, in.ScopeID, nullableParentID(in.ParentID), in.Name, in.Email,
		in.Description, in.SeniorityIndex, in.AutoDepartment, boolToInt(in.Enabled), time.Now().UTC().Unix(), id,
	)
	if err != nil {
		return false, err
	}
	if _, rErr := res.RowsAffected(); rErr != nil {
		return false, rErr
	}
	return true, nil
}

func nullableParentID(p *int64) any {
	if p == nil || *p <= 0 {
		return nil
	}
	return *p
}

func (d *SQLDirectory) verifyHABParent(selfID, parentID int64, scopeType string, scopeID int64) error {
	if selfID > 0 && selfID == parentID {
		return errors.New("hab group cannot be its own parent")
	}
	cur := parentID
	for range 32 {
		next, err := d.checkHABAncestor(cur, selfID, scopeType, scopeID)
		if err != nil {
			return err
		}
		if next == 0 {
			return nil
		}
		cur = next
	}
	return errors.New("hab hierarchy too deep")
}

func (d *SQLDirectory) checkHABAncestor(cur, selfID int64, scopeType string, scopeID int64) (int64, error) {
	g, found, err := d.GetHABGroup(cur)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("hab parent group not found")
	}
	if g.ScopeType != scopeType || g.ScopeID != scopeID {
		return 0, errors.New("hab parent group belongs to another scope")
	}
	if selfID > 0 && g.ID == selfID {
		return 0, errors.New("hab hierarchy cycle detected")
	}
	if g.ParentID == nil || *g.ParentID <= 0 {
		return 0, nil
	}
	return *g.ParentID, nil
}

// DeleteHABGroup deletes a node, detaches direct children, and drops memberships.
func (d *SQLDirectory) DeleteHABGroup(id int64) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackOnErr(tx, &err)
	if _, err = tx.Exec(`UPDATE hab_groups SET parent_id = NULL WHERE parent_id = ?`, id); err != nil {
		return false, err
	}
	if _, err = tx.Exec(`DELETE FROM hab_members WHERE group_id = ?`, id); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM hab_groups WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

const habGroupSelectSQL = `SELECT id, scope_type, scope_id, parent_id, name, email, description,
	seniority_index, auto_department, enabled, created_at, updated_at
	FROM hab_groups`

func scanHABGroup(sc fedScanner) (HABGroup, error) {
	var g HABGroup
	var parent sql.NullInt64
	var enabled int
	if err := sc.Scan(
		&g.ID, &g.ScopeType, &g.ScopeID, &parent, &g.Name, &g.Email, &g.Description,
		&g.SeniorityIndex, &g.AutoDepartment, &enabled, &g.CreatedAt, &g.UpdatedAt,
	); err != nil {
		return HABGroup{}, err
	}
	if parent.Valid && parent.Int64 > 0 {
		v := parent.Int64
		g.ParentID = &v
	}
	g.Enabled = enabled != 0
	return g, nil
}

// GetHABGroup fetches one HAB group node by ID.
func (d *SQLDirectory) GetHABGroup(id int64) (HABGroup, bool, error) {
	g, err := scanHABGroup(d.db.QueryRow(habGroupSelectSQL+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return HABGroup{}, false, nil
	}
	if err != nil {
		return HABGroup{}, false, err
	}
	return g, true, nil
}

// ListHABGroups lists HAB nodes optionally filtered by scope.
func (d *SQLDirectory) ListHABGroups(scopeType string, scopeID int64) (out []HABGroup, err error) {
	var rows *sql.Rows
	if scopeType != "" && scopeID > 0 {
		rows, err = d.db.Query(habGroupSelectSQL+` WHERE scope_type = ? AND scope_id = ? ORDER BY seniority_index DESC, name ASC`, scopeType, scopeID)
	} else {
		rows, err = d.db.Query(habGroupSelectSQL + ` ORDER BY scope_type, scope_id, seniority_index DESC, name ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		g, sErr := scanHABGroup(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, g)
	}
	if out == nil {
		out = []HABGroup{}
	}
	return out, rows.Err()
}

// SetHABGroupMembers replaces explicit members of an HAB node atomically.
func (d *SQLDirectory) SetHABGroupMembers(groupID int64, members []HABMemberInput) error {
	if _, found, err := d.GetHABGroup(groupID); err != nil || !found {
		if err != nil {
			return err
		}
		return errors.New("hab group not found")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackOnErr(tx, &err)
	if _, err = tx.Exec(`DELETE FROM hab_members WHERE group_id = ?`, groupID); err != nil {
		return err
	}
	for _, m := range members {
		email := strings.ToLower(strings.TrimSpace(m.Email))
		if email == "" {
			continue
		}
		if _, err = tx.Exec(
			`INSERT INTO hab_members (group_id, member_email, seniority_index) VALUES (?, ?, ?)
			 ON DUPLICATE KEY UPDATE seniority_index = VALUES(seniority_index)`,
			groupID, email, m.SeniorityIndex,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListHABGroupMembers lists explicit member records stored on an HAB node.
func (d *SQLDirectory) ListHABGroupMembers(groupID int64) (out []HABMemberInput, err error) {
	rows, err := d.db.Query(`SELECT member_email, seniority_index FROM hab_members WHERE group_id = ? ORDER BY seniority_index DESC, member_email ASC`, groupID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var m HABMemberInput
		if sErr := rows.Scan(&m.Email, &m.SeniorityIndex); sErr != nil {
			return nil, sErr
		}
		out = append(out, m)
	}
	if out == nil {
		out = []HABMemberInput{}
	}
	return out, rows.Err()
}

// SetUserHierarchy updates a user's manager email and SeniorityIndex, checking
// for self-reference and management cycles and syncing PrManagerName.
func (d *SQLDirectory) SetUserHierarchy(username, managerEmail string, seniority int) error {
	userLow := strings.ToLower(strings.TrimSpace(username))
	mgrLow := strings.ToLower(strings.TrimSpace(managerEmail))
	row, found, err := d.resolve(userLow)
	if err != nil || !found {
		if err != nil {
			return err
		}
		return errors.New("user not found")
	}
	if mgrLow != "" {
		if err := d.verifyManagerChain(userLow, mgrLow); err != nil {
			return err
		}
	}
	if _, err := d.db.Exec(
		`INSERT INTO user_org_hierarchy (user_id, manager_email, seniority_index, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE manager_email = VALUES(manager_email), seniority_index = VALUES(seniority_index), updated_at = VALUES(updated_at)`,
		row.id, mgrLow, seniority, time.Now().UTC().Unix(),
	); err != nil {
		return err
	}
	mgrName := d.resolveDisplayName(mgrLow)
	if _, err := d.SetUserProperties(userLow, map[uint32]string{0x3A0C001F: mgrName}); err != nil {
		return err
	}
	return nil
}

func (d *SQLDirectory) verifyManagerChain(userLow, mgrLow string) error {
	if userLow == mgrLow {
		return errors.New("user cannot be their own manager")
	}
	if _, found, err := d.resolve(mgrLow); err != nil || !found {
		if err != nil {
			return err
		}
		return errors.New("manager account not found")
	}
	cur := mgrLow
	for depth := 0; depth < 32; depth++ {
		h, found, err := d.GetUserHierarchy(cur)
		if err != nil || !found || h.ManagerEmail == "" {
			return err
		}
		if strings.EqualFold(h.ManagerEmail, userLow) {
			return errors.New("manager hierarchy cycle detected")
		}
		cur = strings.ToLower(h.ManagerEmail)
	}
	return errors.New("manager hierarchy too deep")
}

func (d *SQLDirectory) resolveDisplayName(email string) string {
	if email == "" {
		return ""
	}
	props, err := d.GetUserProperties(email)
	if err == nil && props[0x3001001F] != "" {
		return props[0x3001001F]
	}
	return email
}

// GetUserHierarchy returns a user's stored manager email and SeniorityIndex.
func (d *SQLDirectory) GetUserHierarchy(username string) (UserHierarchy, bool, error) {
	userLow := strings.ToLower(strings.TrimSpace(username))
	row, found, err := d.resolve(userLow)
	if err != nil || !found {
		return UserHierarchy{}, false, err
	}
	var out UserHierarchy
	err = d.db.QueryRow(
		`SELECT manager_email, seniority_index, updated_at FROM user_org_hierarchy WHERE user_id = ?`, row.id,
	).Scan(&out.ManagerEmail, &out.SeniorityIndex, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return UserHierarchy{Username: userLow}, false, nil
	}
	if err != nil {
		return UserHierarchy{}, false, err
	}
	out.Username = userLow
	return out, true, nil
}

// GetUserHABMeta returns NSPI/OAB hierarchy properties for a user or HAB group address.
func (d *SQLDirectory) GetUserHABMeta(address string) (UserHABMeta, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(address))
	if addr == "" {
		return UserHABMeta{}, false, nil
	}
	var meta UserHABMeta
	if h, found, err := d.GetUserHierarchy(addr); err != nil {
		return UserHABMeta{}, false, err
	} else if found {
		meta.SeniorityIndex = h.SeniorityIndex
		meta.ManagerEmail = h.ManagerEmail
	}
	var cnt int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM hab_groups WHERE LOWER(email) = ? AND enabled = 1`, addr).Scan(&cnt); err == nil && cnt > 0 {
		meta.IsHierarchicalGroup = true
	}
	if meta.SeniorityIndex == 0 && !meta.IsHierarchicalGroup && meta.ManagerEmail == "" {
		return UserHABMeta{}, false, nil
	}
	return meta, true, nil
}

// BuildHABTree builds the caller's ABP-filtered department tree and manager Org Chart.
func (d *SQLDirectory) BuildHABTree(caller string) (HABDirectory, error) {
	groups, found, err := d.listHABGroupsForCaller(caller)
	if err != nil || !found {
		return HABDirectory{Departments: []*HABTreeNode{}, OrgChart: []*OrgChartNode{}}, err
	}
	entries, err := d.SearchGAL(caller, "", 50000, HideFromGAL)
	if err != nil {
		return HABDirectory{}, err
	}
	people, err := d.loadHABPeopleMap(entries)
	if err != nil {
		return HABDirectory{}, err
	}
	depts, err := d.assembleHABDepartmentTree(groups, people)
	if err != nil {
		return HABDirectory{}, err
	}
	return HABDirectory{
		Departments: depts,
		OrgChart:    buildOrgChart(people),
	}, nil
}

// listHABGroupsForCaller returns domain-scoped HAB nodes for the caller's domain
// plus org-scoped HAB nodes when that domain belongs to an organization.
func (d *SQLDirectory) listHABGroupsForCaller(caller string) ([]HABGroup, bool, error) {
	row, found, err := d.scopeRow(caller)
	if err != nil || !found {
		return nil, false, err
	}
	domGroups, err := d.ListHABGroups(RuleScopeDomain, row.domainID)
	if err != nil {
		return nil, false, err
	}
	if row.orgID == 0 {
		return domGroups, true, nil
	}
	orgGroups, err := d.ListHABGroups(RuleScopeOrg, row.orgID)
	if err != nil {
		return nil, false, err
	}
	return append(orgGroups, domGroups...), true, nil
}

type habPerson struct {
	email       string
	displayName string
	title       string
	department  string
	office      string
	manager     string
	seniority   int
}

func (d *SQLDirectory) loadHABPeopleMap(entries []GALEntry) (map[string]habPerson, error) {
	cands, err := d.loadDynamicCandidatesForEntries(entries)
	if err != nil {
		return nil, err
	}
	out := make(map[string]habPerson, len(entries))
	for i := range entries {
		e := entries[i]
		low := strings.ToLower(strings.TrimSpace(e.Address))
		c := cands[low]
		p := habPerson{
			email:       low,
			displayName: e.DisplayName,
			title:       c.Title,
			department:  c.Department,
			office:      c.Office,
		}
		if h, found, hErr := d.GetUserHierarchy(low); hErr == nil && found {
			p.manager = strings.ToLower(strings.TrimSpace(h.ManagerEmail))
			p.seniority = h.SeniorityIndex
		}
		out[low] = p
	}
	return out, nil
}

func (d *SQLDirectory) assembleHABDepartmentTree(groups []HABGroup, people map[string]habPerson) ([]*HABTreeNode, error) {
	nodes := make(map[int64]*HABTreeNode, len(groups))
	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		members, err := d.resolveHABNodeMembers(g, people)
		if err != nil {
			return nil, err
		}
		nodes[g.ID] = &HABTreeNode{
			ID: g.ID, Name: g.Name, Email: g.Email, Description: g.Description,
			SeniorityIndex: g.SeniorityIndex, AutoDepartment: g.AutoDepartment,
			Members: members, Children: []*HABTreeNode{},
		}
	}
	roots := []*HABTreeNode{}
	for _, g := range groups {
		n, ok := nodes[g.ID]
		if !ok {
			continue
		}
		if g.ParentID != nil {
			if p, hasParent := nodes[*g.ParentID]; hasParent {
				p.Children = append(p.Children, n)
				continue
			}
		}
		roots = append(roots, n)
	}
	sortHABTree(roots)
	return roots, nil
}

func (d *SQLDirectory) resolveHABNodeMembers(g HABGroup, people map[string]habPerson) ([]HABMember, error) {
	explicit, err := d.ListHABGroupMembers(g.ID)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	out := []HABMember{}
	for _, em := range explicit {
		p, ok := people[strings.ToLower(em.Email)]
		if !ok {
			continue
		}
		sen := em.SeniorityIndex
		if sen == 0 {
			sen = p.seniority
		}
		seen[p.email] = true
		out = append(out, HABMember{Email: p.email, DisplayName: p.displayName, Title: p.title, Department: p.department, Office: p.office, SeniorityIndex: sen})
	}
	if g.AutoDepartment != "" {
		for _, p := range people {
			if !seen[p.email] && strings.EqualFold(strings.TrimSpace(p.department), g.AutoDepartment) {
				out = append(out, HABMember{Email: p.email, DisplayName: p.displayName, Title: p.title, Department: p.department, Office: p.office, SeniorityIndex: p.seniority})
			}
		}
	}
	sortHABMembers(out)
	return out, nil
}

func sortHABMembers(list []HABMember) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].SeniorityIndex != list[j].SeniorityIndex {
			return list[i].SeniorityIndex > list[j].SeniorityIndex
		}
		return strings.ToLower(list[i].DisplayName) < strings.ToLower(list[j].DisplayName)
	})
}

func sortHABTree(nodes []*HABTreeNode) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].SeniorityIndex != nodes[j].SeniorityIndex {
			return nodes[i].SeniorityIndex > nodes[j].SeniorityIndex
		}
		return strings.ToLower(nodes[i].Name) < strings.ToLower(nodes[j].Name)
	})
	for _, n := range nodes {
		sortHABTree(n.Children)
	}
}

func buildOrgChart(people map[string]habPerson) []*OrgChartNode {
	nodes := make(map[string]*OrgChartNode, len(people))
	for email, p := range people {
		nodes[email] = &OrgChartNode{
			Email: p.email, DisplayName: p.displayName, Title: p.title,
			Department: p.department, ManagerEmail: p.manager,
			SeniorityIndex: p.seniority, Reports: []*OrgChartNode{},
		}
	}
	roots := []*OrgChartNode{}
	for _, n := range nodes {
		if n.ManagerEmail != "" && n.ManagerEmail != n.Email {
			if mgr, ok := nodes[n.ManagerEmail]; ok {
				mgr.Reports = append(mgr.Reports, n)
				continue
			}
		}
		roots = append(roots, n)
	}
	sortOrgChart(roots)
	return roots
}

func sortOrgChart(nodes []*OrgChartNode) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].SeniorityIndex != nodes[j].SeniorityIndex {
			return nodes[i].SeniorityIndex > nodes[j].SeniorityIndex
		}
		return strings.ToLower(nodes[i].DisplayName) < strings.ToLower(nodes[j].DisplayName)
	})
	for _, n := range nodes {
		sortOrgChart(n.Reports)
	}
}
