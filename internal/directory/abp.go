package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// RuleScopeABP identifies an OAB/ABP scope backed by an Address Book Policy.
const RuleScopeABP = "abp"

// AddressBookPolicy segments GAL, room lists, and OAB views for a subset of users.
type AddressBookPolicy struct {
	ID                    int64    `json:"id"`
	Name                  string   `json:"name"`
	ScopeType             string   `json:"scope_type"`
	ScopeID               int64    `json:"scope_id"`
	Enabled               bool     `json:"enabled"`
	GALDomains            []string `json:"gal_domains"`
	GALDepartments        []string `json:"gal_departments"`
	GALOffices            []string `json:"gal_offices"`
	GALCompanies          []string `json:"gal_companies"`
	GALFilterExpr         string   `json:"gal_filter_expr"`
	RoomDomains           []string `json:"room_domains"`
	RoomDepartments       []string `json:"room_departments"`
	RoomOffices           []string `json:"room_offices"`
	RoomFilterExpr        string   `json:"room_filter_expr"`
	BlockCrossABPFreeBusy bool     `json:"block_cross_abp_freebusy"`
	Note                  string   `json:"note"`
	CreatedAt             int64    `json:"created_at"`
	UpdatedAt             int64    `json:"updated_at"`
}

// AddressBookPolicyInput carries writable fields for creating or updating an ABP.
type AddressBookPolicyInput struct {
	Name                  string   `json:"name"`
	ScopeType             string   `json:"scope_type"`
	ScopeID               int64    `json:"scope_id"`
	Enabled               bool     `json:"enabled"`
	GALDomains            []string `json:"gal_domains"`
	GALDepartments        []string `json:"gal_departments"`
	GALOffices            []string `json:"gal_offices"`
	GALCompanies          []string `json:"gal_companies"`
	GALFilterExpr         string   `json:"gal_filter_expr"`
	RoomDomains           []string `json:"room_domains"`
	RoomDepartments       []string `json:"room_departments"`
	RoomOffices           []string `json:"room_offices"`
	RoomFilterExpr        string   `json:"room_filter_expr"`
	BlockCrossABPFreeBusy bool     `json:"block_cross_abp_freebusy"`
	Note                  string   `json:"note"`
}

// ABPDomainDefault maps a domain to its default Address Book Policy.
type ABPDomainDefault struct {
	DomainID   int64  `json:"domain_id"`
	DomainName string `json:"domain_name"`
	ABPID      int64  `json:"abp_id"`
	ABPName    string `json:"abp_name"`
	UpdatedAt  int64  `json:"updated_at"`
}

// ABPUserAssignment maps a user to an explicit Address Book Policy override.
type ABPUserAssignment struct {
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	ABPID     int64  `json:"abp_id"`
	ABPName   string `json:"abp_name"`
	UpdatedAt int64  `json:"updated_at"`
}

// ABPPreviewResult previews the GAL entries and rooms visible under an ABP.
type ABPPreviewResult struct {
	PolicyID  int64      `json:"policy_id"`
	Name      string     `json:"name"`
	GALCount  int        `json:"gal_count"`
	RoomCount int        `json:"room_count"`
	GAL       []GALEntry `json:"gal"`
	Rooms     []GALEntry `json:"rooms"`
}

// ValidateAddressBookPolicy normalizes and validates ABP input fields.
func ValidateAddressBookPolicy(in *AddressBookPolicyInput) error {
	in.Name = strings.TrimSpace(in.Name)
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType == "" {
		in.ScopeType = RuleScopeOrg
	}
	in.GALDomains = normalizeStrSlice(in.GALDomains)
	in.GALDepartments = normalizeStrSlice(in.GALDepartments)
	in.GALOffices = normalizeStrSlice(in.GALOffices)
	in.GALCompanies = normalizeStrSlice(in.GALCompanies)
	in.RoomDomains = normalizeStrSlice(in.RoomDomains)
	in.RoomDepartments = normalizeStrSlice(in.RoomDepartments)
	in.RoomOffices = normalizeStrSlice(in.RoomOffices)
	in.GALFilterExpr = strings.TrimSpace(in.GALFilterExpr)
	in.RoomFilterExpr = strings.TrimSpace(in.RoomFilterExpr)
	in.Note = strings.TrimSpace(in.Note)
	return checkABPCoreFields(*in)
}

func checkABPCoreFields(in AddressBookPolicyInput) error {
	if in.Name == "" || len(in.Name) > 128 {
		return errors.New("abp name must be 1..128 characters")
	}
	if !validABPScope(in.ScopeType, in.ScopeID) {
		return errors.New("abp scope_type must be org or domain with positive scope_id")
	}
	if len(in.Note) > 512 {
		return errors.New("abp note must be at most 512 characters")
	}
	if err := checkABPFilterExpr("gal_filter_expr", in.GALFilterExpr); err != nil {
		return err
	}
	return checkABPFilterExpr("room_filter_expr", in.RoomFilterExpr)
}

func validABPScope(scopeType string, scopeID int64) bool {
	return (scopeType == RuleScopeOrg || scopeType == RuleScopeDomain) && scopeID > 0
}

func checkABPFilterExpr(field, expr string) error {
	if expr == "" {
		return nil
	}
	if _, err := ParseDynamicFilterExpr(expr); err != nil {
		return fmt.Errorf("invalid %s: %w", field, err)
	}
	return nil
}

func normalizeStrSlice(items []string) []string {
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" || slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, v) }) {
			continue
		}
		out = append(out, v)
	}
	return out
}

func marshalStrSlice(items []string) string {
	if items == nil {
		items = []string{}
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalStrSlice(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// CreateAddressBookPolicy inserts a new ABP record.
func (d *SQLDirectory) CreateAddressBookPolicy(in AddressBookPolicyInput) (int64, error) {
	if err := ValidateAddressBookPolicy(&in); err != nil {
		return 0, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`INSERT INTO address_book_policies
		 (name, scope_type, scope_id, enabled,
		  gal_domains_json, gal_departments_json, gal_offices_json, gal_companies_json, gal_filter_expr,
		  room_domains_json, room_departments_json, room_offices_json, room_filter_expr,
		  block_cross_abp_fb, note, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.ScopeType, in.ScopeID, boolToInt(in.Enabled),
		marshalStrSlice(in.GALDomains), marshalStrSlice(in.GALDepartments),
		marshalStrSlice(in.GALOffices), marshalStrSlice(in.GALCompanies), in.GALFilterExpr,
		marshalStrSlice(in.RoomDomains), marshalStrSlice(in.RoomDepartments),
		marshalStrSlice(in.RoomOffices), in.RoomFilterExpr,
		boolToInt(in.BlockCrossABPFreeBusy), in.Note, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateAddressBookPolicy replaces an existing ABP's writable fields.
func (d *SQLDirectory) UpdateAddressBookPolicy(id int64, in AddressBookPolicyInput) (bool, error) {
	if err := ValidateAddressBookPolicy(&in); err != nil {
		return false, err
	}
	if _, found, err := d.GetAddressBookPolicy(id); err != nil || !found {
		return found, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(
		`UPDATE address_book_policies
		 SET name = ?, scope_type = ?, scope_id = ?, enabled = ?,
		     gal_domains_json = ?, gal_departments_json = ?, gal_offices_json = ?, gal_companies_json = ?, gal_filter_expr = ?,
		     room_domains_json = ?, room_departments_json = ?, room_offices_json = ?, room_filter_expr = ?,
		     block_cross_abp_fb = ?, note = ?, updated_at = ?
		 WHERE id = ?`,
		in.Name, in.ScopeType, in.ScopeID, boolToInt(in.Enabled),
		marshalStrSlice(in.GALDomains), marshalStrSlice(in.GALDepartments),
		marshalStrSlice(in.GALOffices), marshalStrSlice(in.GALCompanies), in.GALFilterExpr,
		marshalStrSlice(in.RoomDomains), marshalStrSlice(in.RoomDepartments),
		marshalStrSlice(in.RoomOffices), in.RoomFilterExpr,
		boolToInt(in.BlockCrossABPFreeBusy), in.Note, now, id,
	)
	if err != nil {
		return false, err
	}
	if _, rErr := res.RowsAffected(); rErr != nil {
		return false, rErr
	}
	return true, nil
}

// DeleteAddressBookPolicy deletes an ABP and clears its assignments and OAB state.
func (d *SQLDirectory) DeleteAddressBookPolicy(id int64) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackOnErr(tx, &err)
	if err = deleteABPChildren(tx, id); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM address_book_policies WHERE id = ?`, id)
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

func deleteABPChildren(tx *sql.Tx, id int64) error {
	stmts := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM abp_user_assignments WHERE abp_id = ?`, []any{id}},
		{`DELETE FROM abp_domain_defaults WHERE abp_id = ?`, []any{id}},
		{`DELETE FROM oab_oals WHERE oab_guid IN (SELECT oab_guid FROM oab_tenants WHERE scope_type = ? AND scope_id = ?)`, []any{RuleScopeABP, id}},
		{`DELETE FROM oab_tenants WHERE scope_type = ? AND scope_id = ?`, []any{RuleScopeABP, id}},
	}
	for _, st := range stmts {
		if _, err := tx.Exec(st.q, st.args...); err != nil {
			return err
		}
	}
	return nil
}

const abpSelectSQL = `SELECT id, name, scope_type, scope_id, enabled,
	gal_domains_json, gal_departments_json, gal_offices_json, gal_companies_json, gal_filter_expr,
	room_domains_json, room_departments_json, room_offices_json, room_filter_expr,
	block_cross_abp_fb, note, created_at, updated_at
	FROM address_book_policies`

func scanABP(sc fedScanner) (AddressBookPolicy, error) {
	var p AddressBookPolicy
	var enabled, blockFB int
	var galDom, galDept, galOff, galComp string
	var roomDom, roomDept, roomOff string
	err := sc.Scan(
		&p.ID, &p.Name, &p.ScopeType, &p.ScopeID, &enabled,
		&galDom, &galDept, &galOff, &galComp, &p.GALFilterExpr,
		&roomDom, &roomDept, &roomOff, &p.RoomFilterExpr,
		&blockFB, &p.Note, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return AddressBookPolicy{}, err
	}
	p.Enabled = enabled != 0
	p.BlockCrossABPFreeBusy = blockFB != 0
	p.GALDomains = unmarshalStrSlice(galDom)
	p.GALDepartments = unmarshalStrSlice(galDept)
	p.GALOffices = unmarshalStrSlice(galOff)
	p.GALCompanies = unmarshalStrSlice(galComp)
	p.RoomDomains = unmarshalStrSlice(roomDom)
	p.RoomDepartments = unmarshalStrSlice(roomDept)
	p.RoomOffices = unmarshalStrSlice(roomOff)
	return p, nil
}

// GetAddressBookPolicy loads one ABP by ID.
func (d *SQLDirectory) GetAddressBookPolicy(id int64) (AddressBookPolicy, bool, error) {
	row := d.db.QueryRow(abpSelectSQL+` WHERE id = ?`, id)
	p, err := scanABP(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AddressBookPolicy{}, false, nil
	}
	if err != nil {
		return AddressBookPolicy{}, false, err
	}
	return p, true, nil
}

// ListAddressBookPolicies lists ABPs optionally filtered by scopeType and scopeID.
func (d *SQLDirectory) ListAddressBookPolicies(scopeType string, scopeID int64) (out []AddressBookPolicy, err error) {
	var rows *sql.Rows
	if scopeType != "" && scopeID > 0 {
		rows, err = d.db.Query(abpSelectSQL+` WHERE scope_type = ? AND scope_id = ? ORDER BY name`, scopeType, scopeID)
	} else {
		rows, err = d.db.Query(abpSelectSQL + ` ORDER BY scope_type, scope_id, name`)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, sErr := scanABP(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, p)
	}
	if out == nil {
		out = []AddressBookPolicy{}
	}
	return out, rows.Err()
}

// SetDomainDefaultABP assigns (or updates) a domain's default Address Book Policy.
func (d *SQLDirectory) SetDomainDefaultABP(domainID, abpID int64) error {
	if domainID <= 0 || abpID <= 0 {
		return errors.New("domain_id and abp_id must be positive")
	}
	if _, found, err := d.GetAddressBookPolicy(abpID); err != nil || !found {
		if err != nil {
			return err
		}
		return errors.New("address book policy not found")
	}
	_, err := d.db.Exec(
		`INSERT INTO abp_domain_defaults (domain_id, abp_id, updated_at) VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE abp_id = VALUES(abp_id), updated_at = VALUES(updated_at)`,
		domainID, abpID, time.Now().UTC().Unix(),
	)
	return err
}

// ClearDomainDefaultABP removes a domain's default Address Book Policy.
func (d *SQLDirectory) ClearDomainDefaultABP(domainID int64) error {
	_, err := d.db.Exec(`DELETE FROM abp_domain_defaults WHERE domain_id = ?`, domainID)
	return err
}

// ListDomainDefaultABPs lists all domain-level ABP defaults.
func (d *SQLDirectory) ListDomainDefaultABPs() (out []ABPDomainDefault, err error) {
	rows, err := d.db.Query(
		`SELECT dd.domain_id, COALESCE(d.domainname, ''), dd.abp_id, COALESCE(p.name, ''), dd.updated_at
		   FROM abp_domain_defaults dd
		   LEFT JOIN domains d ON d.id = dd.domain_id
		   LEFT JOIN address_book_policies p ON p.id = dd.abp_id
		  ORDER BY d.domainname`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var item ABPDomainDefault
		if sErr := rows.Scan(&item.DomainID, &item.DomainName, &item.ABPID, &item.ABPName, &item.UpdatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	if out == nil {
		out = []ABPDomainDefault{}
	}
	return out, rows.Err()
}

// AssignUserABP assigns an explicit Address Book Policy override to a user.
func (d *SQLDirectory) AssignUserABP(username string, abpID int64) error {
	if abpID <= 0 {
		return errors.New("abp_id must be positive")
	}
	row, found, err := d.resolve(strings.ToLower(strings.TrimSpace(username)))
	if err != nil || !found {
		if err != nil {
			return err
		}
		return errors.New("user not found")
	}
	pol, pFound, err := d.GetAddressBookPolicy(abpID)
	if err != nil || !pFound {
		if err != nil {
			return err
		}
		return errors.New("address book policy not found")
	}
	if !abpMatchesUserTenant(pol, row) {
		return errors.New("address book policy belongs to another tenant")
	}
	_, err = d.db.Exec(
		`INSERT INTO abp_user_assignments (user_id, abp_id, updated_at) VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE abp_id = VALUES(abp_id), updated_at = VALUES(updated_at)`,
		row.id, abpID, time.Now().UTC().Unix(),
	)
	return err
}

func abpMatchesUserTenant(pol AddressBookPolicy, row loginRow) bool {
	if pol.ScopeType == RuleScopeOrg {
		return row.orgID == pol.ScopeID
	}
	return row.domainID == pol.ScopeID
}

// ClearUserABP removes any explicit ABP override for a user.
func (d *SQLDirectory) ClearUserABP(username string) error {
	row, found, err := d.resolve(strings.ToLower(strings.TrimSpace(username)))
	if err != nil || !found {
		return err
	}
	_, err = d.db.Exec(`DELETE FROM abp_user_assignments WHERE user_id = ?`, row.id)
	return err
}

// ListUserABPAssignments lists explicit user ABP assignments (optionally for one ABP).
func (d *SQLDirectory) ListUserABPAssignments(abpID int64) (out []ABPUserAssignment, err error) {
	var rows *sql.Rows
	const base = `SELECT ua.user_id, COALESCE(u.username, ''), ua.abp_id, COALESCE(p.name, ''), ua.updated_at
	                FROM abp_user_assignments ua
	                LEFT JOIN users u ON u.id = ua.user_id
	                LEFT JOIN address_book_policies p ON p.id = ua.abp_id`
	if abpID > 0 {
		rows, err = d.db.Query(base+` WHERE ua.abp_id = ? ORDER BY u.username`, abpID)
	} else {
		rows, err = d.db.Query(base + ` ORDER BY u.username`)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var item ABPUserAssignment
		if sErr := rows.Scan(&item.UserID, &item.Username, &item.ABPID, &item.ABPName, &item.UpdatedAt); sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	if out == nil {
		out = []ABPUserAssignment{}
	}
	return out, rows.Err()
}

// ResolveUserABP returns the active ABP governing caller (explicit user assignment
// overrides domain default; disabled policies are ignored).
func (d *SQLDirectory) ResolveUserABP(caller string) (AddressBookPolicy, bool, error) {
	row, found, err := d.scopeRow(caller)
	if err != nil || !found {
		return AddressBookPolicy{}, false, err
	}
	return d.resolveABPForRow(row)
}

func (d *SQLDirectory) resolveABPForRow(row loginRow) (AddressBookPolicy, bool, error) {
	pol, found, err := d.lookupEnabledABP(
		abpSelectSQL+` WHERE id = (SELECT abp_id FROM abp_user_assignments WHERE user_id = ?) AND enabled = 1`, row.id)
	if err != nil || found {
		return pol, found, err
	}
	return d.lookupEnabledABP(
		abpSelectSQL+` WHERE id = (SELECT abp_id FROM abp_domain_defaults WHERE domain_id = ?) AND enabled = 1`, row.domainID)
}

func (d *SQLDirectory) lookupEnabledABP(q string, arg int64) (AddressBookPolicy, bool, error) {
	p, err := scanABP(d.db.QueryRow(q, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return AddressBookPolicy{}, false, nil
	}
	if err != nil {
		return AddressBookPolicy{}, false, err
	}
	return p, true, nil
}

func (d *SQLDirectory) blocksCrossABPFreeBusy(a, b loginRow) (bool, error) {
	pa, ha, err := d.resolveABPForRow(a)
	if err != nil {
		return false, err
	}
	pb, hb, err := d.resolveABPForRow(b)
	if err != nil {
		return false, err
	}
	return pairBlocksCrossABP(pa, ha, pb, hb), nil
}

func pairBlocksCrossABP(pa AddressBookPolicy, ha bool, pb AddressBookPolicy, hb bool) bool {
	if (!ha && !hb) || (ha && hb && pa.ID == pb.ID) {
		return false
	}
	return (ha && pa.BlockCrossABPFreeBusy) || (hb && pb.BlockCrossABPFreeBusy)
}

// MatchABPGAL evaluates whether a directory candidate is visible in the policy's GAL.
func MatchABPGAL(pol AddressBookPolicy, c DynamicCandidate) bool {
	if !matchAllowList(pol.GALDomains, c.Domain) {
		return false
	}
	if !matchAllowList(pol.GALDepartments, c.Department) {
		return false
	}
	if !matchAllowList(pol.GALOffices, c.Office) {
		return false
	}
	if !matchAllowList(pol.GALCompanies, c.Company) {
		return false
	}
	return matchOptionalFilterExpr(pol.GALFilterExpr, c)
}

// MatchABPRoom evaluates whether a resource mailbox candidate is visible under the policy.
func MatchABPRoom(pol AddressBookPolicy, c DynamicCandidate) bool {
	if !matchAllowList(pol.RoomDomains, c.Domain) {
		return false
	}
	if !matchAllowList(pol.RoomDepartments, c.Department) {
		return false
	}
	if !matchAllowList(pol.RoomOffices, c.Office) {
		return false
	}
	return matchOptionalFilterExpr(pol.RoomFilterExpr, c)
}

func matchAllowList(allowed []string, actual string) bool {
	if len(allowed) == 0 {
		return true
	}
	val := strings.ToLower(strings.TrimSpace(actual))
	for _, want := range allowed {
		if strings.EqualFold(strings.TrimSpace(want), val) {
			return true
		}
	}
	return false
}

func matchOptionalFilterExpr(expr string, c DynamicCandidate) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	node, err := ParseDynamicFilterExpr(expr)
	if err != nil {
		return false
	}
	return node.eval(c)
}

func (d *SQLDirectory) filterGALEntriesByABP(caller string, pol AddressBookPolicy, entries []GALEntry) ([]GALEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}
	cands, err := d.loadDynamicCandidatesForEntries(entries)
	if err != nil {
		return nil, err
	}
	callerLow := strings.ToLower(strings.TrimSpace(caller))
	out := make([]GALEntry, 0, len(entries))
	for i := range entries {
		e := entries[i]
		addrLow := strings.ToLower(strings.TrimSpace(e.Address))
		if addrLow == callerLow {
			out = append(out, e)
			continue
		}
		cand := cands[addrLow]
		if e.DisplayType == dtRoom || e.DisplayType == dtEquipment {
			if MatchABPRoom(pol, cand) {
				out = append(out, e)
			}
			continue
		}
		if MatchABPGAL(pol, cand) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (d *SQLDirectory) filterRoomsByABP(pol AddressBookPolicy, rooms []GALEntry) ([]GALEntry, error) {
	if len(rooms) == 0 {
		return rooms, nil
	}
	cands, err := d.loadDynamicCandidatesForEntries(rooms)
	if err != nil {
		return nil, err
	}
	out := make([]GALEntry, 0, len(rooms))
	for i := range rooms {
		r := rooms[i]
		if MatchABPRoom(pol, cands[strings.ToLower(strings.TrimSpace(r.Address))]) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (d *SQLDirectory) loadDynamicCandidatesForEntries(entries []GALEntry) (out map[string]DynamicCandidate, err error) {
	out = make(map[string]DynamicCandidate, len(entries))
	if len(entries) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(entries))
	args := []any{0x3A18001F, 0x3A19001F, 0x3A17001F, 0x3A16001F}
	for i := range entries {
		low := strings.ToLower(strings.TrimSpace(entries[i].Address))
		placeholders[i] = "?"
		args = append(args, low)
		out[low] = DynamicCandidate{Username: low, Domain: emailDomainPart(low)}
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	q := `SELECT LOWER(u.username), p.proptag, COALESCE(p.propval_str, '')
	        FROM users u
	        JOIN user_properties p ON p.user_id = u.id AND p.order_id = 1
	       WHERE p.proptag IN (?, ?, ?, ?)
	         AND LOWER(u.username) IN (` + strings.Join(placeholders, ",") + `)`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var user, val string
		var tag uint32
		if sErr := rows.Scan(&user, &tag, &val); sErr != nil {
			return nil, sErr
		}
		cand := out[user]
		setCandidateTag(&cand, tag, val)
		out[user] = cand
	}
	return out, rows.Err()
}

func setCandidateTag(c *DynamicCandidate, tag uint32, val string) {
	switch tag {
	case 0x3A18001F:
		c.Department = val
	case 0x3A19001F:
		c.Office = val
	case 0x3A17001F:
		c.Title = val
	case 0x3A16001F:
		c.Company = val
	}
}

// PreviewABP evaluates which GAL entries and rooms an ABP would show.
func (d *SQLDirectory) PreviewABP(id int64) (ABPPreviewResult, error) {
	pol, found, err := d.GetAddressBookPolicy(id)
	if err != nil {
		return ABPPreviewResult{}, err
	}
	if !found {
		return ABPPreviewResult{}, errors.New("address book policy not found")
	}
	recs, err := d.ListOABRecordsForScope(pol.ScopeType, pol.ScopeID)
	if err != nil {
		return ABPPreviewResult{}, err
	}
	return buildABPPreviewFromRecords(pol, recs), nil
}

func buildABPPreviewFromRecords(pol AddressBookPolicy, recs []OABRecord) ABPPreviewResult {
	galList := make([]GALEntry, 0)
	roomList := make([]GALEntry, 0)
	for i := range recs {
		r := recs[i]
		if r.HiddenFrom&HideFromGAL != 0 {
			continue
		}
		cand := dynamicCandidateFromOAB(r)
		entry := GALEntry{DisplayName: r.DisplayName, Address: r.Address, DisplayType: r.DisplayType, Capacity: r.Capacity}
		if r.DisplayType == dtRoom || r.DisplayType == dtEquipment {
			if MatchABPRoom(pol, cand) {
				roomList = append(roomList, entry)
				galList = append(galList, entry)
			}
			continue
		}
		if MatchABPGAL(pol, cand) {
			galList = append(galList, entry)
		}
	}
	return ABPPreviewResult{
		PolicyID: pol.ID, Name: pol.Name,
		GALCount: len(galList), RoomCount: len(roomList),
		GAL: galList, Rooms: roomList,
	}
}

func dynamicCandidateFromOAB(r OABRecord) DynamicCandidate {
	return DynamicCandidate{
		Username:   strings.ToLower(strings.TrimSpace(r.Address)),
		Domain:     emailDomainPart(r.Address),
		Department: r.Props[0x3A18001F],
		Office:     r.Props[0x3A19001F],
		Title:      r.Props[0x3A17001F],
		Company:    r.Props[0x3A16001F],
	}
}

func rollbackOnErr(tx *sql.Tx, err *error) {
	if *err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return
		}
	}
}
