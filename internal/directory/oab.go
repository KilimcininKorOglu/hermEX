package directory

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultOABRefreshMinutes = 60
	MinOABRefreshMinutes     = 5
	MaxOABRefreshMinutes     = 1440
	DefaultOABDiffRetention  = 7
	MaxOABDiffRetention      = 30
)

// OABSettings configures automatic Offline Address Book generation and retention.
type OABSettings struct {
	Enabled        bool  `json:"enabled"`
	RefreshMinutes int   `json:"refresh_minutes"`
	DiffRetention  int   `json:"diff_retention"`
	UpdatedAt      int64 `json:"updated_at"`
}

// OABTenantScope identifies one isolated OAB tenant (either an organization or
// a standalone domain not assigned to an organization).
type OABTenantScope struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
	Name      string `json:"name"`
}

// OABOALState persists the last published metadata and sequence number of one
// Offline Address List inside a tenant's OAB bundle.
type OABOALState struct {
	OABGUID          string `json:"oab_guid"`
	ListKey          string `json:"list_key"`
	OALGUID          string `json:"oal_guid"`
	Seq              int    `json:"seq"`
	RecordCount      int    `json:"record_count"`
	ContentHash      string `json:"content_hash"`
	FullSize         int64  `json:"full_size"`
	UncompressedSize int64  `json:"uncompressed_size"`
	DiffCount        int    `json:"diff_count"`
	UpdatedAt        int64  `json:"updated_at"`
}

// OABTenantState describes a tenant's OAB container GUID and generation status.
type OABTenantState struct {
	ScopeType   string        `json:"scope_type"`
	ScopeID     int64         `json:"scope_id"`
	ScopeName   string        `json:"scope_name,omitempty"`
	OABGUID     string        `json:"oab_guid"`
	OABURL      string        `json:"oab_url,omitempty"`
	LastBuiltAt int64         `json:"last_built_at"`
	LastError   string        `json:"last_error,omitempty"`
	OALs        []OABOALState `json:"oals,omitempty"`
}

// OABRecord holds the directory attributes required to encode one OABv4 recipient record.
type OABRecord struct {
	Address             string
	DisplayName         string
	DisplayType         int
	HiddenFrom          uint32
	Capacity            int
	Owner               string
	StorePath           string
	Props               map[uint32]string
	Aliases             []string
	SeniorityIndex      int
	IsHierarchicalGroup bool
	ManagerEmail        string
}

func validateOABSettings(s OABSettings) error {
	if s.RefreshMinutes < MinOABRefreshMinutes || s.RefreshMinutes > MaxOABRefreshMinutes {
		return fmt.Errorf("directory: oab refresh_minutes must be between %d and %d", MinOABRefreshMinutes, MaxOABRefreshMinutes)
	}
	if s.DiffRetention < 0 || s.DiffRetention > MaxOABDiffRetention {
		return fmt.Errorf("directory: oab diff_retention must be between 0 and %d", MaxOABDiffRetention)
	}
	return nil
}

func validateOABScope(scopeType string, scopeID int64) error {
	if (scopeType != RuleScopeOrg && scopeType != RuleScopeDomain && scopeType != RuleScopeABP) || scopeID <= 0 {
		return fmt.Errorf("directory: invalid oab scope %q:%d", scopeType, scopeID)
	}
	return nil
}

func newOABUUID() (string, error) {
	var b [16]byte
	if n, err := rand.Read(b[:]); err != nil || n != len(b) {
		if err != nil {
			return "", err
		}
		return "", errors.New("directory: short random read for OAB UUID")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GetOABSettings returns the stored OAB generation settings, or found=false when unset.
func (d *SQLDirectory) GetOABSettings() (OABSettings, bool, error) {
	var s OABSettings
	var enabledInt int
	err := d.db.QueryRow(
		`SELECT enabled, refresh_minutes, diff_retention, updated_at FROM oab_settings WHERE id = 1`,
	).Scan(&enabledInt, &s.RefreshMinutes, &s.DiffRetention, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OABSettings{}, false, nil
	}
	if err != nil {
		return OABSettings{}, false, err
	}
	s.Enabled = enabledInt != 0
	return s, true, nil
}

// SetOABSettings persists OAB generation settings after validating bounds.
func (d *SQLDirectory) SetOABSettings(s OABSettings) error {
	if err := validateOABSettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO oab_settings (id, enabled, refresh_minutes, diff_retention, updated_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   refresh_minutes = VALUES(refresh_minutes),
		   diff_retention = VALUES(diff_retention),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), s.RefreshMinutes, s.DiffRetention, now,
	)
	return err
}

// ListOABTenantScopes returns every active isolated OAB tenant scope (orgs and orgless domains).
func (d *SQLDirectory) ListOABTenantScopes() (out []OABTenantScope, err error) {
	rows, err := d.db.Query(
		`SELECT CASE WHEN d.org_id <> 0 THEN 'org' ELSE 'domain' END AS scope_type,
		        CASE WHEN d.org_id <> 0 THEN d.org_id ELSE d.id END AS scope_id,
		        CASE WHEN d.org_id <> 0 THEN COALESCE(o.name, CONCAT('org-', d.org_id)) ELSE d.domainname END AS scope_name
		   FROM domains d
		   LEFT JOIN orgs o ON o.id = d.org_id
		  WHERE d.domain_status = 0
		  GROUP BY scope_type, scope_id, scope_name
		  ORDER BY scope_type, scope_id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s OABTenantScope
		if err := rows.Scan(&s.ScopeType, &s.ScopeID, &s.Name); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	abps, aErr := d.listABPOABScopes()
	if aErr != nil {
		return nil, aErr
	}
	return append(out, abps...), nil
}

func (d *SQLDirectory) listABPOABScopes() (out []OABTenantScope, err error) {
	rows, err := d.db.Query(`SELECT id, name FROM address_book_policies WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s OABTenantScope
		s.ScopeType = RuleScopeABP
		if sErr := rows.Scan(&s.ScopeID, &s.Name); sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ResolveUserOABScope resolves the user's OAB tenant scope (active ABP first, then org/domain).
func (d *SQLDirectory) ResolveUserOABScope(user string) (scopeType string, scopeID int64, ok bool, err error) {
	user = strings.ToLower(strings.TrimSpace(user))
	if user == "" {
		return "", 0, false, nil
	}
	row, found, err := d.resolve(user)
	if err != nil || !found {
		return "", 0, false, err
	}
	if pol, hasABP, aErr := d.resolveABPForRow(row); aErr != nil {
		return "", 0, false, aErr
	} else if hasABP {
		return RuleScopeABP, pol.ID, true, nil
	}
	if row.orgID != 0 {
		return RuleScopeOrg, row.orgID, true, nil
	}
	return RuleScopeDomain, row.domainID, true, nil
}

// EnsureOABTenant returns the tenant's persistent OAB container GUID, creating one if absent.
func (d *SQLDirectory) EnsureOABTenant(scopeType string, scopeID int64) (OABTenantState, error) {
	if err := validateOABScope(scopeType, scopeID); err != nil {
		return OABTenantState{}, err
	}
	if st, found, err := d.GetOABTenantByScope(scopeType, scopeID); err != nil || found {
		return st, err
	}
	guid, err := newOABUUID()
	if err != nil {
		return OABTenantState{}, err
	}
	if _, err := d.db.Exec(
		`INSERT IGNORE INTO oab_tenants (scope_type, scope_id, oab_guid, last_built_at, last_error)
		 VALUES (?, ?, ?, 0, '')`,
		scopeType, scopeID, guid,
	); err != nil {
		return OABTenantState{}, err
	}
	st, found, err := d.GetOABTenantByScope(scopeType, scopeID)
	if err != nil {
		return OABTenantState{}, err
	}
	if !found {
		return OABTenantState{}, fmt.Errorf("directory: oab tenant %s:%d not found after insert", scopeType, scopeID)
	}
	return st, nil
}

func (d *SQLDirectory) scanTenantRow(row *sql.Row) (OABTenantState, bool, error) {
	var st OABTenantState
	err := row.Scan(&st.ScopeType, &st.ScopeID, &st.OABGUID, &st.LastBuiltAt, &st.LastError, &st.ScopeName)
	if errors.Is(err, sql.ErrNoRows) {
		return OABTenantState{}, false, nil
	}
	if err != nil {
		return OABTenantState{}, false, err
	}
	oals, err := d.listOALsForTenant(st.OABGUID)
	if err != nil {
		return OABTenantState{}, false, err
	}
	st.OALs = oals
	return st, true, nil
}

const tenantSelectCols = `SELECT t.scope_type, t.scope_id, t.oab_guid, t.last_built_at, t.last_error,
        CASE
          WHEN t.scope_type = 'org' THEN COALESCE(o.name, '')
          WHEN t.scope_type = 'abp' THEN COALESCE(p.name, '')
          ELSE COALESCE(dm.domainname, '')
        END AS scope_name
   FROM oab_tenants t
   LEFT JOIN orgs o ON t.scope_type = 'org' AND o.id = t.scope_id
   LEFT JOIN domains dm ON t.scope_type = 'domain' AND dm.id = t.scope_id
   LEFT JOIN address_book_policies p ON t.scope_type = 'abp' AND p.id = t.scope_id`

// GetOABTenantByGUID looks up one OAB tenant state by its persistent container GUID.
func (d *SQLDirectory) GetOABTenantByGUID(guid string) (OABTenantState, bool, error) {
	guid = strings.ToLower(strings.TrimSpace(guid))
	if guid == "" {
		return OABTenantState{}, false, nil
	}
	row := d.db.QueryRow(tenantSelectCols+` WHERE t.oab_guid = ?`, guid)
	return d.scanTenantRow(row)
}

// GetOABTenantByScope looks up one OAB tenant state by scope.
func (d *SQLDirectory) GetOABTenantByScope(scopeType string, scopeID int64) (OABTenantState, bool, error) {
	if err := validateOABScope(scopeType, scopeID); err != nil {
		return OABTenantState{}, false, err
	}
	row := d.db.QueryRow(tenantSelectCols+` WHERE t.scope_type = ? AND t.scope_id = ?`, scopeType, scopeID)
	return d.scanTenantRow(row)
}

func (d *SQLDirectory) listOALsForTenant(oabGUID string) (out []OABOALState, err error) {
	rows, err := d.db.Query(
		`SELECT oab_guid, list_key, oal_guid, seq, record_count, content_hash, full_size, uncompressed_size, diff_count, updated_at
		   FROM oab_oals
		  WHERE oab_guid = ?
		  ORDER BY list_key`,
		oabGUID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s OABOALState
		if err := rows.Scan(
			&s.OABGUID, &s.ListKey, &s.OALGUID, &s.Seq, &s.RecordCount,
			&s.ContentHash, &s.FullSize, &s.UncompressedSize, &s.DiffCount, &s.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListOABTenants lists every registered OAB tenant together with its OAL metadata.
func (d *SQLDirectory) ListOABTenants() (out []OABTenantState, err error) {
	rows, err := d.db.Query(
		`SELECT t.scope_type, t.scope_id, t.oab_guid, t.last_built_at, t.last_error,
		        CASE
		          WHEN t.scope_type = 'org' THEN COALESCE(o.name, '')
		          WHEN t.scope_type = 'abp' THEN COALESCE(p.name, '')
		          ELSE COALESCE(dm.domainname, '')
		        END AS scope_name
		   FROM oab_tenants t
		   LEFT JOIN orgs o ON t.scope_type = 'org' AND o.id = t.scope_id
		   LEFT JOIN domains dm ON t.scope_type = 'domain' AND dm.id = t.scope_id
		   LEFT JOIN address_book_policies p ON t.scope_type = 'abp' AND p.id = t.scope_id
		  ORDER BY t.scope_type, t.scope_id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var st OABTenantState
		if err := rows.Scan(&st.ScopeType, &st.ScopeID, &st.OABGUID, &st.LastBuiltAt, &st.LastError, &st.ScopeName); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		oals, err := d.listOALsForTenant(out[i].OABGUID)
		if err != nil {
			return nil, err
		}
		out[i].OALs = oals
	}
	return out, nil
}

// UpdateOABTenantBuild records the timestamp and last error for a tenant OAB rebuild.
func (d *SQLDirectory) UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error {
	_, err := d.db.Exec(
		`UPDATE oab_tenants SET last_built_at = ?, last_error = ? WHERE oab_guid = ?`,
		builtAt, lastErr, strings.ToLower(strings.TrimSpace(oabGUID)),
	)
	return err
}

// EnsureOABOAL returns one OAL's persistent GUID and sequence state, creating it if absent.
func (d *SQLDirectory) EnsureOABOAL(oabGUID, listKey string) (OABOALState, error) {
	oabGUID = strings.ToLower(strings.TrimSpace(oabGUID))
	listKey = strings.ToLower(strings.TrimSpace(listKey))
	if oabGUID == "" || listKey == "" {
		return OABOALState{}, errors.New("directory: oab_guid and list_key are required")
	}
	if st, found, err := d.getOABOAL(oabGUID, listKey); err != nil || found {
		return st, err
	}
	guid, err := newOABUUID()
	if err != nil {
		return OABOALState{}, err
	}
	if _, err := d.db.Exec(
		`INSERT IGNORE INTO oab_oals (oab_guid, list_key, oal_guid) VALUES (?, ?, ?)`,
		oabGUID, listKey, guid,
	); err != nil {
		return OABOALState{}, err
	}
	st, found, err := d.getOABOAL(oabGUID, listKey)
	if err != nil {
		return OABOALState{}, err
	}
	if !found {
		return OABOALState{}, fmt.Errorf("directory: oab_oals %s/%s missing after insert", oabGUID, listKey)
	}
	return st, nil
}

func (d *SQLDirectory) getOABOAL(oabGUID, listKey string) (OABOALState, bool, error) {
	var s OABOALState
	err := d.db.QueryRow(
		`SELECT oab_guid, list_key, oal_guid, seq, record_count, content_hash, full_size, uncompressed_size, diff_count, updated_at
		   FROM oab_oals
		  WHERE oab_guid = ? AND list_key = ?`,
		oabGUID, listKey,
	).Scan(&s.OABGUID, &s.ListKey, &s.OALGUID, &s.Seq, &s.RecordCount,
		&s.ContentHash, &s.FullSize, &s.UncompressedSize, &s.DiffCount, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OABOALState{}, false, nil
	}
	if err != nil {
		return OABOALState{}, false, err
	}
	return s, true, nil
}

// SaveOABOAL persists updated sequence, size, hash, and diff count for an OAL.
func (d *SQLDirectory) SaveOABOAL(st OABOALState) error {
	_, err := d.db.Exec(
		`UPDATE oab_oals
		    SET seq = ?, record_count = ?, content_hash = ?, full_size = ?,
		        uncompressed_size = ?, diff_count = ?, updated_at = ?
		  WHERE oab_guid = ? AND list_key = ?`,
		st.Seq, st.RecordCount, st.ContentHash, st.FullSize,
		st.UncompressedSize, st.DiffCount, st.UpdatedAt, st.OABGUID, st.ListKey,
	)
	return err
}

func oabScopePredicate(scopeType string, scopeID int64) (string, any, error) {
	if err := validateOABScope(scopeType, scopeID); err != nil {
		return "", nil, err
	}
	if scopeType == RuleScopeOrg {
		return `d.org_id = ?`, scopeID, nil
	}
	return `d.org_id = 0 AND u.domain_id = ?`, scopeID, nil
}

// ListOABRecordsForScope loads all active address book objects within the given tenant or ABP scope.
func (d *SQLDirectory) ListOABRecordsForScope(scopeType string, scopeID int64) ([]OABRecord, error) {
	if scopeType == RuleScopeABP {
		return d.listOABRecordsForABP(scopeID)
	}
	scopeSQL, scopeArg, err := oabScopePredicate(scopeType, scopeID)
	if err != nil {
		return nil, err
	}
	recs, byID, byAddr, err := d.loadOABBaseRecords(scopeSQL, scopeArg)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return recs, nil
	}
	if err := d.attachOABProps(scopeSQL, scopeArg, recs, byID); err != nil {
		return nil, err
	}
	if err := d.attachOABAliases(scopeSQL, scopeArg, recs, byAddr); err != nil {
		return nil, err
	}
	d.attachOABHABMeta(recs)
	return recs, nil
}

func (d *SQLDirectory) listOABRecordsForABP(abpID int64) ([]OABRecord, error) {
	pol, found, err := d.GetAddressBookPolicy(abpID)
	if err != nil {
		return nil, err
	}
	if !found {
		return []OABRecord{}, nil
	}
	all, err := d.ListOABRecordsForScope(pol.ScopeType, pol.ScopeID)
	if err != nil {
		return nil, err
	}
	out := make([]OABRecord, 0, len(all))
	for i := range all {
		r := all[i]
		cand := dynamicCandidateFromOAB(r)
		if r.DisplayType == dtRoom || r.DisplayType == dtEquipment {
			if MatchABPRoom(pol, cand) {
				out = append(out, r)
			}
			continue
		}
		if MatchABPGAL(pol, cand) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (d *SQLDirectory) attachOABHABMeta(recs []OABRecord) {
	for i := range recs {
		meta, found, err := d.GetUserHABMeta(recs[i].Address)
		if err != nil || !found {
			continue
		}
		recs[i].SeniorityIndex = meta.SeniorityIndex
		recs[i].IsHierarchicalGroup = meta.IsHierarchicalGroup
		recs[i].ManagerEmail = meta.ManagerEmail
	}
}

func (d *SQLDirectory) loadOABBaseRecords(scopeSQL string, scopeArg any) (out []OABRecord, byID map[int64]int, byAddr map[string]int, err error) {
	const prDisplayName = 0x3001001F
	// #nosec G202 -- scopeSQL comes from oabScopePredicate static switch
	q := `
SELECT u.id, u.username, u.display_type, u.maildir,
       dn.propval_str, hg.propval_str, hb.propval_str, cap.propval_str, ml.owner
  FROM users u JOIN domains d ON u.domain_id = d.id
  LEFT JOIN user_properties dn ON dn.user_id = u.id AND dn.proptag = ? AND dn.order_id = 1
  LEFT JOIN user_properties hg ON hg.user_id = u.id AND hg.proptag = ? AND hg.order_id = 1
  LEFT JOIN user_properties hb ON hb.user_id = u.id AND hb.proptag = ? AND hb.order_id = 1
  LEFT JOIN user_properties cap ON cap.user_id = u.id AND cap.proptag = ? AND cap.order_id = 1
  LEFT JOIN mlists ml ON ml.listname = u.username
 WHERE u.display_type IN (?, ?, ?, ?, ?)
   AND (u.maildir <> '' OR u.display_type IN (?, ?))
   AND (u.address_status & ?) = ?
   AND (u.address_status & ?) = 0
   AND d.domain_status = 0
   AND ` + scopeSQL + `
 ORDER BY u.username`
	args := []any{
		prDisplayName, PropAttrHiddenMask, PropAttrHidden, prRoomCapacity,
		dtMailuser, dtDistlist, dtContact, dtRoom, dtEquipment,
		dtDistlist, dtContact,
		afUserMask, afUserNormal, afDomainMask,
		scopeArg,
	}
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	defer closeRows(rows, &err)
	byID = map[int64]int{}
	byAddr = map[string]int{}
	for rows.Next() {
		uid, rec, err := d.scanOABRecordRow(rows)
		if err != nil {
			return nil, nil, nil, err
		}
		idx := len(out)
		byID[uid] = idx
		byAddr[strings.ToLower(rec.Address)] = idx
		out = append(out, rec)
	}
	return out, byID, byAddr, rows.Err()
}

func (d *SQLDirectory) scanOABRecordRow(rows *sql.Rows) (int64, OABRecord, error) {
	var uid int64
	var addr, maildir string
	var displayType int
	var name, hideMask, hideBool, capStr, ownerStr sql.NullString
	if err := rows.Scan(&uid, &addr, &displayType, &maildir, &name, &hideMask, &hideBool, &capStr, &ownerStr); err != nil {
		return 0, OABRecord{}, err
	}
	display := addr
	if name.Valid && name.String != "" {
		display = name.String
	}
	var storePath string
	if maildir != "" {
		storePath = d.storePath(maildir)
	}
	capacity, err := parseRoomCapacity(capStr.String)
	if err != nil {
		return 0, OABRecord{}, fmt.Errorf("directory: %s: %w", addr, err)
	}
	return uid, OABRecord{
		Address:     addr,
		DisplayName: display,
		DisplayType: displayType,
		HiddenFrom:  hideMaskFromProps(hideMask, hideBool),
		Capacity:    capacity,
		Owner:       ownerStr.String,
		StorePath:   storePath,
		Props:       map[uint32]string{},
	}, nil
}

func (d *SQLDirectory) attachOABProps(scopeSQL string, scopeArg any, recs []OABRecord, byID map[int64]int) (err error) {
	// #nosec G202 -- scopeSQL comes from oabScopePredicate static switch
	q := `
SELECT p.user_id, p.proptag, p.propval_str
  FROM user_properties p
  JOIN users u ON p.user_id = u.id
  JOIN domains d ON u.domain_id = d.id
 WHERE p.order_id = 1
   AND p.propval_str IS NOT NULL
   AND d.domain_status = 0
   AND ` + scopeSQL
	rows, err := d.db.Query(q, scopeArg)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var uid int64
		var tag uint32
		var val string
		if err := rows.Scan(&uid, &tag, &val); err != nil {
			return err
		}
		if idx, ok := byID[uid]; ok {
			recs[idx].Props[tag] = val
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) attachOABAliases(scopeSQL string, scopeArg any, recs []OABRecord, byAddr map[string]int) (err error) {
	// #nosec G202 -- scopeSQL comes from oabScopePredicate static switch
	q := `
SELECT a.mainname, a.aliasname
  FROM aliases a
  JOIN users u ON a.mainname = u.username
  JOIN domains d ON u.domain_id = d.id
 WHERE d.domain_status = 0
   AND (a.expires_at = 0 OR a.expires_at > ?)
   AND ` + scopeSQL + `
 ORDER BY a.aliasname`
	rows, err := d.db.Query(q, time.Now().Unix(), scopeArg)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var mainName, aliasName string
		if err := rows.Scan(&mainName, &aliasName); err != nil {
			return err
		}
		if idx, ok := byAddr[strings.ToLower(mainName)]; ok {
			recs[idx].Aliases = append(recs[idx].Aliases, aliasName)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return d.attachOABDomainAliases(scopeSQL, scopeArg, recs)
}

func (d *SQLDirectory) attachOABDomainAliases(scopeSQL string, scopeArg any, recs []OABRecord) (err error) {
	// #nosec G202 -- scopeSQL comes from oabScopePredicate static switch
	q := `
SELECT d.domainname, da.alias_domain
  FROM domain_aliases da
  JOIN domains d ON d.id = da.target_domain_id
 WHERE d.domain_status = 0 AND da.status = 0
   AND ` + scopeSQL + `
 ORDER BY da.alias_domain`
	q = strings.ReplaceAll(q, "u.domain_id", "d.id")
	rows, err := d.db.Query(q, scopeArg)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	byTarget := map[string][]string{}
	for rows.Next() {
		var target, alias string
		if err := rows.Scan(&target, &alias); err != nil {
			return err
		}
		low := strings.ToLower(target)
		byTarget[low] = append(byTarget[low], alias)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	appendOABDomainAliasAddrs(recs, byTarget)
	return nil
}

func appendOABDomainAliasAddrs(recs []OABRecord, byTarget map[string][]string) {
	if len(byTarget) == 0 {
		return
	}
	for i := range recs {
		appendRecordAliasDomains(&recs[i], byTarget)
	}
}

func appendRecordAliasDomains(rec *OABRecord, byTarget map[string][]string) {
	seen := make(map[string]bool, len(rec.Aliases)+1)
	seen[strings.ToLower(rec.Address)] = true
	for j := range rec.Aliases {
		seen[strings.ToLower(rec.Aliases[j])] = true
	}
	seeds := make([]string, 0, len(rec.Aliases)+1)
	seeds = append(seeds, rec.Address)
	seeds = append(seeds, rec.Aliases...)
	for j := range seeds {
		appendSeedAliasDomains(rec, seen, seeds[j], byTarget)
	}
}

func appendSeedAliasDomains(rec *OABRecord, seen map[string]bool, seed string, byTarget map[string][]string) {
	at := strings.LastIndexByte(seed, '@')
	if at <= 0 || at == len(seed)-1 {
		return
	}
	local := strings.ToLower(seed[:at+1])
	for _, dom := range byTarget[strings.ToLower(seed[at+1:])] {
		cand := local + dom
		if !seen[cand] {
			seen[cand] = true
			rec.Aliases = append(rec.Aliases, cand)
		}
	}
}
