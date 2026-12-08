package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/kql"
)

// EDiscoveryHoldTarget identifies one mailbox, domain, org, or global scope bound to a hold.
type EDiscoveryHoldTarget struct {
	ID          int64  `json:"id"`
	HoldID      int64  `json:"hold_id"`
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id"`
	TargetLabel string `json:"target_label"`
}

// EDiscoveryHold represents a query-based or unconditional In-Place Hold
// mapped to [MS-OXWSEDISC] SetHoldOnMailboxes / InPlaceHoldIdentity.
type EDiscoveryHold struct {
	ID                   int64                  `json:"id"`
	HoldGUID             string                 `json:"hold_guid"`
	CaseID               *int64                 `json:"case_id,omitempty"`
	Name                 string                 `json:"name"`
	Query                string                 `json:"query"`
	ItemHoldPeriodDays   int                    `json:"item_hold_period_days"`
	Enabled              bool                   `json:"enabled"`
	ExpiresAt            int64                  `json:"expires_at"`
	IncludePublicFolders bool                   `json:"include_public_folders"`
	Comment              string                 `json:"comment"`
	CreatedBy            string                 `json:"created_by"`
	CreatedAt            int64                  `json:"created_at"`
	UpdatedAt            int64                  `json:"updated_at"`
	Targets              []EDiscoveryHoldTarget `json:"targets"`
}

// EffectiveHold represents a normalized active hold (either LitigationHold or
// Query-Based In-Place Hold) evaluated when protecting items on edit/delete/purge.
type EffectiveHold struct {
	Source             string `json:"source"`
	HoldID             int64  `json:"hold_id"`
	HoldGUID           string `json:"hold_guid,omitempty"`
	Name               string `json:"name"`
	Query              string `json:"query"`
	ItemHoldPeriodDays int    `json:"item_hold_period_days"`
}

// IsActive reports whether the hold is enabled and unexpired at now.
func (h EDiscoveryHold) IsActive(now time.Time) bool {
	if !h.Enabled {
		return false
	}
	return h.ExpiresAt == 0 || h.ExpiresAt > now.Unix()
}

// CreateEDiscoveryHold validates KQL syntax and targets, persists a new In-Place Hold, and returns its ID.
func (d *SQLDirectory) CreateEDiscoveryHold(h EDiscoveryHold) (id int64, err error) {
	h, err = d.prepareHold(h, true)
	if err != nil {
		return 0, err
	}
	resolved, err := d.resolveHoldTargets(h.Targets)
	if err != nil {
		return 0, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	now := time.Now().Unix()
	res, err := tx.Exec(
		`INSERT INTO ediscovery_holds
		   (hold_guid, case_id, name, query, item_hold_period_days, enabled, expires_at,
		    include_public_folders, comment, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.HoldGUID, h.CaseID, h.Name, h.Query, h.ItemHoldPeriodDays, boolToInt(h.Enabled),
		h.ExpiresAt, boolToInt(h.IncludePublicFolders), h.Comment, h.CreatedBy, now, now)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := replaceHoldTargetsTx(tx, id, resolved); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// UpdateEDiscoveryHold updates an existing In-Place Hold's query, period, targets, or status.
func (d *SQLDirectory) UpdateEDiscoveryHold(h EDiscoveryHold) (updated bool, err error) {
	if h.ID <= 0 {
		return false, errors.New("directory: hold id must be positive")
	}
	h, resolved, err := d.prepareHoldUpdate(h)
	if err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	ok, err := d.execHoldUpdateTx(tx, h)
	if err != nil || !ok {
		return ok, err
	}
	if h.Targets != nil {
		if err := replaceHoldTargetsTx(tx, h.ID, resolved); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

func (d *SQLDirectory) prepareHoldUpdate(h EDiscoveryHold) (EDiscoveryHold, []EDiscoveryHoldTarget, error) {
	prepared, err := d.prepareHold(h, false)
	if err != nil {
		return EDiscoveryHold{}, nil, err
	}
	if prepared.Targets == nil {
		return prepared, nil, nil
	}
	resolved, err := d.resolveHoldTargets(prepared.Targets)
	if err != nil {
		return EDiscoveryHold{}, nil, err
	}
	return prepared, resolved, nil
}

func (d *SQLDirectory) execHoldUpdateTx(tx *sql.Tx, h EDiscoveryHold) (bool, error) {
	res, err := tx.Exec(
		`UPDATE ediscovery_holds
		    SET name = ?, query = ?, item_hold_period_days = ?, enabled = ?, expires_at = ?,
		        include_public_folders = ?, comment = ?, updated_at = ?
		  WHERE id = ?`,
		h.Name, h.Query, h.ItemHoldPeriodDays, boolToInt(h.Enabled), h.ExpiresAt,
		boolToInt(h.IncludePublicFolders), h.Comment, time.Now().Unix(), h.ID)
	if err != nil {
		return false, err
	}
	return confirmRowUpdated(d.db, "ediscovery_holds", res, h.ID)
}

// GetEDiscoveryHold fetches an In-Place Hold and its targets by database ID.
func (d *SQLDirectory) GetEDiscoveryHold(id int64) (EDiscoveryHold, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, hold_guid, case_id, name, query, item_hold_period_days, enabled, expires_at,
		        include_public_folders, comment, created_by, created_at, updated_at
		   FROM ediscovery_holds WHERE id = ?`, id)
	return d.scanSingleEDiscoveryHold(row)
}

// GetEDiscoveryHoldByGUID fetches an In-Place Hold by its HoldGUID / InPlaceHoldIdentity.
func (d *SQLDirectory) GetEDiscoveryHoldByGUID(guid string) (EDiscoveryHold, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, hold_guid, case_id, name, query, item_hold_period_days, enabled, expires_at,
		        include_public_folders, comment, created_by, created_at, updated_at
		   FROM ediscovery_holds WHERE hold_guid = ?`, strings.TrimSpace(guid))
	return d.scanSingleEDiscoveryHold(row)
}

// ListEDiscoveryHolds lists In-Place Holds, optionally filtered to caseID when caseID > 0.
func (d *SQLDirectory) ListEDiscoveryHolds(caseID int64) (out []EDiscoveryHold, err error) {
	query := `SELECT id, hold_guid, case_id, name, query, item_hold_period_days, enabled, expires_at,
	                 include_public_folders, comment, created_by, created_at, updated_at
	            FROM ediscovery_holds`
	var args []any
	if caseID > 0 {
		query += ` WHERE case_id = ?`
		args = append(args, caseID)
	}
	query += ` ORDER BY id DESC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		h, sErr := scanEDiscoveryHold(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return d.populateHoldTargets(out)
}

// DeleteEDiscoveryHold removes an In-Place Hold and its target bindings.
func (d *SQLDirectory) DeleteEDiscoveryHold(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ediscovery_holds WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ActiveHoldsForMailbox returns every active Litigation Hold and In-Place Hold
// governing addressOrUsername (alias-resolved across user, domain, org, and global scopes).
func (d *SQLDirectory) ActiveHoldsForMailbox(addressOrUsername string, now time.Time) ([]EffectiveHold, error) {
	target := strings.ToLower(strings.TrimSpace(addressOrUsername))
	if target == "" {
		return nil, nil
	}
	if canon, ok, err := d.resolveAliasMainname(target); err != nil {
		return nil, err
	} else if ok {
		target = canon
	}
	var userID, domainID, orgID int64
	err := d.db.QueryRow(
		`SELECT u.id, u.domain_id, d.org_id
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE u.username = ?`, target).Scan(&userID, &domainID, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.collectEffectiveHolds(userID, domainID, orgID, false, now.Unix())
}

// ActiveHoldsForMaildir returns active holds governing a disk store path
// (primary maildir, online archive maildir, or domain public folder store).
func (d *SQLDirectory) ActiveHoldsForMaildir(maildir string, now time.Time) ([]EffectiveHold, error) {
	md := strings.TrimSpace(maildir)
	if md == "" {
		return nil, nil
	}
	var userID, domainID, orgID int64
	err := d.db.QueryRow(
		`SELECT u.id, u.domain_id, d.org_id
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE u.maildir = ? OR u.archive_maildir = ? LIMIT 1`, md, md).Scan(&userID, &domainID, &orgID)
	if err == nil {
		return d.collectEffectiveHolds(userID, domainID, orgID, false, now.Unix())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	dom, found, dErr := d.resolveDomainByPublicDir(md)
	if dErr != nil || !found {
		return nil, dErr
	}
	return d.collectEffectiveHolds(0, dom.ID, dom.OrgID, true, now.Unix())
}

// ActiveHoldsForDomainPublicFolder returns active domain/org holds protecting domain's public store.
func (d *SQLDirectory) ActiveHoldsForDomainPublicFolder(domain string, now time.Time) ([]EffectiveHold, error) {
	var domID, orgID int64
	err := d.db.QueryRow(`SELECT id, org_id FROM domains WHERE domainname = ?`,
		strings.ToLower(strings.TrimSpace(domain))).Scan(&domID, &orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.collectEffectiveHolds(0, domID, orgID, true, now.Unix())
}

func (d *SQLDirectory) resolveDomainByPublicDir(storeDir string) (DomainInfo, bool, error) {
	domains, err := d.ListDomains()
	if err != nil {
		return DomainInfo{}, false, err
	}
	slash := strings.ToLower(strings.ReplaceAll(strings.TrimRight(storeDir, "/\\"), "\\", "/"))
	for _, dom := range domains {
		name := strings.ToLower(dom.Name)
		if strings.HasSuffix(slash, "/public/"+name) {
			return dom, true, nil
		}
	}
	return DomainInfo{}, false, nil
}

func (d *SQLDirectory) collectEffectiveHolds(userID, domainID, orgID int64, publicOnly bool, nowSec int64) ([]EffectiveHold, error) {
	var out []EffectiveHold
	litHolds, err := d.queryMatchingLitigationHolds(userID, domainID, orgID, publicOnly, nowSec)
	if err != nil {
		return nil, err
	}
	out = append(out, litHolds...)
	edHolds, err := d.queryMatchingEDiscoveryHolds(userID, domainID, orgID, publicOnly, nowSec)
	if err != nil {
		return nil, err
	}
	return append(out, edHolds...), nil
}

func (d *SQLDirectory) queryMatchingLitigationHolds(userID, domainID, orgID int64, publicOnly bool, nowSec int64) (out []EffectiveHold, err error) {
	rows, err := d.db.Query(
		`SELECT id, target_label
		   FROM litigation_holds
		  WHERE enabled = 1
		    AND (expires_at = 0 OR expires_at > ?)
		    AND (
		         (? = 0 AND target_type = 'user' AND target_id = ?)
		      OR (target_type = 'domain' AND target_id = ?)
		      OR (? > 0 AND target_type = 'org' AND target_id = ?)
		    )`,
		nowSec, boolToInt(publicOnly), userID, domainID, orgID, orgID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		var label string
		if sErr := rows.Scan(&id, &label); sErr != nil {
			return nil, sErr
		}
		out = append(out, EffectiveHold{Source: "litigation_hold", HoldID: id, Name: label})
	}
	return out, rows.Err()
}

func (d *SQLDirectory) queryMatchingEDiscoveryHolds(userID, domainID, orgID int64, publicOnly bool, nowSec int64) (out []EffectiveHold, err error) {
	rows, err := d.db.Query(
		`SELECT DISTINCT h.id, h.hold_guid, h.name, h.query, h.item_hold_period_days
		   FROM ediscovery_holds h
		   JOIN ediscovery_hold_targets t ON t.hold_id = h.id
		  WHERE h.enabled = 1
		    AND (h.expires_at = 0 OR h.expires_at > ?)
		    AND (? = 0 OR h.include_public_folders = 1 OR t.target_type = 'public_folder')
		    AND (
		         t.target_type = 'all'
		      OR (? = 0 AND t.target_type = 'user' AND t.target_id = ?)
		      OR (t.target_type IN ('domain', 'public_folder') AND t.target_id = ?)
		      OR (? > 0 AND t.target_type = 'org' AND t.target_id = ?)
		    )`,
		nowSec, boolToInt(publicOnly), boolToInt(publicOnly), userID, domainID, orgID, orgID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var eh EffectiveHold
		eh.Source = "ediscovery_hold"
		if sErr := rows.Scan(&eh.HoldID, &eh.HoldGUID, &eh.Name, &eh.Query, &eh.ItemHoldPeriodDays); sErr != nil {
			return nil, sErr
		}
		out = append(out, eh)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) prepareHold(h EDiscoveryHold, isCreate bool) (EDiscoveryHold, error) {
	h.Name = strings.TrimSpace(h.Name)
	h.Query = strings.TrimSpace(h.Query)
	h.Comment = strings.TrimSpace(h.Comment)
	h.CreatedBy = strings.ToLower(strings.TrimSpace(h.CreatedBy))
	if err := validateHoldPayload(h); err != nil {
		return EDiscoveryHold{}, err
	}
	if isCreate && strings.TrimSpace(h.HoldGUID) == "" {
		guid, err := newOABUUID()
		if err != nil {
			return EDiscoveryHold{}, err
		}
		h.HoldGUID = strings.ToUpper(guid)
	}
	return h, nil
}

func validateHoldPayload(h EDiscoveryHold) error {
	if h.Name == "" || len([]rune(h.Name)) > MaxEDiscoveryCaseNameLen {
		return fmt.Errorf("directory: hold name must be 1..%d characters", MaxEDiscoveryCaseNameLen)
	}
	if containsControlBreak(h.Name) || containsControlBreak(h.Comment) || containsControlBreak(h.Query) {
		return errors.New("directory: hold fields cannot contain CR/LF/NUL")
	}
	if h.ItemHoldPeriodDays < 0 || h.ExpiresAt < 0 {
		return errors.New("directory: hold durations cannot be negative")
	}
	if err := kql.Validate(h.Query); err != nil {
		return fmt.Errorf("directory: invalid KQL hold query: %w", err)
	}
	return nil
}

func (d *SQLDirectory) resolveHoldTargets(targets []EDiscoveryHoldTarget) ([]EDiscoveryHoldTarget, error) {
	out := make([]EDiscoveryHoldTarget, 0, len(targets))
	seen := map[string]bool{}
	for _, tgt := range targets {
		tt := strings.ToLower(strings.TrimSpace(tgt.TargetType))
		tl := strings.TrimSpace(tgt.TargetLabel)
		res, err := d.resolveEDiscoveryTarget(tt, tgt.TargetID, tl)
		if err != nil {
			return nil, err
		}
		key := tt + "|" + res.label
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, EDiscoveryHoldTarget{
			TargetType:  tt,
			TargetID:    res.id,
			TargetLabel: res.label,
		})
	}
	return out, nil
}

func replaceHoldTargetsTx(tx *sql.Tx, holdID int64, targets []EDiscoveryHoldTarget) error {
	if _, err := tx.Exec(`DELETE FROM ediscovery_hold_targets WHERE hold_id = ?`, holdID); err != nil {
		return err
	}
	for _, t := range targets {
		if _, err := tx.Exec(
			`INSERT INTO ediscovery_hold_targets (hold_id, target_type, target_id, target_label)
			 VALUES (?, ?, ?, ?)`, holdID, t.TargetType, t.TargetID, t.TargetLabel); err != nil {
			return err
		}
	}
	return nil
}

func (d *SQLDirectory) populateHoldTargets(holds []EDiscoveryHold) ([]EDiscoveryHold, error) {
	if len(holds) == 0 {
		return holds, nil
	}
	for i := range holds {
		targets, err := d.listHoldTargets(holds[i].ID)
		if err != nil {
			return nil, err
		}
		holds[i].Targets = targets
	}
	return holds, nil
}

func (d *SQLDirectory) listHoldTargets(holdID int64) (out []EDiscoveryHoldTarget, err error) {
	rows, err := d.db.Query(
		`SELECT id, hold_id, target_type, target_id, target_label
		   FROM ediscovery_hold_targets WHERE hold_id = ? ORDER BY id ASC`, holdID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var t EDiscoveryHoldTarget
		if sErr := rows.Scan(&t.ID, &t.HoldID, &t.TargetType, &t.TargetID, &t.TargetLabel); sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) scanSingleEDiscoveryHold(row *sql.Row) (EDiscoveryHold, bool, error) {
	h, err := scanEDiscoveryHold(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EDiscoveryHold{}, false, nil
	}
	if err != nil {
		return EDiscoveryHold{}, false, err
	}
	targets, tErr := d.listHoldTargets(h.ID)
	if tErr != nil {
		return EDiscoveryHold{}, false, tErr
	}
	h.Targets = targets
	return h, true, nil
}

func (d *SQLDirectory) hasMatchingEDiscoveryHold(userID, domainID, orgID int64, publicOnly bool, nowSec int64) (bool, error) {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*)
		   FROM ediscovery_holds h
		   JOIN ediscovery_hold_targets t ON t.hold_id = h.id
		  WHERE h.enabled = 1
		    AND (h.expires_at = 0 OR h.expires_at > ?)
		    AND (? = 0 OR h.include_public_folders = 1 OR t.target_type = 'public_folder')
		    AND (
		         t.target_type = 'all'
		      OR (? = 0 AND t.target_type = 'user' AND t.target_id = ?)
		      OR (t.target_type IN ('domain', 'public_folder') AND t.target_id = ?)
		      OR (? > 0 AND t.target_type = 'org' AND t.target_id = ?)
		    )`,
		nowSec, boolToInt(publicOnly), boolToInt(publicOnly), userID, domainID, orgID, orgID).Scan(&count)
	return count > 0, err
}

func (d *SQLDirectory) domainHasActiveEDiscoveryHold(domainID, nowSec int64) (bool, error) {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*)
		   FROM ediscovery_holds h
		   JOIN ediscovery_hold_targets t ON t.hold_id = h.id
		   JOIN domains d ON d.id = ?
		   LEFT JOIN users u ON t.target_type = 'user' AND t.target_id = u.id
		  WHERE h.enabled = 1
		    AND (h.expires_at = 0 OR h.expires_at > ?)
		    AND (
		         t.target_type = 'all'
		      OR (t.target_type IN ('domain', 'public_folder') AND t.target_id = d.id)
		      OR (d.org_id > 0 AND t.target_type = 'org' AND t.target_id = d.org_id)
		      OR (t.target_type = 'user' AND u.domain_id = d.id)
		    )`, domainID, nowSec).Scan(&count)
	return count > 0, err
}

func (d *SQLDirectory) appendEDiscoveryHeldMaildirs(out map[string]bool, nowSec int64) (_ map[string]bool, err error) {
	rows, err := d.db.Query(
		`SELECT DISTINCT md FROM (
		   SELECT u.maildir AS md
		     FROM users u
		     JOIN domains d ON d.id = u.domain_id
		     JOIN ediscovery_hold_targets t
		     JOIN ediscovery_holds h ON h.id = t.hold_id
		    WHERE h.enabled = 1 AND (h.expires_at = 0 OR h.expires_at > ?)
		      AND u.maildir <> ''
		      AND (t.target_type = 'all' OR (t.target_type = 'user' AND t.target_id = u.id) OR (t.target_type = 'domain' AND t.target_id = u.domain_id) OR (d.org_id > 0 AND t.target_type = 'org' AND t.target_id = d.org_id))
		   UNION
		   SELECT u.archive_maildir AS md
		     FROM users u
		     JOIN domains d ON d.id = u.domain_id
		     JOIN ediscovery_hold_targets t
		     JOIN ediscovery_holds h ON h.id = t.hold_id
		    WHERE h.enabled = 1 AND (h.expires_at = 0 OR h.expires_at > ?)
		      AND u.archive_maildir <> ''
		      AND (t.target_type = 'all' OR (t.target_type = 'user' AND t.target_id = u.id) OR (t.target_type = 'domain' AND t.target_id = u.domain_id) OR (d.org_id > 0 AND t.target_type = 'org' AND t.target_id = d.org_id))
		 ) AS edisc_held_dirs`, nowSec, nowSec)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var md string
		if sErr := rows.Scan(&md); sErr != nil {
			return nil, sErr
		}
		out[md] = true
	}
	return out, rows.Err()
}

func scanEDiscoveryHold(s rowScanner) (EDiscoveryHold, error) {
	var h EDiscoveryHold
	var caseID sql.NullInt64
	var en, pub int
	err := s.Scan(
		&h.ID, &h.HoldGUID, &caseID, &h.Name, &h.Query, &h.ItemHoldPeriodDays,
		&en, &h.ExpiresAt, &pub, &h.Comment, &h.CreatedBy, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		return EDiscoveryHold{}, err
	}
	if caseID.Valid {
		v := caseID.Int64
		h.CaseID = &v
	}
	h.Enabled = en != 0
	h.IncludePublicFolders = pub != 0
	return h, nil
}
