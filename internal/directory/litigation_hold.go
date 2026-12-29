package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Litigation hold target scopes.
const (
	HoldTargetUser   = "user"
	HoldTargetDomain = "domain"
	HoldTargetOrg    = "org"
)

const maxHoldReasonLen = 512

// ErrLitigationHoldActive indicates that deletion or purge is blocked because an
// active litigation hold protects the user, domain, or organization.
var ErrLitigationHoldActive = errors.New("directory: litigation hold is active")

// LitigationHold prevents destructive deletion and recoverable-items purge for a
// targeted user, domain, or organization until disabled or expired.
type LitigationHold struct {
	ID          int64  `json:"id"`
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id"`
	TargetLabel string `json:"target_label"`
	Enabled     bool   `json:"enabled"`
	Reason      string `json:"reason"`
	CreatedBy   string `json:"created_by"`
	ExpiresAt   int64  `json:"expires_at"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// IsActive reports whether the hold is enabled and unexpired at now.
func (h LitigationHold) IsActive(now time.Time) bool {
	if !h.Enabled {
		return false
	}
	return h.ExpiresAt == 0 || h.ExpiresAt > now.Unix()
}

// NormalizeLitigationHold canonicalizes target type, label, reason, and creator.
func NormalizeLitigationHold(h LitigationHold) LitigationHold {
	h.TargetType = strings.ToLower(strings.TrimSpace(h.TargetType))
	h.TargetLabel = strings.TrimSpace(h.TargetLabel)
	if h.TargetType == HoldTargetUser || h.TargetType == HoldTargetDomain {
		h.TargetLabel = strings.ToLower(h.TargetLabel)
	}
	h.Reason = strings.TrimSpace(h.Reason)
	h.CreatedBy = strings.ToLower(strings.TrimSpace(h.CreatedBy))
	return h
}

// ValidateLitigationHold checks field bounds before target resolution.
func ValidateLitigationHold(h LitigationHold) error {
	if containsControlBreak(h.TargetLabel) || containsControlBreak(h.Reason) || containsControlBreak(h.CreatedBy) {
		return errors.New("directory: litigation hold fields cannot contain CR/LF/NUL")
	}
	h = NormalizeLitigationHold(h)
	if err := validateHoldTarget(h); err != nil {
		return err
	}
	return validateHoldMeta(h)
}

func validateHoldTarget(h LitigationHold) error {
	switch h.TargetType {
	case HoldTargetUser, HoldTargetDomain, HoldTargetOrg:
	default:
		return fmt.Errorf("directory: unknown litigation hold target_type %q", h.TargetType)
	}
	if h.TargetID < 0 {
		return errors.New("directory: target_id cannot be negative")
	}
	if h.TargetID == 0 && h.TargetLabel == "" {
		return errors.New("directory: target_id or target_label is required")
	}
	return nil
}

func validateHoldMeta(h LitigationHold) error {
	if len(h.Reason) > maxHoldReasonLen {
		return fmt.Errorf("directory: reason must be <= %d bytes", maxHoldReasonLen)
	}
	if len(h.CreatedBy) > 320 {
		return errors.New("directory: created_by is invalid")
	}
	if h.ExpiresAt < 0 {
		return errors.New("directory: expires_at cannot be negative")
	}
	return nil
}

// CreateLitigationHold resolves the target entity, enforces uniqueness per target,
// and persists a new litigation hold, returning its ID.
func (d *SQLDirectory) CreateLitigationHold(h LitigationHold) (int64, error) {
	if err := ValidateLitigationHold(h); err != nil {
		return 0, err
	}
	h = NormalizeLitigationHold(h)
	resolved, err := d.resolveHoldTarget(h.TargetType, h.TargetID, h.TargetLabel)
	if err != nil {
		return 0, err
	}
	h.TargetID = resolved.id
	h.TargetLabel = resolved.label
	existing, found, err := d.GetLitigationHoldByTarget(h.TargetType, h.TargetID)
	if err != nil {
		return 0, err
	}
	if found {
		return 0, fmt.Errorf("directory: litigation hold #%d already exists for %s %s", existing.ID, h.TargetType, h.TargetLabel)
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO litigation_holds
		   (target_type, target_id, target_label, enabled, reason, created_by,
		    expires_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.TargetType, h.TargetID, h.TargetLabel, boolToInt(h.Enabled),
		h.Reason, h.CreatedBy, h.ExpiresAt, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateLitigationHold updates mutable hold fields (enabled, reason, expires_at)
// for an existing hold id.
func (d *SQLDirectory) UpdateLitigationHold(h LitigationHold) (bool, error) {
	if h.ID <= 0 {
		return false, errors.New("directory: hold id must be positive")
	}
	cur, found, err := d.GetLitigationHold(h.ID)
	if err != nil || !found {
		return false, err
	}
	h.TargetType = cur.TargetType
	h.TargetID = cur.TargetID
	h.TargetLabel = cur.TargetLabel
	if h.CreatedBy == "" {
		h.CreatedBy = cur.CreatedBy
	}
	if err := ValidateLitigationHold(h); err != nil {
		return false, err
	}
	h = NormalizeLitigationHold(h)
	res, err := d.db.Exec(
		`UPDATE litigation_holds
		    SET enabled = ?, reason = ?, expires_at = ?, updated_at = ?
		  WHERE id = ?`,
		boolToInt(h.Enabled), h.Reason, h.ExpiresAt, time.Now().Unix(), h.ID)
	if err != nil {
		return false, err
	}
	return confirmHoldUpdated(d.db, res, h.ID)
}

func confirmHoldUpdated(db *sql.DB, res sql.Result, id int64) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var one int
	if err := db.QueryRow(`SELECT 1 FROM litigation_holds WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteLitigationHold removes a hold record by id.
func (d *SQLDirectory) DeleteLitigationHold(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM litigation_holds WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetLitigationHold fetches one hold by id.
func (d *SQLDirectory) GetLitigationHold(id int64) (LitigationHold, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, target_type, target_id, target_label, enabled, reason,
		        created_by, expires_at, created_at, updated_at
		   FROM litigation_holds WHERE id = ?`, id)
	return scanSingleHold(row)
}

// GetLitigationHoldByTarget fetches a hold for targetType/targetID if configured.
func (d *SQLDirectory) GetLitigationHoldByTarget(targetType string, targetID int64) (LitigationHold, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, target_type, target_id, target_label, enabled, reason,
		        created_by, expires_at, created_at, updated_at
		   FROM litigation_holds WHERE target_type = ? AND target_id = ?`,
		strings.ToLower(strings.TrimSpace(targetType)), targetID)
	return scanSingleHold(row)
}

// ListLitigationHolds returns every litigation hold sorted by target_type, target_label, id.
func (d *SQLDirectory) ListLitigationHolds() ([]LitigationHold, error) {
	return d.queryLitigationHolds(`WHERE 1=1`, nil)
}

// ListLitigationHoldsForScopes returns holds visible to admin org/domain scopes,
// including user holds whose account belongs to an allowed domain or organization.
func (d *SQLDirectory) ListLitigationHoldsForScopes(all bool, orgIDs, domainIDs []int64) ([]LitigationHold, error) {
	if all {
		return d.ListLitigationHolds()
	}
	var parts []string
	var args []any
	if clause, cArgs := buildScopeFilter("h.target_type", "h.target_id", orgIDs, domainIDs); clause != "" {
		parts = append(parts, clause)
		args = append(args, cArgs...)
	}
	if len(domainIDs) > 0 {
		ph, dArgs := intPlaceholders(domainIDs)
		parts = append(parts, "(h.target_type = 'user' AND u.domain_id IN ("+ph+"))")
		args = append(args, dArgs...)
	}
	if len(parts) == 0 {
		return nil, nil
	}
	where := `WHERE (` + strings.Join(parts, " OR ") + `)`
	return d.queryLitigationHoldsWithUserJoin(where, args)
}

// IsMailboxUnderLitigationHold reports whether addressOrUsername is currently
// protected by an active hold directly on the user, its domain, or its org.
func (d *SQLDirectory) IsMailboxUnderLitigationHold(addressOrUsername string, now time.Time) (bool, error) {
	target := strings.ToLower(strings.TrimSpace(addressOrUsername))
	if target == "" {
		return false, nil
	}
	if canon, ok, err := d.resolveAliasMainname(target); err != nil {
		return false, err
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
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if held, err := d.hasMatchingHold(userID, domainID, orgID, now.Unix()); err != nil || held {
		return held, err
	}
	return d.hasMatchingEDiscoveryHold(userID, domainID, orgID, false, now.Unix())
}

func (d *SQLDirectory) resolveAliasMainname(address string) (string, bool, error) {
	var mainname string
	err := d.db.QueryRow(`SELECT mainname FROM aliases WHERE aliasname = ? AND (expires_at = 0 OR expires_at > ?)`, address, time.Now().Unix()).Scan(&mainname)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return mainname, true, nil
}

// IsMaildirUnderLitigationHold reports whether a mailbox identified by disk
// path is currently protected by any active user, domain, or org hold.
func (d *SQLDirectory) IsMaildirUnderLitigationHold(maildir string, now time.Time) (bool, error) {
	md := strings.TrimSpace(maildir)
	if md == "" {
		return false, nil
	}
	var userID, domainID, orgID int64
	err := d.db.QueryRow(
		`SELECT u.id, u.domain_id, d.org_id
		   FROM users u
		   JOIN domains d ON d.id = u.domain_id
		  WHERE u.maildir = ? OR u.archive_maildir = ?`, md, md).Scan(&userID, &domainID, &orgID)
	if err == nil {
		if held, hErr := d.hasMatchingHold(userID, domainID, orgID, now.Unix()); hErr != nil || held {
			return held, hErr
		}
		return d.hasMatchingEDiscoveryHold(userID, domainID, orgID, false, now.Unix())
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	dom, found, dErr := d.resolveDomainByPublicDir(md)
	if dErr != nil || !found {
		return false, dErr
	}
	if held, hErr := d.hasMatchingHold(0, dom.ID, dom.OrgID, now.Unix()); hErr != nil || held {
		return held, hErr
	}
	return d.hasMatchingEDiscoveryHold(0, dom.ID, dom.OrgID, true, now.Unix())
}

// HeldMaildirs returns the set of maildir paths protected by any active user,
// domain, or organization hold at now.
func (d *SQLDirectory) HeldMaildirs(now time.Time) (out map[string]bool, err error) {
	nowUnix := now.Unix()
	rows, err := d.db.Query(
		`SELECT DISTINCT md FROM (
		   SELECT u.maildir AS md
		     FROM users u
		     JOIN domains d ON d.id = u.domain_id
		     JOIN litigation_holds h ON h.enabled = 1 AND (h.expires_at = 0 OR h.expires_at > ?)
		      AND ((h.target_type = 'user' AND h.target_id = u.id) OR (h.target_type = 'domain' AND h.target_id = u.domain_id) OR (d.org_id > 0 AND h.target_type = 'org' AND h.target_id = d.org_id))
		    WHERE u.maildir <> ''
		   UNION
		   SELECT u.archive_maildir AS md
		     FROM users u
		     JOIN domains d ON d.id = u.domain_id
		     JOIN litigation_holds h ON h.enabled = 1 AND (h.expires_at = 0 OR h.expires_at > ?)
		      AND ((h.target_type = 'user' AND h.target_id = u.id) OR (h.target_type = 'domain' AND h.target_id = u.domain_id) OR (d.org_id > 0 AND h.target_type = 'org' AND h.target_id = d.org_id))
		    WHERE u.archive_maildir <> ''
		 ) AS held_dirs`, nowUnix, nowUnix)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = map[string]bool{}
	for rows.Next() {
		var md string
		if err := rows.Scan(&md); err != nil {
			return nil, err
		}
		out[md] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return d.appendEDiscoveryHeldMaildirs(out, nowUnix)
}

// DomainHasActiveLitigationHold reports whether deleting domainID would affect
// an active domain hold, org hold, or any user hold inside that domain.
func (d *SQLDirectory) DomainHasActiveLitigationHold(domainID int64, now time.Time) (bool, error) {
	if domainID <= 0 {
		return false, nil
	}
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*)
		   FROM litigation_holds h
		   JOIN domains d ON d.id = ?
		   LEFT JOIN users u ON h.target_type = 'user' AND h.target_id = u.id
		  WHERE h.enabled = 1
		    AND (h.expires_at = 0 OR h.expires_at > ?)
		    AND (
		         (h.target_type = 'domain' AND h.target_id = d.id)
		      OR (d.org_id > 0 AND h.target_type = 'org' AND h.target_id = d.org_id)
		      OR (h.target_type = 'user' AND u.domain_id = d.id)
		    )`, domainID, now.Unix()).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return true, nil
	}
	return d.domainHasActiveEDiscoveryHold(domainID, now.Unix())
}

func (d *SQLDirectory) hasMatchingHold(userID, domainID, orgID, nowSec int64) (bool, error) {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*)
		   FROM litigation_holds
		  WHERE enabled = 1
		    AND (expires_at = 0 OR expires_at > ?)
		    AND (
		         (target_type = 'user' AND target_id = ?)
		      OR (target_type = 'domain' AND target_id = ?)
		      OR (? > 0 AND target_type = 'org' AND target_id = ?)
		    )`, nowSec, userID, domainID, orgID, orgID).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (d *SQLDirectory) hasActiveHoldForTarget(targetType string, targetID int64, now time.Time) (bool, error) {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*)
		   FROM litigation_holds
		  WHERE target_type = ? AND target_id = ? AND enabled = 1
		    AND (expires_at = 0 OR expires_at > ?)`,
		targetType, targetID, now.Unix()).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

type resolvedHoldTarget struct {
	id    int64
	label string
}

func (d *SQLDirectory) resolveHoldTarget(targetType string, targetID int64, targetLabel string) (resolvedHoldTarget, error) {
	switch targetType {
	case HoldTargetUser:
		return d.resolveHoldUser(targetID, targetLabel)
	case HoldTargetDomain:
		return d.resolveHoldNamedRow("domains", "domainname", "domain", targetID, targetLabel)
	case HoldTargetOrg:
		return d.resolveHoldNamedRow("orgs", "name", "organization", targetID, targetLabel)
	default:
		return resolvedHoldTarget{}, fmt.Errorf("directory: unknown target_type %q", targetType)
	}
}

func (d *SQLDirectory) resolveHoldUser(targetID int64, label string) (resolvedHoldTarget, error) {
	if targetID > 0 {
		var username string
		err := d.db.QueryRow(`SELECT username FROM users WHERE id = ?`, targetID).Scan(&username)
		if errors.Is(err, sql.ErrNoRows) {
			return resolvedHoldTarget{}, fmt.Errorf("directory: user %d not found", targetID)
		}
		return resolvedHoldTarget{id: targetID, label: username}, err
	}
	if canon, ok, err := d.resolveAliasMainname(label); err != nil {
		return resolvedHoldTarget{}, err
	} else if ok {
		label = canon
	}
	var id int64
	var username string
	err := d.db.QueryRow(`SELECT id, username FROM users WHERE username = ?`, label).Scan(&id, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return resolvedHoldTarget{}, fmt.Errorf("directory: user %q not found", label)
	}
	return resolvedHoldTarget{id: id, label: username}, err
}

func (d *SQLDirectory) resolveHoldNamedRow(table, col, kind string, targetID int64, label string) (resolvedHoldTarget, error) {
	if targetID > 0 {
		var name string
		// #nosec G201 G202 -- table and col come from an internal two-case switch
		err := d.db.QueryRow("SELECT "+col+" FROM "+table+" WHERE id = ?", targetID).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return resolvedHoldTarget{}, fmt.Errorf("directory: %s %d not found", kind, targetID)
		}
		return resolvedHoldTarget{id: targetID, label: name}, err
	}
	var id int64
	var name string
	// #nosec G201 G202 -- table and col come from an internal two-case switch
	err := d.db.QueryRow("SELECT id, "+col+" FROM "+table+" WHERE "+col+" = ?", label).Scan(&id, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return resolvedHoldTarget{}, fmt.Errorf("directory: %s %q not found", kind, label)
	}
	return resolvedHoldTarget{id: id, label: name}, err
}

func (d *SQLDirectory) queryLitigationHolds(whereClause string, args []any) (out []LitigationHold, err error) {
	q := `SELECT id, target_type, target_id, target_label, enabled, reason,
	             created_by, expires_at, created_at, updated_at
	        FROM litigation_holds ` + whereClause + ` ORDER BY target_type ASC, target_label ASC, id ASC`
	return d.scanHoldRows(q, args)
}

func (d *SQLDirectory) queryLitigationHoldsWithUserJoin(whereClause string, args []any) ([]LitigationHold, error) {
	q := `SELECT h.id, h.target_type, h.target_id, h.target_label, h.enabled, h.reason,
	             h.created_by, h.expires_at, h.created_at, h.updated_at
	        FROM litigation_holds h
	        LEFT JOIN users u ON h.target_type = 'user' AND h.target_id = u.id ` +
		whereClause + ` ORDER BY h.target_type ASC, h.target_label ASC, h.id ASC`
	return d.scanHoldRows(q, args)
}

func (d *SQLDirectory) scanHoldRows(query string, args []any) (out []LitigationHold, err error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		h, scanErr := scanHold(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func scanSingleHold(s rowScanner) (LitigationHold, bool, error) {
	h, err := scanHold(s)
	if errors.Is(err, sql.ErrNoRows) {
		return LitigationHold{}, false, nil
	}
	if err != nil {
		return LitigationHold{}, false, err
	}
	return h, true, nil
}

func scanHold(s rowScanner) (LitigationHold, error) {
	var h LitigationHold
	var enabled int
	err := s.Scan(
		&h.ID, &h.TargetType, &h.TargetID, &h.TargetLabel, &enabled,
		&h.Reason, &h.CreatedBy, &h.ExpiresAt, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		return LitigationHold{}, err
	}
	h.Enabled = enabled != 0
	return h, nil
}
