package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MaxSieveExtListMembers = 5000
	MaxSieveExtListNameLen = 64
)

// SieveExtList holds metadata and optional member entries for an RFC 6134
// centrally managed Sieve external list (domain_id == 0 means system-wide).
type SieveExtList struct {
	ID          int64    `json:"id"`
	DomainID    int64    `json:"domain_id"`
	Domain      string   `json:"domain,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Enabled     bool     `json:"enabled"`
	MemberCount int      `json:"member_count"`
	Members     []string `json:"members,omitempty"`
	UpdatedAt   int64    `json:"updated_at"`
}

// ValidateSieveExtListName enforces a lowercase ASCII identifier safe for
// inclusion in RFC 6134 tag/urn URIs.
func ValidateSieveExtListName(name string) error {
	clean := strings.TrimSpace(name)
	if len(clean) == 0 || len(clean) > MaxSieveExtListNameLen {
		return errors.New("directory: sieve extlist name must be 1..64 characters")
	}
	for i := 0; i < len(clean); i++ {
		if !isExtListNameChar(clean[i]) {
			return fmt.Errorf("directory: invalid character %q in sieve extlist name", clean[i])
		}
	}
	return nil
}

func isExtListNameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}

func normalizeExtListName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func normalizeExtListMember(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || len(v) > 320 || strings.ContainsAny(v, "\r\n\x00") {
		return "", errors.New("directory: invalid sieve extlist member value")
	}
	return v, nil
}

// ListSieveExtLists returns centralized RFC 6134 lists optionally filtered by domainID.
func (d *SQLDirectory) ListSieveExtLists(domainID *int64) (out []SieveExtList, err error) {
	out = []SieveExtList{}
	query := `SELECT l.id, l.domain_id, COALESCE(d.domainname, ''), l.name, l.description, l.enabled, l.updated_at,
	                 (SELECT COUNT(*) FROM sieve_ext_list_members m WHERE m.list_id = l.id)
	            FROM sieve_ext_lists l
	       LEFT JOIN domains d ON d.id = l.domain_id`
	var args []any
	if domainID != nil {
		query += ` WHERE l.domain_id = ?`
		args = append(args, *domainID)
	}
	query += ` ORDER BY l.domain_id ASC, l.name ASC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		l, scanErr := scanSieveExtList(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func scanSieveExtList(rows *sql.Rows) (SieveExtList, error) {
	var l SieveExtList
	var enabled int
	if err := rows.Scan(&l.ID, &l.DomainID, &l.Domain, &l.Name, &l.Description, &enabled, &l.UpdatedAt, &l.MemberCount); err != nil {
		return SieveExtList{}, err
	}
	l.Enabled = enabled != 0
	return l, nil
}

// GetSieveExtList returns one RFC 6134 list with its members scoped to domainID and name.
func (d *SQLDirectory) GetSieveExtList(domainID int64, name string) (SieveExtList, bool, error) {
	var l SieveExtList
	var enabled int
	err := d.db.QueryRow(
		`SELECT l.id, l.domain_id, COALESCE(d.domainname, ''), l.name, l.description, l.enabled, l.updated_at
		   FROM sieve_ext_lists l
		   LEFT JOIN domains d ON d.id = l.domain_id
		  WHERE l.domain_id = ? AND l.name = ?`,
		domainID, normalizeExtListName(name),
	).Scan(&l.ID, &l.DomainID, &l.Domain, &l.Name, &l.Description, &enabled, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveExtList{}, false, nil
	}
	if err != nil {
		return SieveExtList{}, false, err
	}
	l.Enabled = enabled != 0
	members, merr := d.listSieveExtListMembers(l.ID)
	if merr != nil {
		return SieveExtList{}, false, merr
	}
	l.Members = members
	l.MemberCount = len(members)
	return l, true, nil
}

func (d *SQLDirectory) listSieveExtListMembers(listID int64) (out []string, err error) {
	out = []string{}
	rows, err := d.db.Query(
		`SELECT value FROM sieve_ext_list_members WHERE list_id = ? ORDER BY value ASC`,
		listID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var v string
		if scanErr := rows.Scan(&v); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ResolveSieveExtList looks up an enabled list in domain first, then falls back to system-wide scope (domain_id = 0).
func (d *SQLDirectory) ResolveSieveExtList(domain, name string) (SieveExtList, bool, error) {
	norm := normalizeExtListName(name)
	if norm == "" {
		return SieveExtList{}, false, nil
	}
	if l, found, err := d.resolveDomainExtList(domain, norm); err != nil || found {
		return l, found, err
	}
	l, found, err := d.GetSieveExtList(0, norm)
	if err != nil || !found || !l.Enabled {
		return SieveExtList{}, false, err
	}
	return l, true, nil
}

func (d *SQLDirectory) resolveDomainExtList(domain, norm string) (SieveExtList, bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return SieveExtList{}, false, nil
	}
	domID, foundDom, err := d.DomainID(dom)
	if err != nil || !foundDom {
		return SieveExtList{}, false, err
	}
	l, found, err := d.GetSieveExtList(domID, norm)
	if err != nil || !found || !l.Enabled {
		return SieveExtList{}, false, err
	}
	return l, true, nil
}

// UpsertSieveExtList creates or updates one RFC 6134 external list header row.
func (d *SQLDirectory) UpsertSieveExtList(domainID int64, name, description string, enabled bool) (SieveExtList, error) {
	if err := ValidateSieveExtListName(name); err != nil {
		return SieveExtList{}, err
	}
	if err := d.checkExtListDomain(domainID); err != nil {
		return SieveExtList{}, err
	}
	norm := normalizeExtListName(name)
	desc := strings.TrimSpace(description)
	if len(desc) > 255 {
		desc = desc[:255]
	}
	_, err := d.db.Exec(
		`INSERT INTO sieve_ext_lists (domain_id, name, description, enabled, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   description = VALUES(description),
		   enabled = VALUES(enabled),
		   updated_at = VALUES(updated_at)`,
		domainID, norm, desc, boolToInt(enabled), time.Now().UnixMilli(),
	)
	if err != nil {
		return SieveExtList{}, err
	}
	got, found, gerr := d.GetSieveExtList(domainID, norm)
	if gerr != nil {
		return SieveExtList{}, gerr
	}
	if !found {
		return SieveExtList{}, errors.New("directory: saved sieve extlist disappeared")
	}
	return got, nil
}

func (d *SQLDirectory) checkExtListDomain(domainID int64) error {
	if domainID < 0 {
		return errors.New("directory: domain_id cannot be negative")
	}
	if domainID == 0 {
		return nil
	}
	if _, found, err := d.GetDomain(domainID); err != nil {
		return err
	} else if !found {
		return errors.New("directory: domain not found")
	}
	return nil
}

// SetSieveExtListMembers atomically replaces the member set for domainID/name.
func (d *SQLDirectory) SetSieveExtListMembers(domainID int64, name string, members []string) (int, error) {
	if len(members) > MaxSieveExtListMembers {
		return 0, fmt.Errorf("directory: sieve extlist cannot exceed %d members", MaxSieveExtListMembers)
	}
	clean, err := dedupExtListMembers(members)
	if err != nil {
		return 0, err
	}
	l, found, gerr := d.GetSieveExtList(domainID, name)
	if gerr != nil {
		return 0, gerr
	}
	if !found {
		return 0, errors.New("directory: sieve extlist not found")
	}
	if err := d.replaceExtListMembersTx(l.ID, clean); err != nil {
		return 0, err
	}
	return len(clean), nil
}

func dedupExtListMembers(members []string) ([]string, error) {
	seen := make(map[string]bool, len(members))
	out := make([]string, 0, len(members))
	for _, raw := range members {
		v, err := normalizeExtListMember(raw)
		if err != nil {
			return nil, err
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

func (d *SQLDirectory) replaceExtListMembersTx(listID int64, members []string) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if rbErr := tx.Rollback(); rbErr != nil {
				err = fmt.Errorf("%w (rollback: %v)", err, rbErr)
			}
		}
	}()
	if _, err = tx.Exec(`DELETE FROM sieve_ext_list_members WHERE list_id = ?`, listID); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	for _, v := range members {
		if _, err = tx.Exec(
			`INSERT INTO sieve_ext_list_members (list_id, value, created_at) VALUES (?, ?, ?)`,
			listID, v, now,
		); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`UPDATE sieve_ext_lists SET updated_at = ? WHERE id = ?`, now, listID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteSieveExtList removes an RFC 6134 external list (and cascades its members).
func (d *SQLDirectory) DeleteSieveExtList(domainID int64, name string) (bool, error) {
	res, err := d.db.Exec(
		`DELETE FROM sieve_ext_lists WHERE domain_id = ? AND name = ?`,
		domainID, normalizeExtListName(name),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
