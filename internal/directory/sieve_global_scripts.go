package directory

import (
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// SieveGlobalScript represents an operator-managed global Sieve script usable
// via RFC 6609 include :global or as an IMAPSieve script. DomainID == 0 marks a
// system-wide script inherited by domains unless overridden per domain.
type SieveGlobalScript struct {
	ID        int64  `json:"id"`
	DomainID  int64  `json:"domain_id"`
	Domain    string `json:"domain,omitempty"`
	Name      string `json:"name"`
	Script    string `json:"script"`
	UpdatedAt int64  `json:"updated_at"`
}

// ValidateGlobalSieveScriptName enforces RFC 5804 §1.6 Net-Unicode script name
// safety and forbids path traversal tokens.
func ValidateGlobalSieveScriptName(name string) error {
	if !validGlobalSieveScriptShape(name) {
		return errors.New("directory: invalid global sieve script name")
	}
	for _, r := range name {
		if isForbiddenGlobalSieveRune(r) {
			return errors.New("directory: invalid global sieve script name")
		}
	}
	return nil
}

func validGlobalSieveScriptShape(name string) bool {
	if name == "" || strings.TrimSpace(name) == "" || len(name) > 512 {
		return false
	}
	if utf8.RuneCountInString(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	return !strings.Contains(name, "..")
}

func isForbiddenGlobalSieveRune(r rune) bool {
	switch {
	case r < 0x20 || r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	default:
		return r == 0x2028 || r == 0x2029 || r == '/' || r == '\\'
	}
}

// ListSieveGlobalScripts lists global Sieve scripts, optionally filtered by
// domainID (0 selects system-wide scripts; nil returns all scripts).
func (d *SQLDirectory) ListSieveGlobalScripts(domainID *int64) (out []SieveGlobalScript, err error) {
	out = []SieveGlobalScript{}
	query := `SELECT g.id, g.domain_id, COALESCE(d.domainname, ''), g.name, g.script, g.updated_at
	            FROM sieve_global_scripts g
	       LEFT JOIN domains d ON d.id = g.domain_id`
	var args []any
	if domainID != nil {
		query += ` WHERE g.domain_id = ?`
		args = append(args, *domainID)
	}
	query += ` ORDER BY g.domain_id ASC, g.name ASC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s SieveGlobalScript
		if scanErr := rows.Scan(&s.ID, &s.DomainID, &s.Domain, &s.Name, &s.Script, &s.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetSieveGlobalScript returns the global Sieve script scoped to domainID and name.
func (d *SQLDirectory) GetSieveGlobalScript(domainID int64, name string) (SieveGlobalScript, bool, error) {
	var s SieveGlobalScript
	err := d.db.QueryRow(
		`SELECT g.id, g.domain_id, COALESCE(d.domainname, ''), g.name, g.script, g.updated_at
		   FROM sieve_global_scripts g
		   LEFT JOIN domains d ON d.id = g.domain_id
		  WHERE g.domain_id = ? AND g.name = ?`,
		domainID, strings.TrimSpace(name),
	).Scan(&s.ID, &s.DomainID, &s.Domain, &s.Name, &s.Script, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SieveGlobalScript{}, false, nil
	}
	if err != nil {
		return SieveGlobalScript{}, false, err
	}
	return s, true, nil
}

// ResolveSieveGlobalScript looks up name in domain first, then falls back to the
// system-wide scope (domain_id = 0).
func (d *SQLDirectory) ResolveSieveGlobalScript(domain, name string) (SieveGlobalScript, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return SieveGlobalScript{}, false, nil
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom != "" {
		domID, foundDom, err := d.DomainID(dom)
		if err != nil {
			return SieveGlobalScript{}, false, err
		}
		if foundDom {
			if sc, found, err := d.GetSieveGlobalScript(domID, name); err != nil || found {
				return sc, found, err
			}
		}
	}
	return d.GetSieveGlobalScript(0, name)
}

// ListEffectiveGlobalScriptNames returns distinct global script names visible
// to users in domain (domain-specific scripts plus system-wide scripts).
func (d *SQLDirectory) ListEffectiveGlobalScriptNames(domain string) (out []string, err error) {
	domID := int64(0)
	if dom := strings.ToLower(strings.TrimSpace(domain)); dom != "" {
		if id, ok, err := d.DomainID(dom); err != nil {
			return nil, err
		} else if ok {
			domID = id
		}
	}
	rows, err := d.db.Query(
		`SELECT DISTINCT name FROM sieve_global_scripts WHERE domain_id IN (0, ?) ORDER BY name ASC`,
		domID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var name string
		if scanErr := rows.Scan(&name); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// UpsertSieveGlobalScript inserts or replaces a global Sieve script in domainID (0 = system-wide).
func (d *SQLDirectory) UpsertSieveGlobalScript(domainID int64, name, script string) error {
	if err := ValidateGlobalSieveScriptName(name); err != nil {
		return err
	}
	if strings.TrimSpace(script) == "" {
		return errors.New("directory: global sieve script body cannot be empty")
	}
	if domainID < 0 {
		return errors.New("directory: domain_id cannot be negative")
	}
	if domainID > 0 {
		if _, found, err := d.GetDomain(domainID); err != nil {
			return err
		} else if !found {
			return errors.New("directory: domain not found")
		}
	}
	_, err := d.db.Exec(
		`INSERT INTO sieve_global_scripts (domain_id, name, script, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE script = VALUES(script), updated_at = VALUES(updated_at)`,
		domainID, strings.TrimSpace(name), script, time.Now().UnixMilli(),
	)
	return err
}

// DeleteSieveGlobalScript removes a global Sieve script scoped to domainID and name.
func (d *SQLDirectory) DeleteSieveGlobalScript(domainID int64, name string) (bool, error) {
	res, err := d.db.Exec(
		`DELETE FROM sieve_global_scripts WHERE domain_id = ? AND name = ?`,
		domainID, strings.TrimSpace(name),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
