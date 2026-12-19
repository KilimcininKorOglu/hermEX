package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DomainAlias mirrors every mailbox, alias, altname, and distribution list of a
// primary target domain under a secondary domain name.
type DomainAlias struct {
	ID             int64  `json:"id"`
	AliasDomain    string `json:"alias_domain"`
	TargetDomainID int64  `json:"target_domain_id"`
	TargetDomain   string `json:"target_domain"`
	OrgID          int64  `json:"org_id"`
	Status         int    `json:"status"`
	AllowSendAs    bool   `json:"allow_send_as"`
	MTASTSEnabled  bool   `json:"mta_sts_enabled"`
	WKDEnabled     bool   `json:"wkd_enabled"`
	DANEEnabled    bool   `json:"dane_enabled"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// DomainAliasUpdate carries the editable fields of an existing domain alias.
type DomainAliasUpdate struct {
	Status        int
	AllowSendAs   bool
	MTASTSEnabled bool
	WKDEnabled    bool
	DANEEnabled   bool
}

const domainAliasSelectCols = `da.id, da.alias_domain, da.target_domain_id, d.domainname, d.org_id,
	da.status, da.allow_send_as, da.mta_sts_enabled, da.wkd_enabled, da.dane_enabled,
	da.created_at, da.updated_at`

func scanDomainAlias(scan func(...any) error) (DomainAlias, error) {
	var a DomainAlias
	var allowSendAs, mtaSTS, wkd, dane int
	err := scan(
		&a.ID, &a.AliasDomain, &a.TargetDomainID, &a.TargetDomain, &a.OrgID,
		&a.Status, &allowSendAs, &mtaSTS, &wkd, &dane,
		&a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return DomainAlias{}, err
	}
	a.AllowSendAs = allowSendAs != 0
	a.MTASTSEnabled = mtaSTS != 0
	a.WKDEnabled = wkd != 0
	a.DANEEnabled = dane != 0
	return a, nil
}

func validateDomainAliasStatus(status int) error {
	if status != 0 && status != 1 {
		return fmt.Errorf("directory: unknown domain alias status %d", status)
	}
	return nil
}

func domainAliasExists(q rowQuerier, domain string) (bool, error) {
	var one int
	err := q.QueryRow(`SELECT 1 FROM domain_aliases WHERE alias_domain = ?`,
		strings.ToLower(strings.TrimSpace(domain))).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// CreateDomainAlias registers aliasDomain as a mirror of targetDomainID. It rejects
// names already claimed as primary domains or existing domain aliases so chaining
// and shadowing cannot occur.
func (d *SQLDirectory) CreateDomainAlias(aliasDomain string, targetDomainID int64, allowSendAs, mtaSTS, wkd, dane bool) (id int64, err error) {
	alias := strings.ToLower(strings.TrimSpace(aliasDomain))
	if err := ValidateDomain(alias); err != nil {
		return 0, err
	}
	if targetDomainID <= 0 {
		return 0, errors.New("directory: target_domain_id must be positive")
	}
	targetName, err := d.checkDomainAliasCreate(alias, targetDomainID)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO domain_aliases (alias_domain, target_domain_id, status, allow_send_as, mta_sts_enabled, wkd_enabled, dane_enabled, created_at, updated_at)
		 VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?)`,
		alias, targetDomainID, boolToInt(allowSendAs), boolToInt(mtaSTS), boolToInt(wkd), boolToInt(dane), now, now,
	)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainUpdated,
		DomainID:   targetDomainID,
		DomainName: targetName,
		Actor:      "directory",
		Data:       map[string]any{"domain_alias_id": id, "alias_domain": alias, "target_domain": targetName, "action": "alias_created"},
	})
	return id, nil
}

func (d *SQLDirectory) checkDomainAliasCreate(alias string, targetDomainID int64) (string, error) {
	var targetName string
	err := d.db.QueryRow(`SELECT domainname FROM domains WHERE id = ?`, targetDomainID).Scan(&targetName)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("directory: target domain %d not found", targetDomainID)
	}
	if err != nil {
		return "", err
	}
	var one int
	err = d.db.QueryRow(`SELECT 1 FROM domains WHERE domainname = ?`, alias).Scan(&one)
	if err == nil {
		return "", fmt.Errorf("directory: %q already exists as a primary domain", alias)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	exists, err := domainAliasExists(d.db, alias)
	if err != nil {
		return "", err
	}
	if exists {
		return "", fmt.Errorf("directory: %q already exists as a domain alias", alias)
	}
	return targetName, nil
}

// GetDomainAlias returns a domain alias record by numeric ID.
func (d *SQLDirectory) GetDomainAlias(id int64) (DomainAlias, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+domainAliasSelectCols+`
		   FROM domain_aliases da JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.id = ?`, id)
	a, err := scanDomainAlias(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainAlias{}, false, nil
	}
	if err != nil {
		return DomainAlias{}, false, err
	}
	return a, true, nil
}

// GetDomainAliasByName returns a domain alias record by alias domain name.
func (d *SQLDirectory) GetDomainAliasByName(aliasDomain string) (DomainAlias, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+domainAliasSelectCols+`
		   FROM domain_aliases da JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.alias_domain = ?`, strings.ToLower(strings.TrimSpace(aliasDomain)))
	a, err := scanDomainAlias(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainAlias{}, false, nil
	}
	if err != nil {
		return DomainAlias{}, false, err
	}
	return a, true, nil
}

// ListDomainAliases returns all registered domain aliases ordered by alias domain name.
func (d *SQLDirectory) ListDomainAliases() (out []DomainAlias, err error) {
	rows, err := d.db.Query(
		`SELECT ` + domainAliasSelectCols + `
		   FROM domain_aliases da JOIN domains d ON d.id = da.target_domain_id
		  ORDER BY da.alias_domain`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		a, scanErr := scanDomainAlias(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListDomainAliasesForDomain returns all domain aliases targeting targetDomainID.
func (d *SQLDirectory) ListDomainAliasesForDomain(targetDomainID int64) (out []DomainAlias, err error) {
	rows, err := d.db.Query(
		`SELECT `+domainAliasSelectCols+`
		   FROM domain_aliases da JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.target_domain_id = ?
		  ORDER BY da.alias_domain`, targetDomainID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		a, scanErr := scanDomainAlias(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateDomainAlias updates status, Send-As, MTA-STS, WKD, and DANE settings on a domain alias.
func (d *SQLDirectory) UpdateDomainAlias(id int64, u DomainAliasUpdate) (bool, error) {
	if err := validateDomainAliasStatus(u.Status); err != nil {
		return false, err
	}
	cur, ok, err := d.GetDomainAlias(id)
	if err != nil || !ok {
		return false, err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE domain_aliases
		    SET status = ?, allow_send_as = ?, mta_sts_enabled = ?, wkd_enabled = ?, dane_enabled = ?, updated_at = ?
		  WHERE id = ?`,
		u.Status, boolToInt(u.AllowSendAs), boolToInt(u.MTASTSEnabled), boolToInt(u.WKDEnabled), boolToInt(u.DANEEnabled), now, id,
	); err != nil {
		return false, err
	}
	d.EmitWebhookEvent(WebhookEvent{
		EventType:  WebhookEventDirectoryDomainUpdated,
		DomainID:   cur.TargetDomainID,
		DomainName: cur.TargetDomain,
		Actor:      "directory",
		Data:       map[string]any{"domain_alias_id": id, "alias_domain": cur.AliasDomain, "status": u.Status, "allow_send_as": u.AllowSendAs, "action": "alias_updated"},
	})
	return true, nil
}

// DeleteDomainAlias removes a domain alias and deletes any DKIM keys and rotation
// policies keyed on the alias domain name.
func (d *SQLDirectory) DeleteDomainAlias(id int64) (removed bool, err error) {
	cur, ok, err := d.GetDomainAlias(id)
	if err != nil || !ok {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM dkim_keys WHERE domain = ?`, cur.AliasDomain); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM dkim_rotation_policies WHERE domain = ?`, cur.AliasDomain); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM domain_aliases WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if n > 0 {
		d.EmitWebhookEvent(WebhookEvent{
			EventType:  WebhookEventDirectoryDomainUpdated,
			DomainID:   cur.TargetDomainID,
			DomainName: cur.TargetDomain,
			Actor:      "directory",
			Data:       map[string]any{"domain_alias_id": id, "alias_domain": cur.AliasDomain, "action": "alias_deleted"},
		})
	}
	return n > 0, nil
}

// resolveCanonicalDomain returns domain when it is a primary domain, or its active
// target domain when domain is an active alias domain pointing at an active primary domain.
func (d *SQLDirectory) resolveCanonicalDomain(domain string) (string, bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return "", false, nil
	}
	var canonical string
	err := d.db.QueryRow(`SELECT domainname FROM domains WHERE domainname = ?`, dom).Scan(&canonical)
	if err == nil {
		return canonical, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	err = d.db.QueryRow(
		`SELECT d.domainname
		   FROM domain_aliases da
		   JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.alias_domain = ? AND da.status = 0 AND d.domain_status = 0`, dom).Scan(&canonical)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return canonical, true, nil
}

// rewriteDomainAlias maps local@alias.domain to local@target.domain when alias.domain
// is an active domain alias targeting an active primary domain.
func (d *SQLDirectory) rewriteDomainAlias(addr string) (string, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(norm, '@')
	if at <= 0 || at == len(norm)-1 {
		return "", false, nil
	}
	var target string
	err := d.db.QueryRow(
		`SELECT d.domainname
		   FROM domain_aliases da
		   JOIN domains d ON d.id = da.target_domain_id
		  WHERE da.alias_domain = ? AND da.status = 0 AND d.domain_status = 0`, norm[at+1:]).Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return norm[:at+1] + target, true, nil
}

func (d *SQLDirectory) aliasDomainsForTarget(targetDomain string, sendAsOnly bool) (out []string, err error) {
	q := `
SELECT da.alias_domain
  FROM domain_aliases da
  JOIN domains d ON d.id = da.target_domain_id
 WHERE d.domainname = ? AND da.status = 0 AND d.domain_status = 0`
	if sendAsOnly {
		q += ` AND da.allow_send_as = 1`
	}
	q += ` ORDER BY da.alias_domain`
	rows, err := d.db.Query(q, strings.ToLower(strings.TrimSpace(targetDomain)))
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var alias string
		if err := rows.Scan(&alias); err != nil {
			return nil, err
		}
		out = append(out, alias)
	}
	return out, rows.Err()
}
