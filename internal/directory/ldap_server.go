package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// MaxLDAPResultsCap bounds LDAP search sizeLimit enforced by the server.
	MaxLDAPResultsCap = 5000
	// MaxLDAPSearchSecondsCap bounds LDAP search execution time.
	MaxLDAPSearchSecondsCap = 120
	// MaxLDAPBindNameLen bounds a service bind account name.
	MaxLDAPBindNameLen = 64
)

// LDAPServerSettings holds DB-backed runtime policy for the read-only LDAP/LDAPS server.
type LDAPServerSettings struct {
	Enabled          bool `json:"enabled"`
	RequireTLS       bool `json:"require_tls"`
	AllowUserBind    bool `json:"allow_user_bind"`
	AllowAnonymous   bool `json:"allow_anonymous"`
	MaxResults       int  `json:"max_results"`
	MaxSearchSeconds int  `json:"max_search_seconds"`
}

// DefaultLDAPServerSettings returns fail-closed defaults for the LDAP/LDAPS server.
func DefaultLDAPServerSettings() LDAPServerSettings {
	return LDAPServerSettings{
		Enabled:          false,
		RequireTLS:       true,
		AllowUserBind:    false,
		AllowAnonymous:   false,
		MaxResults:       500,
		MaxSearchSeconds: 15,
	}
}

// LDAPServiceBind describes one scoped read-only LDAP bind account (no password hash).
type LDAPServiceBind struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	OrgID           int64  `json:"org_id"`
	OrgName         string `json:"org_name,omitempty"`
	DomainID        int64  `json:"domain_id"`
	DomainName      string `json:"domain_name,omitempty"`
	BindDN          string `json:"bind_dn"`
	Description     string `json:"description"`
	Enabled         bool   `json:"enabled"`
	IncludeContacts bool   `json:"include_contacts"`
	IncludeRooms    bool   `json:"include_rooms"`
	IncludeGroups   bool   `json:"include_groups"`
	LastBindAt      int64  `json:"last_bind_at"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// LDAPServiceBindInput carries create/update inputs for a scoped LDAP service bind.
type LDAPServiceBindInput struct {
	Name            string `json:"name"`
	OrgID           int64  `json:"org_id"`
	DomainID        int64  `json:"domain_id"`
	Description     string `json:"description"`
	Password        string `json:"password,omitempty"`
	Enabled         bool   `json:"enabled"`
	IncludeContacts bool   `json:"include_contacts"`
	IncludeRooms    bool   `json:"include_rooms"`
	IncludeGroups   bool   `json:"include_groups"`
}

// LDAPDirectoryEntry is one read-only directory object exported over LDAPv3.
type LDAPDirectoryEntry struct {
	DN           string
	BaseDN       string
	Kind         string // "person", "room", "contact", or "group"
	Email        string
	UID          string
	CN           string
	DisplayName  string
	GivenName    string
	Surname      string
	Title        string
	Department   string
	Company      string
	Office       string
	Phone        string
	Mobile       string
	Description  string
	RoomCapacity int
	Members      []string
	Aliases      []string
}

// LDAPBaseDNForDomain converts a DNS domain name to an RFC 4514 dc= base DN.
func LDAPBaseDNForDomain(domain string) string {
	clean := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if clean == "" {
		return "dc=hermex"
	}
	parts := strings.Split(clean, ".")
	dcs := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			dcs = append(dcs, "dc="+escapeLDAPDNValue(p))
		}
	}
	if len(dcs) == 0 {
		return "dc=hermex"
	}
	return strings.Join(dcs, ",")
}

// EscapeLDAPDNValue escapes special characters per RFC 4514 section 2.4.
func EscapeLDAPDNValue(val string) string {
	return escapeLDAPDNValue(val)
}

func escapeLDAPDNValue(val string) string {
	var b []byte
	for i := 0; i < len(val); i++ {
		c := val[i]
		if needsLDAPEscape(c, i, len(val)) {
			b = append(b, '\\', c)
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

func needsLDAPEscape(c byte, idx, length int) bool {
	switch c {
	case ',', '+', '"', '\\', '<', '>', ';', '=':
		return true
	case ' ':
		return idx == 0 || idx == length-1
	case '#':
		return idx == 0
	}
	return false
}

// ValidateLDAPBindName enforces a lowercase ASCII identifier safe inside a Bind DN.
func ValidateLDAPBindName(name string) error {
	clean := strings.TrimSpace(name)
	if len(clean) == 0 || len(clean) > MaxLDAPBindNameLen {
		return errors.New("directory: ldap bind name must be 1..64 characters")
	}
	for i := 0; i < len(clean); i++ {
		if !isLDAPBindNameChar(clean[i]) {
			return fmt.Errorf("directory: invalid character %q in ldap bind name", clean[i])
		}
	}
	return nil
}

func isLDAPBindNameChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return true
	}
	return (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}

// ValidateLDAPServerSettings validates policy bounds before persisting.
func ValidateLDAPServerSettings(s LDAPServerSettings) error {
	if s.MaxResults < 1 || s.MaxResults > MaxLDAPResultsCap {
		return fmt.Errorf("directory: ldap max_results must be 1..%d", MaxLDAPResultsCap)
	}
	if s.MaxSearchSeconds < 1 || s.MaxSearchSeconds > MaxLDAPSearchSecondsCap {
		return fmt.Errorf("directory: ldap max_search_seconds must be 1..%d", MaxLDAPSearchSecondsCap)
	}
	return nil
}

// GetLDAPServerSettings reads the singleton LDAP server policy row.
func (d *SQLDirectory) GetLDAPServerSettings() (LDAPServerSettings, bool, error) {
	var s LDAPServerSettings
	var en, reqTLS, allowUser, allowAnon int
	err := d.db.QueryRow(
		`SELECT enabled, require_tls, allow_user_bind, allow_anonymous, max_results, max_search_seconds
		   FROM ldap_server_settings WHERE id = 1`,
	).Scan(&en, &reqTLS, &allowUser, &allowAnon, &s.MaxResults, &s.MaxSearchSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultLDAPServerSettings(), false, nil
	}
	if err != nil {
		return LDAPServerSettings{}, false, err
	}
	s.Enabled = en != 0
	s.RequireTLS = reqTLS != 0
	s.AllowUserBind = allowUser != 0
	s.AllowAnonymous = allowAnon != 0
	return s, true, nil
}

// SetLDAPServerSettings validates and persists the singleton LDAP server policy row.
func (d *SQLDirectory) SetLDAPServerSettings(s LDAPServerSettings) error {
	if err := ValidateLDAPServerSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO ldap_server_settings
		   (id, enabled, require_tls, allow_user_bind, allow_anonymous, max_results, max_search_seconds, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   require_tls = VALUES(require_tls),
		   allow_user_bind = VALUES(allow_user_bind),
		   allow_anonymous = VALUES(allow_anonymous),
		   max_results = VALUES(max_results),
		   max_search_seconds = VALUES(max_search_seconds),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), boolToInt(s.RequireTLS), boolToInt(s.AllowUserBind),
		boolToInt(s.AllowAnonymous), s.MaxResults, s.MaxSearchSeconds, time.Now().UnixMilli(),
	)
	return err
}

func (d *SQLDirectory) resolveLDAPBindDN(name string, orgID, domainID int64) (string, int64, error) {
	if orgID < 0 || domainID < 0 {
		return "", 0, errors.New("directory: ldap bind scope IDs cannot be negative")
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	if domainID > 0 {
		dom, found, err := d.GetDomain(domainID)
		if err != nil {
			return "", 0, err
		}
		if !found {
			return "", 0, errors.New("directory: domain not found")
		}
		return fmt.Sprintf("cn=%s,ou=services,%s", escapeLDAPDNValue(norm), LDAPBaseDNForDomain(dom.Name)), dom.OrgID, nil
	}
	if orgID > 0 {
		if _, found, err := d.GetOrg(orgID); err != nil {
			return "", 0, err
		} else if !found {
			return "", 0, errors.New("directory: organization not found")
		}
		return fmt.Sprintf("cn=%s,ou=services,o=org-%d", escapeLDAPDNValue(norm), orgID), orgID, nil
	}
	return fmt.Sprintf("cn=%s,ou=services,dc=hermex", escapeLDAPDNValue(norm)), 0, nil
}

func generateLDAPSecret() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (d *SQLDirectory) hashLDAPBindPassword(raw string) (plain, hash string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed, err = generateLDAPSecret()
		if err != nil {
			return "", "", err
		}
	} else if err := d.checkNewPassword(trimmed); err != nil {
		return "", "", err
	}
	h, err := sqlCryptNewHash(trimmed)
	if err != nil {
		return "", "", err
	}
	return trimmed, h, nil
}

const ldapBindSelectCols = `
	b.id, b.name, b.org_id, COALESCE(o.name, ''), b.domain_id, COALESCE(d.domainname, ''),
	b.bind_dn, b.description, b.enabled, b.include_contacts, b.include_rooms, b.include_groups,
	b.last_bind_at, b.created_at, b.updated_at`

func scanLDAPServiceBind(scan func(dest ...any) error) (LDAPServiceBind, error) {
	var b LDAPServiceBind
	var en, incC, incR, incG int
	err := scan(
		&b.ID, &b.Name, &b.OrgID, &b.OrgName, &b.DomainID, &b.DomainName,
		&b.BindDN, &b.Description, &en, &incC, &incR, &incG,
		&b.LastBindAt, &b.CreatedAt, &b.UpdatedAt,
	)
	if err != nil {
		return LDAPServiceBind{}, err
	}
	b.Enabled = en != 0
	b.IncludeContacts = incC != 0
	b.IncludeRooms = incR != 0
	b.IncludeGroups = incG != 0
	return b, nil
}

// ListLDAPServiceBinds returns scoped LDAP service bind accounts as a non-nil slice.
func (d *SQLDirectory) ListLDAPServiceBinds(orgID, domainID *int64) (out []LDAPServiceBind, err error) {
	out = []LDAPServiceBind{}
	query := `SELECT ` + ldapBindSelectCols + `
		FROM ldap_service_binds b
		LEFT JOIN orgs o ON o.id = b.org_id
		LEFT JOIN domains d ON d.id = b.domain_id`
	var clauses []string
	var args []any
	if orgID != nil {
		clauses = append(clauses, "b.org_id = ?")
		args = append(args, *orgID)
	}
	if domainID != nil {
		clauses = append(clauses, "b.domain_id = ?")
		args = append(args, *domainID)
	}
	if len(clauses) > 0 {
		// #nosec G202 -- clauses contains only static literal predicates
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY b.domain_id ASC, b.org_id ASC, b.name ASC"
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanLDAPServiceBind(rows.Scan)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetLDAPServiceBind returns one LDAP service bind account by ID.
func (d *SQLDirectory) GetLDAPServiceBind(id int64) (LDAPServiceBind, bool, error) {
	row := d.db.QueryRow(
		`SELECT `+ldapBindSelectCols+`
		   FROM ldap_service_binds b
		   LEFT JOIN orgs o ON o.id = b.org_id
		   LEFT JOIN domains d ON d.id = b.domain_id
		  WHERE b.id = ?`, id,
	)
	item, err := scanLDAPServiceBind(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return LDAPServiceBind{}, false, nil
	}
	if err != nil {
		return LDAPServiceBind{}, false, err
	}
	return item, true, nil
}

// CreateLDAPServiceBind inserts a scoped read-only bind account and returns the plaintext secret once.
func (d *SQLDirectory) CreateLDAPServiceBind(in LDAPServiceBindInput) (LDAPServiceBind, string, error) {
	if err := ValidateLDAPBindName(in.Name); err != nil {
		return LDAPServiceBind{}, "", err
	}
	bindDN, resolvedOrg, err := d.resolveLDAPBindDN(in.Name, in.OrgID, in.DomainID)
	if err != nil {
		return LDAPServiceBind{}, "", err
	}
	plain, hash, err := d.hashLDAPBindPassword(in.Password)
	if err != nil {
		return LDAPServiceBind{}, "", err
	}
	desc := strings.TrimSpace(in.Description)
	if len(desc) > 255 {
		desc = desc[:255]
	}
	now := time.Now().UnixMilli()
	res, err := d.db.Exec(
		`INSERT INTO ldap_service_binds
		   (name, org_id, domain_id, bind_dn, password_hash, description, enabled,
		    include_contacts, include_rooms, include_groups, last_bind_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		strings.ToLower(strings.TrimSpace(in.Name)), resolvedOrg, in.DomainID, bindDN, hash, desc,
		boolToInt(in.Enabled), boolToInt(in.IncludeContacts), boolToInt(in.IncludeRooms),
		boolToInt(in.IncludeGroups), now, now,
	)
	if err != nil {
		return LDAPServiceBind{}, "", err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return LDAPServiceBind{}, "", err
	}
	created, found, err := d.GetLDAPServiceBind(id)
	if err != nil || !found {
		return LDAPServiceBind{}, "", fmt.Errorf("directory: created ldap bind missing: %w", err)
	}
	return created, plain, nil
}

// UpdateLDAPServiceBind updates mutable metadata and export flags without altering bind DN or secret.
func (d *SQLDirectory) UpdateLDAPServiceBind(id int64, in LDAPServiceBindInput) (LDAPServiceBind, bool, error) {
	if _, found, err := d.GetLDAPServiceBind(id); err != nil || !found {
		return LDAPServiceBind{}, false, err
	}
	desc := strings.TrimSpace(in.Description)
	if len(desc) > 255 {
		desc = desc[:255]
	}
	_, err := d.db.Exec(
		`UPDATE ldap_service_binds
		    SET description = ?, enabled = ?, include_contacts = ?, include_rooms = ?, include_groups = ?, updated_at = ?
		  WHERE id = ?`,
		desc, boolToInt(in.Enabled), boolToInt(in.IncludeContacts),
		boolToInt(in.IncludeRooms), boolToInt(in.IncludeGroups), time.Now().UnixMilli(), id,
	)
	if err != nil {
		return LDAPServiceBind{}, false, err
	}
	updated, found, err := d.GetLDAPServiceBind(id)
	return updated, found, err
}

// RotateLDAPServiceBindPassword replaces the bind password hash and returns the new secret once.
func (d *SQLDirectory) RotateLDAPServiceBindPassword(id int64, newPassword string) (string, bool, error) {
	if _, found, err := d.GetLDAPServiceBind(id); err != nil || !found {
		return "", false, err
	}
	plain, hash, err := d.hashLDAPBindPassword(newPassword)
	if err != nil {
		return "", false, err
	}
	_, err = d.db.Exec(
		`UPDATE ldap_service_binds SET password_hash = ?, updated_at = ? WHERE id = ?`,
		hash, time.Now().UnixMilli(), id,
	)
	if err != nil {
		return "", false, err
	}
	return plain, true, nil
}

// DeleteLDAPServiceBind removes one LDAP service bind account.
func (d *SQLDirectory) DeleteLDAPServiceBind(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM ldap_service_binds WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (d *SQLDirectory) lookupLDAPBindAuthRow(norm string) (id int64, hash string, enabled int, found bool, err error) {
	err = d.db.QueryRow(
		`SELECT id, password_hash, enabled FROM ldap_service_binds WHERE LOWER(bind_dn) = ?`,
		norm,
	).Scan(&id, &hash, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", 0, false, nil
	}
	if err != nil {
		return 0, "", 0, false, err
	}
	return id, hash, enabled, true, nil
}

func verifyLDAPBindSecret(password, hash string, found bool, enabled int) bool {
	checkHash := decoyPasswordHash
	if found && enabled != 0 && hash != "" {
		checkHash = hash
	}
	return sqlCryptVerify(password, checkHash) && found && enabled != 0
}

// AuthenticateLDAPServiceBind verifies bindDN and password in constant time against
// the decoy hash when missing or disabled, and updates last_bind_at on success.
func (d *SQLDirectory) AuthenticateLDAPServiceBind(bindDN, password string) (LDAPServiceBind, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(bindDN))
	if norm == "" || password == "" {
		return LDAPServiceBind{}, false, nil
	}
	id, hash, enabled, found, err := d.lookupLDAPBindAuthRow(norm)
	if err != nil {
		return LDAPServiceBind{}, false, err
	}
	if !verifyLDAPBindSecret(password, hash, found, enabled) {
		return LDAPServiceBind{}, false, nil
	}
	if _, uerr := d.db.Exec(`UPDATE ldap_service_binds SET last_bind_at = ? WHERE id = ?`, time.Now().UnixMilli(), id); uerr != nil {
		return LDAPServiceBind{}, false, uerr
	}
	item, exists, gerr := d.GetLDAPServiceBind(id)
	return item, gerr == nil && exists, gerr
}

// ListLDAPNamingContexts returns active naming contexts (dc=... base DNs) visible to scope.
func (d *SQLDirectory) ListLDAPNamingContexts(scope LDAPServiceBind) ([]string, error) {
	doms, err := d.ldapScopedDomains(scope)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(doms))
	for _, dom := range doms {
		out = append(out, LDAPBaseDNForDomain(dom.Name))
	}
	return out, nil
}

// ListLDAPExportEntries builds read-only directory entries strictly inside scope.
func (d *SQLDirectory) ListLDAPExportEntries(scope LDAPServiceBind, maxEntries int) ([]LDAPDirectoryEntry, error) {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	doms, err := d.ldapScopedDomains(scope)
	if err != nil {
		return nil, err
	}
	out := []LDAPDirectoryEntry{}
	mailToDN := make(map[string]string)
	// First pass populates mailToDN across all scoped domains so org-scoped
	// group memberships resolve cross-domain DNs instead of ou=external.
	for _, dom := range doms {
		if len(out) >= maxEntries {
			break
		}
		out, err = d.appendLDAPDomainPrincipals(dom, scope, maxEntries, out, mailToDN)
		if err != nil {
			return nil, err
		}
	}
	if !scope.IncludeGroups {
		return out, nil
	}
	for _, dom := range doms {
		if len(out) >= maxEntries {
			break
		}
		out, err = d.appendLDAPDomainGroups(dom, maxEntries, out, mailToDN)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *SQLDirectory) appendLDAPDomainPrincipals(dom DomainInfo, scope LDAPServiceBind, maxEntries int, out []LDAPDirectoryEntry, mailToDN map[string]string) ([]LDAPDirectoryEntry, error) {
	out, err := d.appendLDAPDomainUsers(dom, scope, maxEntries, out, mailToDN)
	if err != nil {
		return nil, err
	}
	if scope.IncludeContacts && len(out) < maxEntries {
		out, err = d.appendLDAPDomainContacts(dom, maxEntries, out, mailToDN)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *SQLDirectory) ldapScopedDomains(scope LDAPServiceBind) ([]DomainInfo, error) {
	all, err := d.ListDomains()
	if err != nil {
		return nil, err
	}
	out := make([]DomainInfo, 0, len(all))
	for _, dom := range all {
		if dom.Status != 0 {
			continue
		}
		if scope.DomainID > 0 && dom.ID != scope.DomainID {
			continue
		}
		if scope.DomainID == 0 && scope.OrgID > 0 && dom.OrgID != scope.OrgID {
			continue
		}
		out = append(out, dom)
	}
	return out, nil
}

type ldapUserRow struct {
	id          int64
	username    string
	displayType int
	props       map[uint32]string
}

func (d *SQLDirectory) loadLDAPDomainUserRows(domainID int64, includeRooms bool) (out []ldapUserRow, err error) {
	query := `SELECT u.id, u.username, u.display_type
		FROM users u
		WHERE u.domain_id = ? AND (u.address_status & 15) = 0 AND u.maildir <> '' AND (u.hide_mask & ?) = 0`
	if !includeRooms {
		query += ` AND u.display_type = 0`
	}
	query += ` ORDER BY u.username ASC`
	rows, err := d.db.Query(query, domainID, HideFromGAL)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r ldapUserRow
		if serr := rows.Scan(&r.id, &r.username, &r.displayType); serr != nil {
			return nil, serr
		}
		r.props = make(map[uint32]string)
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	return out, d.fillLDAPUserProps(out)
}

func (d *SQLDirectory) fillLDAPUserProps(users []ldapUserRow) (err error) {
	byID := make(map[int64]*ldapUserRow, len(users))
	ids := make([]any, 0, len(users))
	marks := make([]string, 0, len(users))
	for i := range users {
		byID[users[i].id] = &users[i]
		ids = append(ids, users[i].id)
		marks = append(marks, "?")
	}
	propTags := []any{
		PropDisplayName, PropGivenName, PropSurname, PropCompanyName,
		uint32(0x3A17001F), uint32(0x3A18001F), uint32(0x3A19001F), uint32(0x3A08001F), uint32(0x3A1C001F),
	}
	tagMarks := make([]string, len(propTags))
	for i := range tagMarks {
		tagMarks[i] = "?"
	}
	args := append(ids, propTags...)
	// #nosec G202 -- static SQL clause assembly with "?" placeholders
	q := `SELECT user_id, proptag, propval_str FROM user_properties
		WHERE order_id = 1 AND user_id IN (` + strings.Join(marks, ",") + `)
		AND proptag IN (` + strings.Join(tagMarks, ",") + `)`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var uid int64
		var tag uint32
		var val sql.NullString
		if serr := rows.Scan(&uid, &tag, &val); serr != nil {
			return serr
		}
		if u, ok := byID[uid]; ok && val.Valid {
			u.props[tag] = val.String
		}
	}
	return rows.Err()
}

func (d *SQLDirectory) appendLDAPDomainUsers(dom DomainInfo, scope LDAPServiceBind, maxEntries int, out []LDAPDirectoryEntry, mailToDN map[string]string) ([]LDAPDirectoryEntry, error) {
	users, err := d.loadLDAPDomainUserRows(dom.ID, scope.IncludeRooms)
	if err != nil {
		return nil, err
	}
	baseDN := LDAPBaseDNForDomain(dom.Name)
	for _, u := range users {
		if len(out) >= maxEntries {
			break
		}
		entry := buildLDAPUserEntry(u, baseDN)
		mailToDN[strings.ToLower(entry.Email)] = entry.DN
		out = append(out, entry)
	}
	return out, nil
}

func buildLDAPUserEntry(u ldapUserRow, baseDN string) LDAPDirectoryEntry {
	local, _, hasAt := strings.Cut(u.username, "@")
	if !hasAt {
		local = u.username
	}
	display := strings.TrimSpace(u.props[PropDisplayName])
	if display == "" {
		display = u.username
	}
	ou := "ou=people"
	kind := "person"
	if u.displayType != 0 {
		ou = "ou=resources"
		kind = "room"
	}
	dn := fmt.Sprintf("uid=%s,%s,%s", escapeLDAPDNValue(strings.ToLower(local)), ou, baseDN)
	return LDAPDirectoryEntry{
		DN:          dn,
		BaseDN:      baseDN,
		Kind:        kind,
		Email:       strings.ToLower(u.username),
		UID:         strings.ToLower(local),
		CN:          display,
		DisplayName: display,
		GivenName:   u.props[PropGivenName],
		Surname:     u.props[PropSurname],
		Company:     u.props[PropCompanyName],
		Title:       u.props[0x3A17001F],
		Department:  u.props[0x3A18001F],
		Office:      u.props[0x3A19001F],
		Phone:       u.props[0x3A08001F],
		Mobile:      u.props[0x3A1C001F],
	}
}

func (d *SQLDirectory) appendLDAPDomainContacts(dom DomainInfo, maxEntries int, out []LDAPDirectoryEntry, mailToDN map[string]string) ([]LDAPDirectoryEntry, error) {
	contacts, err := d.ListContactsInDomain(dom.ID)
	if err != nil {
		return nil, err
	}
	baseDN := LDAPBaseDNForDomain(dom.Name)
	for _, c := range contacts {
		if len(out) >= maxEntries {
			break
		}
		email := strings.ToLower(strings.TrimSpace(c.Address))
		if email == "" {
			continue
		}
		dn := fmt.Sprintf("mail=%s,ou=contacts,%s", escapeLDAPDNValue(email), baseDN)
		display := strings.TrimSpace(c.DisplayName)
		if display == "" {
			display = email
		}
		mailToDN[email] = dn
		out = append(out, LDAPDirectoryEntry{
			DN:          dn,
			BaseDN:      baseDN,
			Kind:        "contact",
			Email:       email,
			UID:         email,
			CN:          display,
			DisplayName: display,
		})
	}
	return out, nil
}

func (d *SQLDirectory) appendLDAPDomainGroups(dom DomainInfo, maxEntries int, out []LDAPDirectoryEntry, mailToDN map[string]string) ([]LDAPDirectoryEntry, error) {
	lists, err := d.ListMListsInDomain(dom.ID)
	if err != nil {
		return nil, err
	}
	baseDN := LDAPBaseDNForDomain(dom.Name)
	for _, ml := range lists {
		if len(out) >= maxEntries {
			break
		}
		addr := strings.ToLower(strings.TrimSpace(ml.Listname))
		local, _, hasAt := strings.Cut(addr, "@")
		if !hasAt {
			local = addr
		}
		rawMembers, found, merr := d.BrowseMListMembers(addr)
		if merr != nil {
			return nil, merr
		}
		memberDNs := make([]string, 0, len(rawMembers))
		if found {
			for _, m := range rawMembers {
				lm := strings.ToLower(strings.TrimSpace(m))
				if dn, ok := mailToDN[lm]; ok {
					memberDNs = append(memberDNs, dn)
				} else if lm != "" {
					memberDNs = append(memberDNs, fmt.Sprintf("mail=%s,ou=external,%s", escapeLDAPDNValue(lm), baseDN))
				}
			}
		}
		out = append(out, LDAPDirectoryEntry{
			DN:          fmt.Sprintf("cn=%s,ou=groups,%s", escapeLDAPDNValue(local), baseDN),
			BaseDN:      baseDN,
			Kind:        "group",
			Email:       addr,
			UID:         local,
			CN:          local,
			DisplayName: local,
			Members:     memberDNs,
		})
	}
	return out, nil
}

// LDAPUserBindScope resolves the directory export scope for an authenticated mailbox user.
func (d *SQLDirectory) LDAPUserBindScope(email string) (LDAPServiceBind, bool, error) {
	domName := AddressDomain(email)
	if domName == "" {
		return LDAPServiceBind{}, false, nil
	}
	domID, found, err := d.DomainID(domName)
	if err != nil || !found {
		return LDAPServiceBind{}, false, err
	}
	dom, ok, err := d.GetDomain(domID)
	if err != nil || !ok || dom.Status != 0 {
		return LDAPServiceBind{}, false, err
	}
	scope := LDAPServiceBind{
		OrgID:           dom.OrgID,
		DomainID:        dom.ID,
		DomainName:      dom.Name,
		BindDN:          fmt.Sprintf("mail=%s,%s", escapeLDAPDNValue(strings.ToLower(email)), LDAPBaseDNForDomain(dom.Name)),
		Enabled:         true,
		IncludeContacts: true,
		IncludeRooms:    true,
		IncludeGroups:   true,
	}
	if dom.OrgID > 0 {
		scope.DomainID = 0
	}
	return scope, true, nil
}
