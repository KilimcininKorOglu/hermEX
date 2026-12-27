package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// LDAPVerifier verifies a login against an organization's LDAP directory by
// bind-to-verify (search for the login's DN under the config, then simple-bind as
// it with the supplied password). The LDAP client, which carries the external
// LDAP dependency, implements this; a SQLDirectory with no verifier denies
// LDAP-mastered logins rather than checking them against the local crypt hash.
type LDAPVerifier interface {
	Verify(cfg LDAPConfig, login, password string) (bool, error)
}

// SetLDAPVerifier installs the verifier used for accounts mastered in LDAP (those
// with an externid). Without one, such accounts cannot authenticate.
func (d *SQLDirectory) SetLDAPVerifier(v LDAPVerifier) { d.verifier = v }

// LDAPConfig is one bound domain's effective LDAP/AD configuration, merged from
// its connection and its binding (LDAPConfigForDomain, LDAPConfigForBinding):
// where the directory lives, how to reach it, the service account that searches
// for a login's distinguished name, the attribute a login is matched against, and
// the domain's downsync mapping.
type LDAPConfig struct {
	URI          string // ldap://host:389 or ldaps://host:636
	StartTLS     bool   // upgrade a plaintext connection with StartTLS
	BindDN       string // service-account DN used for the search phase
	BindPassword string // service-account password
	BaseDN       string // search base for the login lookup
	UsernameAttr string // attribute matched against the login (e.g. "mail")
	// SyncFields configures the optional profile downsync: which standard fields are
	// pulled from LDAP and the attribute each reads from (keyed by the field keys in
	// LDAPProfileFields). Empty means only the account's existence and login sync.
	SyncFields map[string]LDAPSyncField
	// AliasAttr is the directory attribute an account's additional addresses are read
	// from (Active Directory publishes them as proxyAddresses). Empty leaves aliases
	// alone; set, the directory OWNS the account's alias set and each sync replaces it.
	AliasAttr string
	// SyncGroups enables syncing LDAP/AD groups into distribution lists. GroupBaseDN
	// narrows the group search (empty = BaseDN); GroupFilter is an extra LDAP filter
	// ANDed with the mail-bearing-group match (empty = none).
	SyncGroups  bool
	GroupBaseDN string
	GroupFilter string
	// SyncContacts enables syncing LDAP/AD mail contacts into org mail contacts, the
	// GAL entries for external addresses. ContactBaseDN narrows the contact search
	// (empty = BaseDN); ContactFilter replaces the mail-bearing-contact match
	// (empty = the standard one). Synced contacts are filed under Domain: a contact's
	// own address is external, so it cannot supply one.
	SyncContacts  bool
	ContactBaseDN string
	ContactFilter string
	// HideMissingUsers hides LDAP-mastered accounts missing or disabled in the
	// directory from the GAL and ANR without deleting mailboxes or local data.
	HideMissingUsers bool
	// DomainID and Domain name the bound domain. A downsync creates users and lists
	// only in this domain and files contacts under it.
	DomainID int64
	Domain   string
}

// LDAPSyncField is one profile attribute's per-org downsync setting: whether it is
// pulled and the LDAP attribute it reads from (empty = the field's standard
// attribute).
type LDAPSyncField struct {
	Attr    string `json:"attr"`
	Enabled bool   `json:"enabled"`
}

// LDAPMapping is the JSON document persisted in ldap_config.sync_config and
// ldap_bindings.sync_config: one domain's downsync mapping. Absent keys decode to
// their zero value, so older rows stay valid. BaseDN, set, overrides the
// connection's search base for that domain (a binding only).
type LDAPMapping struct {
	BaseDN           string                   `json:"baseDN,omitempty"`
	Fields           map[string]LDAPSyncField `json:"fields,omitempty"`
	AliasAttr        string                   `json:"aliasAttr,omitempty"`
	SyncGroups       bool                     `json:"syncGroups,omitempty"`
	GroupBaseDN      string                   `json:"groupBaseDN,omitempty"`
	GroupFilter      string                   `json:"groupFilter,omitempty"`
	SyncContacts     bool                     `json:"syncContacts,omitempty"`
	ContactBaseDN    string                   `json:"contactBaseDN,omitempty"`
	ContactFilter    string                   `json:"contactFilter,omitempty"`
	HideMissingUsers bool                     `json:"hideMissingUsers,omitempty"`
}

// ldapProfileField is one syncable AD/LDAP profile attribute and where its value
// lands locally. Proptag 0 marks the binary photo, written to the mailbox store
// (SetUserPhoto), not user_properties.
type ldapProfileField struct {
	Key         string
	DefaultAttr string
	Proptag     uint32
}

// ldapProfileFields is the fixed set of profile attributes a downsync can populate,
// in display order; the photo is last and binary. Proptags are the standard MAPI
// person properties (kept numeric to match the directory's other property code).
var ldapProfileFields = []ldapProfileField{
	{"displayName", "displayName", 0x3001001F},
	{"givenName", "givenName", 0x3A06001F},
	{"surname", "sn", 0x3A11001F},
	{"title", "title", 0x3A17001F},
	{"department", "department", 0x3A18001F},
	{"company", "company", 0x3A16001F},
	{"office", "physicalDeliveryOfficeName", 0x3A19001F},
	{"businessPhone", "telephoneNumber", 0x3A08001F},
	{"mobile", "mobile", 0x3A1C001F},
	{"streetAddress", "streetAddress", 0x3A29001F},
	{"locality", "l", 0x3A27001F},
	{"state", "st", 0x3A28001F},
	{"postalCode", "postalCode", 0x3A2A001F},
	{"country", "co", 0x3A26001F},
	{"fax", "facsimileTelephoneNumber", 0x3A24001F},
	{"homePhone", "homePhone", 0x3A09001F},
	{"pager", "pager", 0x3A21001F},
	{"initials", "initials", 0x3A0A001F},
	{"description", "description", 0x3004001F},
	{"photo", "thumbnailPhoto", 0},
}

// LDAPPhotoFieldKey is the profile field whose value is a binary portrait written to
// the mailbox store rather than to user_properties.
const LDAPPhotoFieldKey = "photo"

// LDAPProfileFields lists the syncable profile field keys with their standard LDAP
// attribute, in display order, for the admin configuration surface.
func LDAPProfileFields() []struct{ Key, DefaultAttr string } {
	out := make([]struct{ Key, DefaultAttr string }, len(ldapProfileFields))
	for i, f := range ldapProfileFields {
		out[i] = struct{ Key, DefaultAttr string }{f.Key, f.DefaultAttr}
	}
	return out
}

// EnabledProfileSync returns the enabled profile fields as key->attribute, resolving
// each attribute to the org override or the field's standard default. The photo key
// is included; its caller reads it as binary.
func (cfg LDAPConfig) EnabledProfileSync() map[string]string {
	out := make(map[string]string)
	for _, f := range ldapProfileFields {
		s, ok := cfg.SyncFields[f.Key]
		if !ok || !s.Enabled {
			continue
		}
		attr := strings.TrimSpace(s.Attr)
		if attr == "" {
			attr = f.DefaultAttr
		}
		out[f.Key] = attr
	}
	return out
}

// ApplyLDAPProfile writes downsynced profile string values to a user's directory
// properties, mapping each field key to its MAPI proptag. The photo is NOT handled
// here (it lives in the mailbox store). Unknown keys and the photo key are ignored;
// it reports whether the user existed.
func (d *SQLDirectory) ApplyLDAPProfile(username string, values map[string]string) (bool, error) {
	props := make(map[uint32]string)
	for _, f := range ldapProfileFields {
		if f.Proptag == 0 {
			continue // the binary photo, handled by the caller via the store
		}
		if v, ok := values[f.Key]; ok {
			props[f.Proptag] = v
		}
	}
	if len(props) == 0 {
		return true, nil
	}
	return d.SetUserProperties(username, props)
}

// UpsertLDAPUser records an account discovered in an LDAP downsync: an existing
// user (matched by username) has its externid set, marking it LDAP-mastered; a
// new user is created with that externid, an empty local password (it
// authenticates only against LDAP), and the given maildir. It reports whether a
// new user was created; the user's domain must already exist.
func (d *SQLDirectory) UpsertLDAPUser(username string, externid []byte, maildir string) (created bool, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var id int64
	switch err = d.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&id); {
	case err == nil:
		_, err = d.db.Exec(`UPDATE users SET externid = ? WHERE id = ?`, externid, id)
		return false, err
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	domainID, homeserver, err := d.newAccountDomainID(username)
	if err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if err = checkAddressUnclaimed(tx, username); err != nil {
		return false, err
	}
	if err = checkOrgUserSeatTx(tx, domainID, 1, 0); err != nil {
		return false, err
	}
	if _, err = tx.Exec(
		`INSERT INTO users
		   (username, password, domain_id, homeserver, maildir, lang, timezone, privilege_bits, address_status, display_type, externid, valid_since)
		 VALUES (?, '', ?, ?, ?, '', '', ?, 0, 0, ?, ?)`,
		username, domainID, homeserver, maildir, privIMAPPOP3|privSMTP, externid, time.Now().Unix()); err != nil {
		return false, err
	}
	if err = d.provisionForNode(homeserver, maildir); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// newAccountDomainID validates an address a new account is to be created under
// and returns the id and homeserver of its domain, which must already exist.
func (d *SQLDirectory) newAccountDomainID(username string) (int64, int, error) {
	if err := ValidateAddress(username); err != nil {
		return 0, 0, err
	}
	domain := AddressDomain(username)
	var domainID int64
	var homeserver int
	err := d.db.QueryRow(`SELECT id, homeserver FROM domains WHERE domainname = ?`, domain).Scan(&domainID, &homeserver)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, fmt.Errorf("directory: domain %q not found", domain)
	}
	return domainID, homeserver, err
}

// ErrInsecureLDAP rejects a configuration that would bind in the clear. The
// verifier binds as the user to check a password, so a plain session puts every
// LDAP-mastered account's real mailbox password on the network on every login.
var ErrInsecureLDAP = errors.New("directory: an LDAP directory must be reached over ldaps:// or with StartTLS")

// EncryptedTransport reports whether this configuration yields an encrypted LDAP
// session: an ldaps:// URI, or StartTLS negotiated on a plain one. Scheme and
// StartTLS are two independent fields, and only their combination decides it.
func (c LDAPConfig) EncryptedTransport() bool {
	if c.StartTLS {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.URI)), "ldaps://")
}

// marshalMapping encodes a downsync mapping for a sync_config column, returning nil when
// it configures nothing so the column stays NULL.
func marshalMapping(sc LDAPMapping) (any, error) {
	if sc.isEmpty() {
		return nil, nil
	}
	b, err := json.Marshal(sc)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

// isEmpty reports whether every optional downsync setting is at its zero value, in which
// case the column stays NULL rather than holding a document that configures nothing.
func (sc LDAPMapping) isEmpty() bool {
	strs := []string{sc.BaseDN, sc.AliasAttr, sc.GroupBaseDN, sc.GroupFilter, sc.ContactBaseDN, sc.ContactFilter}
	for _, s := range strs {
		if s != "" {
			return false
		}
	}
	return len(sc.Fields) == 0 && !sc.SyncGroups && !sc.SyncContacts && !sc.HideMissingUsers
}

// SetLDAPUserHidden hides or restores an LDAP-mastered account in the GAL and
// ANR without altering its mailbox or data. Only accounts with externid are
// touched, and unhiding clears only hiding previously applied by directory sync.
func (d *SQLDirectory) SetLDAPUserHidden(username string, hidden bool) (changed bool, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)

	userID, ldapHidden, found, err := loadLDAPHideTargetTx(tx, username)
	if err != nil || !found {
		return false, err
	}
	if hidden {
		changed, err = hideLDAPUserTx(tx, userID, ldapHidden)
	} else {
		changed, err = unhideLDAPUserTx(tx, userID, ldapHidden)
	}
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	return true, tx.Commit()
}

func loadLDAPHideTargetTx(tx *sql.Tx, username string) (userID int64, ldapHidden bool, found bool, err error) {
	var rawHidden int
	err = tx.QueryRow(
		`SELECT id, ldap_hidden FROM users WHERE username = ? AND externid IS NOT NULL FOR UPDATE`,
		username).Scan(&userID, &rawHidden)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, nil
	}
	if err != nil {
		return 0, false, false, err
	}
	return userID, rawHidden != 0, true, nil
}

func hideLDAPUserTx(tx *sql.Tx, userID int64, ldapHidden bool) (bool, error) {
	props, err := loadUserHidePropsTx(tx, userID)
	if err != nil {
		return false, err
	}
	mask := HideMask(props)
	newMask := mask | HideFromGAL | HideFromResolve
	if ldapHidden && newMask == mask {
		return false, nil
	}
	if err := writeUserHideMaskTx(tx, userID, newMask); err != nil {
		return false, err
	}
	if err := syncHideMask(tx, userID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE users SET ldap_hidden = 1 WHERE id = ?`, userID); err != nil {
		return false, err
	}
	return true, nil
}

func unhideLDAPUserTx(tx *sql.Tx, userID int64, ldapHidden bool) (bool, error) {
	if !ldapHidden {
		return false, nil
	}
	props, err := loadUserHidePropsTx(tx, userID)
	if err != nil {
		return false, err
	}
	newMask := HideMask(props) &^ (HideFromGAL | HideFromResolve)
	if err := writeUserHideMaskTx(tx, userID, newMask); err != nil {
		return false, err
	}
	if err := syncHideMask(tx, userID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE users SET ldap_hidden = 0 WHERE id = ?`, userID); err != nil {
		return false, err
	}
	return true, nil
}

func loadUserHidePropsTx(tx *sql.Tx, userID int64) (props map[uint32]string, err error) {
	rows, err := tx.Query(
		`SELECT proptag, propval_str FROM user_properties WHERE user_id = ? AND order_id = 1 AND proptag IN (?, ?)`,
		userID, PropAttrHiddenMask, PropAttrHidden)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	props = map[uint32]string{}
	for rows.Next() {
		var tag uint32
		var val sql.NullString
		if err := rows.Scan(&tag, &val); err != nil {
			return nil, err
		}
		props[tag] = val.String
	}
	return props, rows.Err()
}

func writeUserHideMaskTx(tx *sql.Tx, userID int64, newMask uint32) error {
	if newMask == 0 {
		_, err := tx.Exec(
			`DELETE FROM user_properties WHERE user_id = ? AND order_id = 1 AND proptag IN (?, ?)`,
			userID, PropAttrHiddenMask, PropAttrHidden)
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO user_properties (user_id, proptag, order_id, propval_str, propval_bin) VALUES (?, ?, 1, ?, NULL)
		 ON DUPLICATE KEY UPDATE propval_str = VALUES(propval_str), propval_bin = NULL`,
		userID, PropAttrHiddenMask, strconv.FormatUint(uint64(newMask), 10)); err != nil {
		return err
	}
	_, err := tx.Exec(
		`DELETE FROM user_properties WHERE user_id = ? AND order_id = 1 AND proptag = ?`,
		userID, PropAttrHidden)
	return err
}
