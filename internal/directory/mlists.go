package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"hermex/internal/subaddress"
)

// list_type (mlists.list_type): how a distribution list's membership is computed.
// Only normal and domain are live; the reference's group/dyngroup types are
// defunct.
const (
	mlistTypeNormal = MListTypeNormal // the explicit members in associations
	mlistTypeDomain = MListTypeDomain // every mailbox user in the list's domain
)

// list_privilege (mlists.list_privilege): who may post to a distribution list.
const (
	mlistPrivAll       = 0 // anyone
	mlistPrivInternal  = 1 // only the list's own members
	mlistPrivDomain    = 2 // only senders in the list's domain
	mlistPrivSpecified = 3 // only senders named in specifieds
	mlistPrivOutgoing  = 4 // anyone (an announce-only list)
)

// MListResult is the outcome of expanding a distribution-list address.
type MListResult int

const (
	MListOK              MListResult = iota // expanded; members returned
	MListNone                               // the address is not a distribution list
	MListPrivilDomain                       // the sender's domain may not post to the list
	MListPrivilInternal                     // the sender is not an internal member
	MListPrivilSpecified                    // the sender is not a permitted specified sender
)

// MListInfo is a distribution list's administrative summary.
type MListInfo struct {
	ID       int64
	Listname string
	ListType int
	ListPriv int
	// Owner is the address of the list's owner (the Exchange managedBy attribute),
	// empty when none. The owner may manage the list's membership from webmail and
	// the address book exposes its EntryID to Outlook as PR_EMS_AB_OWNER.
	Owner string
	// LDAPMastered is true when the list is owned by the LDAP/AD group sync (a
	// non-NULL externid); manual owner and membership edits are refused for it.
	LDAPMastered bool
	// DynamicFilter holds the parsed membership criteria when ListType == MListTypeDynamic.
	DynamicFilter *DynamicGroupFilter `json:"dynamic_filter,omitempty"`
	// CustomMailTip is the compose-time tip stored on the list's users row.
	CustomMailTip string `json:"custom_mail_tip,omitempty"`
	// ModerationEnabled holds messages sent to the list in the moderation queue.
	ModerationEnabled bool `json:"moderation_enabled"`
	// Moderators names the addresses allowed to approve (or bypass) moderated list mail.
	Moderators []string `json:"moderators,omitempty"`
}

// addrDomain returns the domain part of an address, or "" when there is no '@'.
func addrDomain(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

// ExpandMList resolves a distribution-list address to its direct members,
// applying the list's posting privilege against the sender (from). It expands
// one level only, a member that is itself a list is returned verbatim, and the
// caller recurses under its own loop guard. The
// address-book uses from == listAddr to bypass the privilege gate; the MTA passes
// the real sender. A non-OK result means no members are returned: MListNone says
// ExpandMList resolves a distribution-list address to its direct members,
// enforcing posting privileges for MTA delivery. Use BrowseMListMembers for
// address-book and ExpandDL read-only directory browsing.
func (d *SQLDirectory) ExpandMList(listAddr, from string) ([]string, MListResult, error) {
	listAddr = strings.ToLower(strings.TrimSpace(listAddr))
	from = strings.ToLower(strings.TrimSpace(from))
	listDomain := addrDomain(listAddr)
	fromDomain := addrDomain(from)
	if listDomain == "" || fromDomain == "" {
		return nil, MListNone, nil
	}

	id, listType, listPriv, resolvedDomain, found, err := d.lookupMList(listAddr)
	if err != nil || !found {
		return nil, MListNone, err
	}
	return d.expandMListMembers(id, listType, listPriv, resolvedDomain, from, fromDomain)
}

func (d *SQLDirectory) expandMListMembers(id int64, listType, listPriv int, resolvedDomain, from, fromDomain string) ([]string, MListResult, error) {
	chkIntl, res, err := d.checkPostingPrivilege(id, listPriv, resolvedDomain, from, fromDomain)
	if err != nil || res != MListOK {
		return nil, res, err
	}
	members, res, err := d.listMembers(id, listType, resolvedDomain)
	if err != nil || res != MListOK {
		return nil, res, err
	}
	out, res, err := d.applyInternalOnly(members, from, chkIntl)
	if err != nil || res != MListOK {
		return nil, res, err
	}
	filtered, err := d.filterMutedVERPMembersByListID(id, out)
	if err != nil {
		return nil, MListNone, err
	}
	return filtered, MListOK, nil
}

// BrowseMListMembers returns a distribution list's direct members (normal
// associations or domain-list users) for address-book browsing regardless of
// posting privilege restrictions, without weakening ExpandMList checks.
func (d *SQLDirectory) BrowseMListMembers(listAddr string) ([]string, bool, error) {
	listAddr = strings.ToLower(strings.TrimSpace(listAddr))
	listDomain := addrDomain(listAddr)
	if listDomain == "" {
		return nil, false, nil
	}
	id, listType, listPriv, resolvedDomain, found, err := d.lookupMList(listAddr)
	if err != nil || !found || listPriv < 0 {
		return nil, false, err
	}
	members, res, err := d.listMembers(id, listType, resolvedDomain)
	if err != nil || res != MListOK {
		return nil, false, err
	}
	return members, true, nil
}

func matchesMember(member, from string) bool {
	if strings.EqualFold(member, from) {
		return true
	}
	sub := subaddress.Parse(from)
	return sub.OK && strings.EqualFold(member, sub.Base)
}

// applyInternalOnly enforces the internal-only privilege, which the expansion
// resolves rather than the privilege check: the sender must appear in the list's
// own member set.
func (d *SQLDirectory) applyInternalOnly(members []string, from string, chkIntl bool) ([]string, MListResult, error) {
	if !chkIntl {
		return members, MListOK, nil
	}
	if slices.ContainsFunc(members, func(m string) bool { return matchesMember(m, from) }) {
		return members, MListOK, nil
	}
	if rewritten, ok, err := d.rewriteDomainAlias(from); err != nil {
		return nil, MListNone, err
	} else if ok && slices.ContainsFunc(members, func(m string) bool { return matchesMember(m, rewritten) }) {
		return members, MListOK, nil
	}
	return nil, MListPrivilInternal, nil
}

// lookupMList reads a list's identity and policy columns, falling back across
// active domain aliases when listAddr uses an alias domain.
func (d *SQLDirectory) lookupMList(listAddr string) (id int64, listType, listPriv int, listDomain string, found bool, err error) {
	id, listType, listPriv, found, err = d.lookupMListDirect(listAddr)
	if err != nil {
		return 0, 0, 0, "", false, err
	}
	if found {
		return id, listType, listPriv, addrDomain(listAddr), true, nil
	}
	rewritten, ok, rErr := d.rewriteDomainAlias(listAddr)
	if rErr != nil || !ok {
		return 0, 0, 0, "", false, rErr
	}
	id, listType, listPriv, found, err = d.lookupMListDirect(rewritten)
	if err != nil || !found {
		return 0, 0, 0, "", false, err
	}
	return id, listType, listPriv, addrDomain(rewritten), true, nil
}

func (d *SQLDirectory) lookupMListDirect(listAddr string) (id int64, listType, listPriv int, found bool, err error) {
	err = d.db.QueryRow(
		`SELECT id, list_type, list_privilege FROM mlists WHERE listname = ?`, listAddr).
		Scan(&id, &listType, &listPriv)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, 0, false, err
	}
	return id, listType, listPriv, true, nil
}

func (d *SQLDirectory) sameCanonicalDomain(listDomain, fromDomain string) (bool, error) {
	if strings.EqualFold(listDomain, fromDomain) {
		return true, nil
	}
	canonFrom, ok, err := d.resolveCanonicalDomain(fromDomain)
	if err != nil || !ok {
		return false, err
	}
	return strings.EqualFold(listDomain, canonFrom), nil
}

// checkPostingPrivilege applies the list's posting privilege to the sender. It
// reports chkIntl when the "sender must be a member" test has to run later, in
// the expansion, where the member set is already loaded.
func (d *SQLDirectory) checkPostingPrivilege(id int64, listPriv int, listDomain, from, fromDomain string) (chkIntl bool, res MListResult, err error) {
	switch listPriv {
	case mlistPrivAll, mlistPrivOutgoing:
		return false, MListOK, nil
	case mlistPrivInternal:
		return true, MListOK, nil
	case mlistPrivDomain:
		same, sErr := d.sameCanonicalDomain(listDomain, fromDomain)
		if sErr != nil {
			return false, MListNone, sErr
		}
		if !same {
			return false, MListPrivilDomain, nil
		}
		return false, MListOK, nil
	case mlistPrivSpecified:
		ok, err := d.senderIsSpecified(id, from, fromDomain)
		if err != nil {
			return false, MListNone, err
		}
		if !ok {
			return false, MListPrivilSpecified, nil
		}
		return false, MListOK, nil
	}
	return false, MListNone, nil
}

// listMembers loads a list's direct members, by the kind of list it is.
func (d *SQLDirectory) listMembers(id int64, listType int, listDomain string) ([]string, MListResult, error) {
	var members []string
	var err error
	switch listType {
	case mlistTypeNormal:
		members, err = d.listAssociations(id)
	case mlistTypeDomain:
		members, err = d.domainMailusers(listDomain)
	case MListTypeDynamic:
		members, err = d.evaluateDynamicGroup(id)
	default:
		return nil, MListNone, nil
	}
	if err != nil {
		return nil, MListNone, err
	}
	return members, MListOK, nil
}

// senderIsSpecified reports whether from (or its domain) is named in the list's
// specifieds set.
func (d *SQLDirectory) senderIsSpecified(listID int64, from, fromDomain string) (found bool, err error) {
	rows, err := d.db.Query(`SELECT username FROM specifieds WHERE list_id = ?`, listID)
	if err != nil {
		return false, err
	}
	defer closeRows(rows, &err)
	sub := subaddress.Parse(from)
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return false, err
		}
		if strings.EqualFold(s, from) || strings.EqualFold(s, fromDomain) {
			return true, rows.Err()
		}
		if sub.OK && strings.EqualFold(s, sub.Base) {
			return true, rows.Err()
		}
	}
	return false, rows.Err()
}

// listAssociations returns the explicit member addresses of a normal-type list.
func (d *SQLDirectory) listAssociations(listID int64) (out []string, err error) {
	rows, err := d.db.Query(`SELECT username FROM associations WHERE list_id = ?`, listID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// domainMailusers returns every mailbox user (display_type DT_MAILUSER) in a
// domain, the membership of a domain-type list.
func (d *SQLDirectory) domainMailusers(domain string) (out []string, err error) {
	rows, err := d.db.Query(
		`SELECT u.username FROM users u JOIN domains d ON u.domain_id = d.id
		  WHERE d.domainname = ? AND u.display_type = ?`,
		strings.ToLower(domain), dtMailuser)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateMList creates a distribution list: a users row (display_type DT_DISTLIST,
// no password or maildir, so it cannot log in) plus its mlists policy row, in one
// transaction. The list's domain must already exist; the address must be unused.
func (d *SQLDirectory) CreateMList(listname string, listType, listPriv int) (id int64, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	at := strings.LastIndexByte(listname, '@')
	if at <= 0 {
		return 0, errors.New("directory: list name must be an email address")
	}
	if err := validListKind(listType, listPriv); err != nil {
		return 0, err
	}
	domain := listname[at+1:]
	var domainID int64
	err = d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`, domain).Scan(&domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("directory: domain %q not found", domain)
	}
	if err != nil {
		return 0, err
	}
	return d.insertMListTx(listname, domainID, listType, listPriv)
}

func (d *SQLDirectory) insertMListTx(listname string, domainID int64, listType, listPriv int) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err := checkAddressUnclaimed(tx, listname); err != nil {
		return 0, err
	}
	if err := checkOrgMListSeatTx(tx, domainID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(
		`INSERT INTO users (username, domain_id, display_type, password, maildir) VALUES (?, ?, ?, '', '')`,
		listname, domainID, dtDistlist); err != nil {
		return 0, err
	}
	res, err := tx.Exec(
		`INSERT INTO mlists (listname, domain_id, list_type, list_privilege) VALUES (?, ?, ?, ?)`,
		listname, domainID, listType, listPriv)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// validListKind refuses a list type outside the two live ones and a privilege
// outside 0..4. An unknown type expands to no members and an unknown privilege
// admits no sender, so a list stored with either would silently swallow its mail.
func validListKind(listType, listPriv int) error {
	if listType != mlistTypeNormal && listType != mlistTypeDomain && listType != MListTypeDynamic {
		return fmt.Errorf("directory: unknown list type %d", listType)
	}
	if listPriv < mlistPrivAll || listPriv > mlistPrivOutgoing {
		return fmt.Errorf("directory: unknown list privilege %d", listPriv)
	}
	return nil
}

// DeleteMList removes a distribution list. Deleting its users row cascades to the
// mlists, associations and specifieds rows; aliases (which have no foreign key)
// are dropped explicitly. It reports whether a list was removed.
func (d *SQLDirectory) DeleteMList(listname string) (removed bool, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	res, err := tx.Exec(`DELETE FROM users WHERE username = ? AND display_type = ?`, listname, dtDistlist)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM aliases WHERE mainname = ?`, listname); err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// ListMLists returns every distribution list, ordered by address, for the admin
// API.
func (d *SQLDirectory) ListMLists() ([]MListInfo, error) {
	return d.queryMLists(`SELECT m.id, m.listname, m.list_type, m.list_privilege, COALESCE(m.owner, ''), (m.externid IS NOT NULL), m.dynamic_filter, COALESCE(u.custom_mail_tip, ''), m.moderation_enabled, m.moderators_json
	                        FROM mlists m LEFT JOIN users u ON u.username = m.listname
	                       ORDER BY m.listname`)
}

// ListMListsInDomain returns one domain's distribution lists, ordered by address,
// for the per-domain admin views.
func (d *SQLDirectory) ListMListsInDomain(domainID int64) ([]MListInfo, error) {
	return d.queryMLists(`SELECT m.id, m.listname, m.list_type, m.list_privilege, COALESCE(m.owner, ''), (m.externid IS NOT NULL), m.dynamic_filter, COALESCE(u.custom_mail_tip, ''), m.moderation_enabled, m.moderators_json
	                        FROM mlists m LEFT JOIN users u ON u.username = m.listname
	                       WHERE m.domain_id = ?
	                       ORDER BY m.listname`, domainID)
}

// ListMListsOwnedBy returns the distribution lists a user owns (by the managedBy
// owner address), ordered by address, for the webmail group-management surface.
func (d *SQLDirectory) ListMListsOwnedBy(owner string) ([]MListInfo, error) {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner == "" {
		return nil, nil
	}
	return d.queryMLists(`SELECT m.id, m.listname, m.list_type, m.list_privilege, COALESCE(m.owner, ''), (m.externid IS NOT NULL), m.dynamic_filter, COALESCE(u.custom_mail_tip, ''), m.moderation_enabled, m.moderators_json
	                        FROM mlists m LEFT JOIN users u ON u.username = m.listname
	                       WHERE m.owner = ?
	                       ORDER BY m.listname`, owner)
}

func (d *SQLDirectory) queryMLists(query string, args ...any) (out []MListInfo, err error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var m MListInfo
		var dynRaw, modRaw sql.NullString
		var modEnabled int
		if err := rows.Scan(&m.ID, &m.Listname, &m.ListType, &m.ListPriv, &m.Owner, &m.LDAPMastered, &dynRaw, &m.CustomMailTip, &modEnabled, &modRaw); err != nil {
			return nil, err
		}
		m.ModerationEnabled = modEnabled != 0
		if mods, mErr := unmarshalModeratorsJSON(modRaw); mErr != nil {
			return nil, mErr
		} else {
			m.Moderators = mods
		}
		if f, fErr := unmarshalDynamicFilter(dynRaw); fErr != nil {
			return nil, fErr
		} else {
			m.DynamicFilter = f
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ErrMListOwnerScope refuses a list owner that is no account the list can reach.
// The owner manages the list's members from webmail, a grant that stays inside the
// list's organization like every other mailbox grant.
var ErrMListOwnerScope = errors.New("directory: a list owner must be an account of the list's organization")

// SetMListOwner sets or clears a distribution list's owner (the Exchange managedBy
// attribute): the address of the user who manages it. An empty owner clears it. It
// reports whether the list existed.
func (d *SQLDirectory) SetMListOwner(listname, owner string) (bool, error) {
	id, ok, err := d.editableMlistID(listname)
	if err != nil || !ok {
		return false, err
	}
	owner = strings.ToLower(strings.TrimSpace(owner))
	var val any
	if owner != "" {
		reach, err := MayReach(d, listname, owner)
		if err != nil {
			return false, err
		}
		if !reach {
			return false, ErrMListOwnerScope
		}
		val = owner
	}
	_, err = d.db.Exec(`UPDATE mlists SET owner = ? WHERE id = ?`, val, id)
	return err == nil, err
}

// UpsertLDAPGroup creates or updates a distribution list mastered by the LDAP/AD
// group sync: it ensures the list (and its backing user row) exist, marks it
// LDAP-mastered with the group's stable id, sets the owner (the managedBy address,
// empty for none), and mirrors the membership exactly (members not in the set are
// removed). It is the sole writer of a mastered list; the manual edit paths refuse
// one. The list's mail domain must already exist; it reports whether the list was
// newly created.
func (d *SQLDirectory) UpsertLDAPGroup(listname string, externid []byte, owner string, members []string) (created bool, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	id, ok, err := d.mlistID(listname)
	if err != nil {
		return false, err
	}
	if !ok {
		id, err = d.CreateMList(listname, mlistTypeNormal, mlistPrivAll)
		if err != nil {
			return false, err
		}
		created = true
	}
	owner = strings.ToLower(strings.TrimSpace(owner))
	var ownerVal any
	if owner != "" {
		ownerVal = owner
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`UPDATE mlists SET externid = ?, owner = ? WHERE id = ?`, externid, ownerVal, id); err != nil {
		return false, err
	}
	if err := replaceAssociations(tx, id, members); err != nil {
		return false, err
	}
	return created, tx.Commit()
}

// SetMembers replaces a normal-type list's explicit members with the given set
// (lowercased, trimmed, de-duplicated, blanks dropped), in one transaction,
// reporting whether the list existed.
func (d *SQLDirectory) SetMembers(listname string, members []string) (existed bool, err error) {
	// Each member becomes a recipient of every list message, so one no relay can
	// route would bounce on every post. The set is refused whole, before anything
	// is replaced.
	for _, m := range cleanAddrs(members) {
		if err := validRoutableAddress(m, "list member"); err != nil {
			return false, err
		}
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	id, ok, err := txEditableNormalMListID(tx, strings.ToLower(strings.TrimSpace(listname)))
	if err != nil || !ok {
		return false, err
	}
	if err := replaceAssociations(tx, id, members); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ListMembers returns a normal-type list's explicit members, ordered, for the
// admin detail view.
func (d *SQLDirectory) ListMembers(listname string) ([]string, error) {
	return d.listJoinByName("associations", listname)
}

// SetSpecifieds replaces a list's permitted-sender set (for the "specified"
// posting privilege) with the given addresses or bare domains.
func (d *SQLDirectory) SetSpecifieds(listname string, senders []string) (existed bool, err error) {
	id, ok, err := d.mlistID(listname)
	if err != nil || !ok {
		return false, err
	}
	clean := cleanAddrs(senders)
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	if _, err := tx.Exec(`DELETE FROM specifieds WHERE list_id = ?`, id); err != nil {
		return false, err
	}
	for _, s := range clean {
		if _, err := tx.Exec(`INSERT INTO specifieds (list_id, username) VALUES (?, ?)`, id, s); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ListSpecifieds returns a list's permitted senders, ordered, for the admin
// detail view.
func (d *SQLDirectory) ListSpecifieds(listname string) ([]string, error) {
	return d.listJoinByName("specifieds", listname)
}

// mlistID looks up a list's id by address, reporting whether it exists.
func (d *SQLDirectory) mlistID(listname string) (int64, bool, error) {
	var id int64
	err := d.db.QueryRow(`SELECT id FROM mlists WHERE listname = ?`,
		strings.ToLower(strings.TrimSpace(listname))).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// ErrLDAPMastered is returned when a manual owner or membership edit targets a list
// mastered by the LDAP/AD group sync; the sync owns it, so the edit is refused
// rather than silently overwritten on the next sync run.
var ErrLDAPMastered = errors.New("directory: list is mastered by LDAP sync")

// ErrMListComputed is returned when a membership edit targets a domain-type list,
// whose membership is computed dynamically from domain accounts.
var ErrMListComputed = errors.New("directory: domain-type list membership is computed and cannot be edited")

// UpdateMembers applies update to a normal-type, non-LDAP-mastered distribution
// list's explicit members inside one transaction, preserving concurrent edits.
func (d *SQLDirectory) UpdateMembers(listname string, update func([]string) []string) (existed bool, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	id, ok, err := txEditableNormalMListID(tx, listname)
	if err != nil || !ok {
		return false, err
	}
	cur, err := txListAssociations(tx, id)
	if err != nil {
		return false, err
	}
	next := cleanAddrs(update(cur))
	for _, m := range next {
		if err := validRoutableAddress(m, "list member"); err != nil {
			return false, err
		}
	}
	if err := replaceAssociations(tx, id, next); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func txEditableNormalMListID(tx *sql.Tx, listname string) (int64, bool, error) {
	var id int64
	var listType int
	var ext []byte
	err := tx.QueryRow(`SELECT id, list_type, externid FROM mlists WHERE listname = ? FOR UPDATE`, listname).Scan(&id, &listType, &ext)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(ext) > 0 {
		return id, false, ErrLDAPMastered
	}
	if listType != mlistTypeNormal {
		return id, false, ErrMListComputed
	}
	return id, true, nil
}

func txListAssociations(tx *sql.Tx, listID int64) (out []string, err error) {
	rows, err := tx.Query(`SELECT username FROM associations WHERE list_id = ? ORDER BY username`, listID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// editableMlistID resolves a list's id for a manual owner/membership edit, refusing
// one mastered by LDAP (a non-NULL externid): ok=false for a missing list, and
// ErrLDAPMastered for a mastered one.
func (d *SQLDirectory) editableMlistID(listname string) (int64, bool, error) {
	var id int64
	var ext []byte
	err := d.db.QueryRow(`SELECT id, externid FROM mlists WHERE listname = ?`,
		strings.ToLower(strings.TrimSpace(listname))).Scan(&id, &ext)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(ext) > 0 {
		return id, false, ErrLDAPMastered
	}
	return id, true, nil
}

// replaceAssociations replaces a list's explicit members within a transaction
// (lowercased, trimmed, de-duplicated, blanks dropped).
func replaceAssociations(tx *sql.Tx, listID int64, members []string) error {
	if _, err := tx.Exec(`DELETE FROM associations WHERE list_id = ?`, listID); err != nil {
		return err
	}
	for _, m := range cleanAddrs(members) {
		if _, err := tx.Exec(`INSERT INTO associations (list_id, username) VALUES (?, ?)`, listID, m); err != nil {
			return err
		}
	}
	return nil
}

// listJoinByName returns the usernames in a list's membership table (associations
// or specifieds), ordered. The table name is a fixed internal literal, never
// client input.
func (d *SQLDirectory) listJoinByName(table, listname string) (out []string, err error) {
	rows, err := d.db.Query(
		// #nosec G202 -- table is one of two internal literals chosen by the caller, never client input
		`SELECT t.username FROM `+table+` t JOIN mlists m ON t.list_id = m.id
		  WHERE m.listname = ? ORDER BY t.username`,
		strings.ToLower(strings.TrimSpace(listname)))
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// cleanAddrs lowercases, trims, de-duplicates and drops blanks from a list of
// addresses, preserving order.
func cleanAddrs(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, a := range in {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}
