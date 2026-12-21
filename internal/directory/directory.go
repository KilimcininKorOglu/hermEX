// Package directory resolves recipient addresses to mailboxes and authenticates
// users. It is the account model the mail daemons consult; richer org/domain
// management and hashed credential storage arrive with the directory-database
// slice.
package directory

import (
	"crypto/subtle"
	"sort"
	"strings"

	"hermex/internal/ntlm"
	"hermex/internal/subaddress"
)

// Account is one mailbox account. Password is a placeholder plaintext secret
// for the static/test account model; the directory-database slice will replace
// it with a hashed credential. Shared marks a non-login shared mailbox (it has
// no interactive owner; access is by permission grant).
type Account struct {
	Password    string
	MailboxPath string
	DisplayName string
	Shared      bool
	// Room marks a bookable room resource mailbox, surfaced by ListRooms for the
	// EWS room finder. The static directory has no separate resource table, so the
	// flag is the room marker; a real deployment uses the SQL directory instead.
	Room bool
	// Impersonate lets the account act as any other account of the static
	// directory over EWS ExchangeImpersonation, the static stand-in for the
	// ApplicationImpersonation role.
	Impersonate bool
}

// Accounts resolves a recipient email address to its mailbox store path. ok is
// false for unknown addresses, so delivery to them is refused rather than
// relayed.
type Accounts interface {
	Resolve(address string) (mailboxPath string, ok bool)
}

// CatchAllResolver optionally resolves an address no account owns to the mailbox its
// domain collects unknown recipients in. It is a DELIVERY-only lookup: a directory that
// answers here must still refuse the same address everywhere else, or an unknown local part
// would authenticate as the catch-all account and read its mailbox. A directory that does
// not implement it leaves an unknown recipient refused.
type CatchAllResolver interface {
	ResolveCatchAll(address string) (mailboxPath string, ok bool)
}

// Authenticator verifies a user's credentials and yields their mailbox store
// path. ok is false when the user is unknown or the password is wrong.
type Authenticator interface {
	Authenticate(user, password string) (mailboxPath string, ok bool)
	// Privileges reports the user's permitted login services; ok is false for an
	// unknown user. A protocol checks its own service after a successful
	// Authenticate and refuses a user whose access the administrator has revoked.
	// A directory without a privilege model reports every service permitted.
	Privileges(user string) (ServicePrivileges, bool)
}

// ServicePrivileges reports which login services a user may use. Each protocol
// gates on its own service after authentication, so an administrator can revoke a
// single service (e.g. ActiveSync) without disabling the whole account.
type ServicePrivileges struct {
	POP3IMAP  bool
	SMTP      bool
	ChgPasswd bool
	Web       bool
	EAS       bool
	DAV       bool
	Sieve     bool
	JMAP      bool
}

// PasswordSetter is the optional directory capability of replacing a user's
// password. The webmail change-password page uses it after verifying the current
// password and the change-password privilege; a directory that does not implement
// it (e.g. a static test directory) offers no self-service password change.
type PasswordSetter interface {
	SetPassword(user, newPassword string) (ok bool, err error)
}

// Identifier optionally enumerates the addresses a user is permitted to send
// as: their primary address plus any aliases/altnames. It backs the webmail
// From/send-as gating, which must reject any From not in this set. Directories
// that do not implement it offer send-as-self only. On-behalf/delegate sending
// is a separate permissions feature, out of scope here.
type Identifier interface {
	Identities(user string) ([]string, error)
}

// LDAPIdentitySource reports whether a user is backed by an external directory
// (LDAP/Active Directory), whose password is managed there and must not be changed
// locally. Optional: a directory that cannot tell may omit it, and a caller then
// treats every account as local (offers the local password change).
type LDAPIdentitySource interface {
	IsLDAPUser(user string) (ldap bool, err error)
}

// CanonicalResolver maps an address to the canonical login a session authenticates
// as (the exact name a folder permission must be stored under to match a grantee's
// session, since ResolvePermission compares the stored member name verbatim). Only the
// primary username resolves; an alias/altname does not, since no session logs in as
// one, so a grant stored under it would never match. Optional: a directory that
// cannot resolve may omit it, and a caller then treats self-service sharing as
// unavailable rather than storing an unmatchable grant.
type CanonicalResolver interface {
	CanonicalLogin(address string) (login string, ok bool)
}

// ScopeChecker reports whether two addresses share an address-book scope: the
// same organization, or the same domain when the domain belongs to none. It is
// the same rule the scoped address-book reads apply, exposed for the surfaces
// that disclose one mailbox's content to another mailbox's owner.
//
// Optional: a directory that has no organization model may omit it, and a caller
// must then refuse the disclosure rather than serve it unscoped. That is the
// direction the mistake has to fail in.
type ScopeChecker interface {
	SameScope(caller, other string) (bool, error)
}

// MailboxLister enumerates the store paths of every mailbox the directory knows.
// A background worker with no address to resolve (the send-later spooler, which
// must scan each user's Outbox) uses it to find all stores. Directories that
// cannot enumerate may omit it; the spooler then has nothing to scan.
type MailboxLister interface {
	Maildirs() ([]string, error)
}

// MailboxOwner is one mailbox the directory knows, with the account that owns it.
type MailboxOwner struct {
	Address   string // the owning account's login address
	StorePath string // its object-store directory
}

// MailboxOwnerLister enumerates the same mailboxes as MailboxLister, each with its
// owner. The send-later spooler needs the owner, because a scheduled message is
// sent by the account whose Outbox holds it, whatever its From header names.
type MailboxOwnerLister interface {
	MailboxOwners() ([]MailboxOwner, error)
}

// SharedMailbox is a shared mailbox: a mailbox-bearing account with no
// interactive login, whose contents other users reach by permission grant.
type SharedMailbox struct {
	Address   string // the mailbox's e-mail address
	StorePath string // its object-store directory
}

// SharedMailboxLister optionally enumerates the shared mailboxes the directory
// knows. Webmail lists those the signed-in user may open (access is rechecked
// per store), so a user can browse and act on a shared mailbox they have rights
// to. Directories that cannot enumerate may omit it; webmail then shows none.
// caller scopes the result the same way GAL.SearchGAL does.
type SharedMailboxLister interface {
	SharedMailboxes(caller string) ([]SharedMailbox, error)
}

// ScopedMailboxLister enumerates every active mailbox visible to caller in the
// caller's GAL scope (both virtual shared mailboxes and other user mailboxes
// whose delegate/folder grants caller may hold), excluding caller's own.
type ScopedMailboxLister interface {
	ScopedMailboxes(caller string) ([]SharedMailbox, error)
}

// MailboxDisplayNameResolver optionally resolves PR_DISPLAY_NAME values for a
// batch of SMTP addresses, keyed by lowercased address.
type MailboxDisplayNameResolver interface {
	ResolveDisplayNames(addresses []string) (map[string]string, error)
}

// LocalDomains optionally reports whether a domain is one this server is
// authoritative for. Outbound relay routing consults it after a recipient fails
// to resolve to a mailbox: an unresolved address in a local domain is a genuine
// "user unknown" (never relayed, since relaying it would loop straight back),
// while an address in a non-local domain is a remote recipient eligible for
// relay. Directories that cannot enumerate domains may omit it; outbound relay
// is then disabled, since no domain can be confirmed remote.
type LocalDomains interface {
	IsLocalDomain(domain string) (bool, error)
}

// SplitDomains optionally reports the host that serves the addresses of a local
// domain with no mailbox here (a split domain, shared with another mail system).
// An empty host means the domain is not split, so such an address is unknown.
type SplitDomains interface {
	SplitRelayHost(domain string) (string, error)
}

// Forward type constants for ForwardInfo.Type ([MS] forward_type): CC keeps a
// local copy and forwards one, Redirect forwards only with no local copy.
const (
	ForwardCC       = 0
	ForwardRedirect = 1
)

// ForwardInfo is a user's resolved mail-forward directive: where copies go,
// whether the original is also kept in the local mailbox, and optional expiry metadata.
type ForwardInfo struct {
	Type        int // ForwardCC or ForwardRedirect
	Destination string
	ExpiresAt   int64 // Unix seconds; 0 means no expiry
	Note        string
	CreatedBy   string
	UpdatedAt   int64
}

// GrantExpiryChecker optionally reports whether a mailbox send-as or
// send-on-behalf grant has passed its expiry timestamp, letting send-identity
// gates deny expired grants before the background sweeper removes them.
type GrantExpiryChecker interface {
	IsGrantExpired(owner, grantType, target string, nowUnix int64) (bool, error)
}

// Forwarder optionally reports a user's mail-forward directive. The MTA consults
// it at delivery for each resolved local recipient: a Redirect routes the message
// to the destination instead of the local inbox, a CC routes a copy in addition to
// local delivery. The address may be any form the user receives at (primary,
// alias, or altname); the lookup resolves it to the canonical user so a forward set
// on the account applies no matter which address the mail arrived at. Directories
// that do not implement it have no forwarding.
type Forwarder interface {
	GetForward(address string) (ForwardInfo, bool, error)
}

// WorkspaceCopyResolver optionally returns active member addresses that should
// receive a copy of mail delivered to an active team workspace whose
// copy_to_members setting is enabled.
type WorkspaceCopyResolver interface {
	WorkspaceCopyRecipients(address string) ([]string, error)
}

// GALEntry is one Global Address List entry returned by a recipient search: a
// directory user's address and a display name for it. The SQL directory resolves
// DisplayName from PR_DISPLAY_NAME in user_properties, falling back to the address
// when none is set; the static (config) directory mirrors the address. The
// fallback is the degenerate-correct case of the same GAL, not a placeholder.
type GALEntry struct {
	DisplayName         string
	PhoneticDisplayName string
	OfficeLocation      string
	Address             string
	// DisplayType is the entry's PR_DISPLAY_TYPE_EX object class: a mailbox user
	// (DT_MAILUSER, the zero value) or a distribution list (DT_DISTLIST). The NSPI
	// layer renders the right address-book object type and EntryID flavor from it.
	DisplayType int
	// ListType distinguishes manual explicit distribution lists (0) from
	// domain/dynamic computed lists (non-zero); used by NSPI SortTypeDisplayName_W
	// writability checks.
	ListType int
	// Capacity is a resource mailbox's seating capacity (rooms/equipment), 0 when
	// unset or not applicable. ListRooms and the GAL search both populate it.
	Capacity int
	// Owner is a distribution list's owner address (the managedBy attribute), empty
	// for non-lists or an ownerless list. The GAL search populates it; the NSPI layer
	// serves the owner's EntryID as PR_EMS_AB_OWNER.
	Owner string
	// HiddenFrom is the address-book hide mask (the PtLong form of PR_ATTR_HIDDEN):
	// a directory holds the raw bits and the NSPI layer applies them per surface.
	// Zero means visible everywhere. The static directory never hides.
	HiddenFrom uint32
	// StorePath is the entry's object-store directory, used by the address book to
	// serve the user's portrait (PR_EMS_AB_THUMBNAIL_PHOTO) from the mailbox. Empty
	// for entries without a mailbox (e.g. distribution lists).
	StorePath string
	// Homeserver is the backend node ID that hosts the entry's mailbox store.
	Homeserver int
}

// GAL optionally searches the Global Address List (the directory's mailbox
// users) for entries whose address matches a typed query, backing webmail
// recipient autocomplete and "check names" resolution. Directories that cannot
// enumerate users may omit it; webmail then offers no suggestions.
//
// caller is the authenticated account making the search, and the result is
// scoped to what that account may see. It is a required argument rather than an
// optional refinement because an unscoped address book lets any authenticated
// account enumerate every mailbox in the deployment; making the compiler ask for
// it is what keeps a new surface from reintroducing that. An empty caller
// resolves to nothing rather than everything.
//
// hide is the address-book hide bits the surface honors (HideFromGAL for a
// browse, HideFromGAL|HideFromResolve for name resolution, 0 for a layer that
// applies the bits itself): an entry carrying any of them is left out before the
// limit applies, so hidden entries never use up the answer. It is required for
// the same reason caller is, so every surface names the bits it honors.
type GAL interface {
	SearchGAL(caller, query string, limit int, hide uint32) ([]GALEntry, error)
}

// GALCounter optionally counts the entries SearchGAL matches for the same caller,
// query and hide bits, with no limit. A surface that returns a capped list uses
// it to report how many suggestions exist in all (EAS ResolveRecipients
// RecipientCount). A directory without it leaves that surface reporting only the
// entries it returned.
type GALCounter interface {
	CountGAL(caller, query string, hide uint32) (int, error)
}

// DisplayTypeRoom is the PR_DISPLAY_TYPE_EX value (DT_ROOM) that marks a bookable
// room resource mailbox, the GALEntry.DisplayType a RoomLister surfaces for a
// room. It mirrors the internal dtRoom schema constant for callers outside this
// package (the EWS room operations filter on it).
const DisplayTypeRoom = dtRoom

// RoomLister optionally enumerates the organization's bookable room resource
// mailboxes (and equipment), each as a GALEntry carrying its address, display
// name, DisplayType, and seating capacity. It backs the EWS GetRoomLists/GetRooms
// room-finder operations and the webmail room picker. Directories that cannot
// enumerate resources may omit it; the room finder then returns nothing.
// caller scopes the result the same way GAL.SearchGAL does; a room is an
// address-book object like any other.
type RoomLister interface {
	ListRooms(caller string) ([]GALEntry, error)
}

// ArchiveInfo describes a user's secondary In-Place Online Archive mailbox.
type ArchiveInfo struct {
	Username    string `json:"username"`
	Enabled     bool   `json:"enabled"`
	GUID        string `json:"guid"`
	Maildir     string `json:"maildir"`
	DisplayName string `json:"display_name"`
	QuotaKB     int64  `json:"quota_kb"`
	Homeserver  int    `json:"homeserver"`
}

// ArchiveResolver optionally resolves a user's secondary Online Archive mailbox
// by primary username or by archive GUID.
type ArchiveResolver interface {
	GetArchiveInfo(user string) (ArchiveInfo, bool, error)
	ResolveArchiveByGUID(guid string) (ArchiveInfo, bool, error)
}

// RetentionPolicyProvider optionally resolves a user's effective MRM retention
// policy (direct user assignment or domain default) and retention hold state.
type RetentionPolicyProvider interface {
	GetEffectiveUserRetention(user string) (*EffectiveRetentionPolicy, bool, error)
}

// DiscoveryAuthorizer optionally reports whether a user holds SystemAdmin or
// DiscoveryManagement RBAC authority for EWS/API eDiscovery operations.
type DiscoveryAuthorizer interface {
	HasDiscoveryAccessByEmail(email string) (bool, error)
}

// MListMemberBrowser optionally lists the member addresses of a mailing list
// for RELOP_MEMBER_OF_DL evaluation.
type MListMemberBrowser interface {
	BrowseMListMembers(listAddr string) ([]string, bool, error)
}

// StaticAccounts is a fixed map of lowercase address/username to Account. It
// implements both Accounts and Authenticator and suits tests and small
// deployments.
type StaticAccounts map[string]Account

// Resolve implements Accounts.
func (a StaticAccounts) Resolve(address string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(address))
	if acc, ok := a[norm]; ok {
		return acc.MailboxPath, true
	}
	sub := subaddress.Parse(norm)
	if sub.OK {
		if acc, ok := a[sub.Base]; ok {
			return acc.MailboxPath, true
		}
	}
	return "", false
}

// SameScope implements ScopeChecker. Static accounts carry no organization, so
// the scope is the domain part, and both addresses must be accounts this
// directory knows. An unknown address on either side is out of scope.
func (a StaticAccounts) SameScope(caller, other string) (bool, error) {
	callerDomain, ok := staticScopeDomain(a, caller)
	if !ok {
		return false, nil
	}
	otherDomain, ok := staticScopeDomain(a, other)
	if !ok {
		return false, nil
	}
	return callerDomain == otherDomain, nil
}

// staticScopeDomain returns the domain part of a known static account.
func staticScopeDomain(a StaticAccounts, address string) (string, bool) {
	address = strings.ToLower(strings.TrimSpace(address))
	if _, known := a[address]; !known {
		sub := subaddress.Parse(address)
		if !sub.OK {
			return "", false
		}
		if _, known := a[sub.Base]; !known {
			return "", false
		}
	}
	at := strings.LastIndex(address, "@")
	if at < 0 {
		return "", false
	}
	return address[at+1:], true
}

// CanonicalLogin implements CanonicalResolver: a known address's canonical login is
// its lowercase form, since a static account is keyed by (and logs in as) that name.
func (a StaticAccounts) CanonicalLogin(address string) (string, bool) {
	login := strings.ToLower(strings.TrimSpace(address))
	if _, ok := a[login]; !ok {
		return "", false
	}
	return login, true
}

// Identities implements Identifier: a static account may send only as itself.
func (a StaticAccounts) Identities(user string) ([]string, error) {
	if _, ok := a[strings.ToLower(user)]; !ok {
		return nil, nil
	}
	return []string{strings.ToLower(user)}, nil
}

// IsLocalDomain implements LocalDomains: a domain is local when some account
// address belongs to it. The match is case-insensitive (the map keys are stored
// lowercase).
func (a StaticAccounts) IsLocalDomain(domain string) (bool, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for addr := range a {
		if i := strings.LastIndex(addr, "@"); i >= 0 && addr[i+1:] == domain {
			return true, nil
		}
	}
	return false, nil
}

// Maildirs implements MailboxLister: the distinct mailbox paths of all accounts
// (several addresses may share one mailbox, so duplicates are collapsed).
func (a StaticAccounts) Maildirs() ([]string, error) {
	seen := make(map[string]bool, len(a))
	out := make([]string, 0, len(a))
	for _, acc := range a {
		if acc.MailboxPath == "" || seen[acc.MailboxPath] {
			continue
		}
		seen[acc.MailboxPath] = true
		out = append(out, acc.MailboxPath)
	}
	return out, nil
}

// MailboxOwners implements MailboxOwnerLister. Several addresses may share one
// mailbox; the first in address order owns it, so the answer is stable.
func (a StaticAccounts) MailboxOwners() ([]MailboxOwner, error) {
	addrs := make([]string, 0, len(a))
	for addr := range a {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	seen := make(map[string]bool, len(a))
	out := make([]MailboxOwner, 0, len(a))
	for _, addr := range addrs {
		path := a[addr].MailboxPath
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, MailboxOwner{Address: addr, StorePath: path})
	}
	return out, nil
}

// staticVisible reports whether addr is in caller's scope. The scope is the one
// SameScope uses: the caller must be a known account and addr must share its
// domain. An empty or unknown caller sees nothing.
func staticVisible(a StaticAccounts, caller, addr string) bool {
	ok, err := a.SameScope(caller, addr)
	return err == nil && ok
}

// SharedMailboxes implements SharedMailboxLister: the accounts flagged Shared in
// caller's scope, by address and mailbox path, ordered by address for a stable
// listing.
func (a StaticAccounts) SharedMailboxes(caller string) ([]SharedMailbox, error) {
	out := make([]SharedMailbox, 0)
	for addr, acc := range a {
		if acc.Shared && acc.MailboxPath != "" && staticVisible(a, caller, addr) {
			out = append(out, SharedMailbox{Address: addr, StorePath: acc.MailboxPath})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

// ScopedMailboxes implements ScopedMailboxLister for StaticAccounts: every
// active mailbox in caller's scope other than caller's own address.
func (a StaticAccounts) ScopedMailboxes(caller string) ([]SharedMailbox, error) {
	canonCaller := strings.ToLower(strings.TrimSpace(caller))
	out := make([]SharedMailbox, 0)
	for addr, acc := range a {
		if acc.MailboxPath == "" || !staticVisible(a, caller, addr) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(addr)) == canonCaller {
			continue
		}
		out = append(out, SharedMailbox{Address: addr, StorePath: acc.MailboxPath})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

// ResolveDisplayNames implements MailboxDisplayNameResolver for StaticAccounts.
func (a StaticAccounts) ResolveDisplayNames(addresses []string) (map[string]string, error) {
	out := make(map[string]string, len(addresses))
	for i := range addresses {
		key := strings.ToLower(strings.TrimSpace(addresses[i]))
		if key == "" {
			continue
		}
		acc, ok := a[key]
		if ok && strings.TrimSpace(acc.DisplayName) != "" {
			out[key] = strings.TrimSpace(acc.DisplayName)
		} else {
			out[key] = strings.TrimSpace(addresses[i])
		}
	}
	return out, nil
}

// SearchGAL implements GAL: a case-insensitive substring match over the account
// addresses, collapsed to one entry per mailbox so aliases that share a mailbox
// do not suggest the same person twice. Results are ordered by address and
// capped at limit (limit <= 0 means no cap). DisplayName mirrors the address.
//
// Only accounts in caller's scope are listed (see staticVisible). hide is
// ignored: a static directory records no hide mask, so no entry carries a bit.
func (a StaticAccounts) SearchGAL(caller, query string, limit int, _ uint32) ([]GALEntry, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	addrs := make([]string, 0, len(a))
	for addr := range a {
		if (q == "" || strings.Contains(strings.ToLower(addr), q)) && staticVisible(a, caller, addr) {
			addrs = append(addrs, addr)
		}
	}
	sort.Strings(addrs)
	seen := make(map[string]bool, len(addrs))
	out := make([]GALEntry, 0, len(addrs))
	for _, addr := range addrs {
		mbox := a[addr].MailboxPath
		if mbox == "" || seen[mbox] {
			continue
		}
		seen[mbox] = true
		out = append(out, GALEntry{DisplayName: addr, Address: addr, StorePath: mbox})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

// CountGAL implements GALCounter: the number of entries SearchGAL returns for
// the query with no limit.
func (a StaticAccounts) CountGAL(caller, query string, hide uint32) (int, error) {
	out, err := a.SearchGAL(caller, query, 0, hide)
	return len(out), err
}

// ListRooms implements RoomLister. It returns the accounts flagged Room in
// caller's scope, each as a GALEntry addressed by its map key with the room
// display type, sorted by address for a stable order. The static directory holds
// no capacity, so it is reported as zero.
func (a StaticAccounts) ListRooms(caller string) ([]GALEntry, error) {
	addrs := make([]string, 0, len(a))
	for addr, acc := range a {
		if acc.Room && staticVisible(a, caller, addr) {
			addrs = append(addrs, addr)
		}
	}
	sort.Strings(addrs)
	out := make([]GALEntry, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, GALEntry{DisplayName: addr, Address: addr, DisplayType: DisplayTypeRoom})
	}
	return out, nil
}

// Authenticate implements Authenticator using a constant-time password compare.
func (a StaticAccounts) Authenticate(user, password string) (string, bool) {
	acc, ok := a[strings.ToLower(user)]
	if !ok {
		// Compare against a dummy so the work is similar for unknown users.
		subtle.ConstantTimeCompare([]byte(password), []byte(password))
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(password), []byte(acc.Password)) != 1 {
		return "", false
	}
	return acc.MailboxPath, true
}

// MayImpersonate implements Impersonator: caller must carry Impersonate and the
// target must be an account of the directory.
func (a StaticAccounts) MayImpersonate(caller, target string) (bool, error) {
	c, ok := a[strings.ToLower(caller)]
	if !ok || !c.Impersonate {
		return false, nil
	}
	_, ok = a[strings.ToLower(target)]
	return ok, nil
}

// Privileges implements Authenticator: a static account has no privilege model,
// so every service is permitted for an account that exists.
func (a StaticAccounts) Privileges(user string) (ServicePrivileges, bool) {
	if _, ok := a[strings.ToLower(user)]; !ok {
		return ServicePrivileges{}, false
	}
	return ServicePrivileges{POP3IMAP: true, SMTP: true, ChgPasswd: true, Web: true, EAS: true, DAV: true, Sieve: true, JMAP: true}, true
}

// NTHashes implements NTHashProvider for static test accounts.
func (a StaticAccounts) NTHashes(user string) ([][16]byte, error) {
	acc, ok := a[strings.ToLower(strings.TrimSpace(user))]
	if !ok || acc.Password == "" {
		return nil, nil
	}
	return [][16]byte{ntlm.NTHash(acc.Password)}, nil
}
