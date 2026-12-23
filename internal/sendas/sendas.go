// Package sendas decides which From identity an authenticated caller may put on a
// message, and which grant lets them.
//
// Every surface that accepts a client-chosen From needs this decision, and none of
// them traverses authenticated SMTP where the envelope gate runs: webmail's
// /mail/send, EWS CreateItem, ActiveSync SendMail and the SMTP session's own MAIL
// FROM check each asked it separately. One implementation keeps them from drifting,
// which matters because the answer is a forgery gate: a surface that gets it wrong
// lets a caller write mail under somebody else's identity.
//
// It fails closed. An address that resolves to no local mailbox, a store that will
// not open, and a list that will not read all deny the grant rather than risk a
// forged From.
package sendas

import (
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/subaddress"
)

var podBridge atomic.Pointer[podbridge.Client]

// EnableClusterBridge wires a pod-bridge client so Resolve/Allows check
// PrAbSendAs and PrAbSendOnBehalf on remote homeserver pods (fail-closed).
func EnableClusterBridge(cl *podbridge.Client) {
	podBridge.Store(cl)
}

// DisableClusterBridge clears the pod-bridge client for test cleanup.
func DisableClusterBridge() {
	podBridge.Store(nil)
}

// Grant names how a caller came by the identity they asked to send under.
type Grant int

const (
	// GrantNone is the refusal: the caller holds no claim to the address.
	GrantNone Grant = iota
	// GrantOwn is the caller's own account, by its login or one of its aliases.
	GrantOwn
	// GrantSendAs is a send-as grant from another mailbox. The message names only
	// that mailbox: From carries it and no Sender header is written.
	GrantSendAs
	// GrantOnBehalf is a send-on-behalf-of grant from another mailbox. The message
	// names both: From carries the mailbox and Sender carries the real caller.
	GrantOnBehalf
)

// String renders a grant for a log field.
func (g Grant) String() string {
	switch g {
	case GrantOwn:
		return "own"
	case GrantSendAs:
		return "send-as"
	case GrantOnBehalf:
		return "on-behalf"
	}
	return "none"
}

// ownIdentity reports whether want is an address caller directly owns
// (the caller itself, one of its aliases, or an RFC 5233 subaddress thereof).
func ownIdentity(ids []string, want string) bool {
	if containsFold(ids, want) {
		return true
	}
	sub := subaddress.Parse(want)
	return sub.OK && containsFold(ids, sub.Base)
}

// targetIdentity returns the canonical identity to check for delegations:
// for a subaddress, the base mailbox identity; otherwise want itself.
func targetIdentity(want string) string {
	sub := subaddress.Parse(want)
	if sub.OK {
		return sub.Base
	}
	return want
}

// Resolve authorizes the From identity a caller asked for.
//
// representing is the address to put in From and sender the address to put in
// Sender; oxcmail writes a Sender header only when the two differ, so a send-as
// grant returns them equal and an on-behalf grant returns the caller in sender.
// An empty or self-matching want is the caller's own send. A refused identity
// returns GrantNone and two empty strings, never a fallback to the caller: storing
// a message under an identity the caller does not hold is a forgery, not a default.
func Resolve(accounts directory.Accounts, caller, want string) (representing, sender string, g Grant) {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" || strings.EqualFold(want, caller) {
		return caller, caller, GrantOwn
	}
	ids := Identities(accounts, caller)
	if ownIdentity(ids, want) {
		return want, want, GrantOwn
	}
	target := targetIdentity(want)
	if publicFolderSendAsGranted(accounts, caller, target, ids) {
		return want, want, GrantSendAs
	}
	// A grant to another mailbox's identity speaks inside that mailbox's
	// organization only, like every other mailbox grant; one stored for a caller
	// of another organization (before the grant surfaces refused it) is not
	// honored. Fail closed when the scope cannot be read.
	if reach, err := directory.MayReach(accounts, caller, target); err != nil || !reach {
		return "", "", GrantNone
	}
	return resolveMailboxGrant(accounts, caller, want, target, ids)
}

func publicFolderSendAsGranted(accounts directory.Accounts, caller, target string, ids []string) bool {
	pf, ok := accounts.(directory.PublicFolderMailSendAs)
	if !ok {
		return false
	}
	_, granted, pfErr := pf.CheckPublicFolderSendAs(caller, target, ids)
	return pfErr == nil && granted
}

func resolveMailboxGrant(accounts directory.Accounts, caller, want, target string, ids []string) (string, string, Grant) {
	switch grantOf(accounts, target, ids) {
	case GrantSendAs:
		if grantExpiredForCaller(accounts, target, directory.GrantTypeSendAs, ids) {
			return "", "", GrantNone
		}
		return want, want, GrantSendAs
	case GrantOnBehalf:
		if grantExpiredForCaller(accounts, target, directory.GrantTypeSendOnBehalf, ids) {
			return "", "", GrantNone
		}
		return want, caller, GrantOnBehalf
	}
	return "", "", GrantNone
}

func grantExpiredForCaller(accounts directory.Accounts, owner, grantType string, ids []string) bool {
	chk, ok := accounts.(directory.GrantExpiryChecker)
	if !ok {
		return false
	}
	now := time.Now().UTC().Unix()
	for _, id := range ids {
		exp, err := chk.IsGrantExpired(owner, grantType, id, now)
		if err != nil || exp {
			return true
		}
	}
	return false
}

// Allows reports whether the caller may put want on a message at all. The SMTP
// session uses it for MAIL FROM and ActiveSync for a device-composed From, where
// only the permission matters and the Sender header is already whatever the client
// wrote.
//
// An empty want is refused here, unlike in Resolve. Resolve answers "which identity
// did the caller choose", and choosing none means their own. Allows answers "may
// this address be on the message", and an authenticated submission with a null
// sender names no identity to authorize.
func Allows(accounts directory.Accounts, caller, want string) bool {
	if strings.TrimSpace(want) == "" {
		return false
	}
	repr, snd, g := Resolve(accounts, caller, want)
	if repr == "" || snd == "" {
		return false
	}
	return g != GrantNone
}

// grantOf reads the grant the mailbox that owns want extends to the caller. A
// send-as grant wins over an on-behalf grant, because it is the narrower message:
// a caller who holds both should not have the real sender disclosed. A list that
// will not read, or a store that will not close cleanly, denies the grant.
func grantOf(accounts directory.Accounts, want string, ids []string) (g Grant) {
	if br := podBridge.Load(); br != nil {
		if g, remote := remoteGrantOf(br, want, ids); remote {
			return g
		}
	}
	path, ok := accounts.Resolve(want)
	if !ok {
		return GrantNone
	}
	// A mailbox that was never provisioned holds no grants, and a read must not
	// create it.
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		return GrantNone
	}
	defer func() {
		if err := st.Close(); err != nil {
			g = GrantNone
		}
	}()
	return grantIn(st, ids)
}

func remoteGrantOf(br *podbridge.Client, want string, ids []string) (Grant, bool) {
	grant, remote := br.CheckSendAsGrant(want, ids)
	if !remote {
		return GrantNone, false
	}
	switch grant {
	case "send-as":
		return GrantSendAs, true
	case "on-behalf":
		return GrantOnBehalf, true
	default:
		return GrantNone, true
	}
}

// grantIn reads the two grant lists of an open store, send-as first.
func grantIn(st *objectstore.Store, ids []string) Grant {
	sendAs, err := st.GetSendAs()
	if err != nil {
		return GrantNone
	}
	if grants(sendAs, ids) {
		return GrantSendAs
	}
	onBehalf, err := st.GetSendOnBehalf()
	if err != nil {
		return GrantNone
	}
	if grants(onBehalf, ids) {
		return GrantOnBehalf
	}
	return GrantNone
}

// Identities returns every address the caller owns, falling back to the login alone
// when the directory cannot enumerate them. Falling back to the login keeps a caller
// able to send as themselves and as no one else.
func Identities(accounts directory.Accounts, caller string) []string {
	id, ok := accounts.(directory.Identifier)
	if !ok {
		return []string{caller}
	}
	addrs, err := id.Identities(caller)
	if err != nil || len(addrs) == 0 {
		return []string{caller}
	}
	return addrs
}

// grants reports whether a grant list names any of the caller's identities.
func grants(list, ids []string) bool {
	for _, g := range list {
		if containsFold(ids, strings.ToLower(strings.TrimSpace(g))) {
			return true
		}
	}
	return false
}

// containsFold reports whether want (already lowercased) equals any address in list,
// compared case-insensitively after trimming.
func containsFold(list []string, want string) bool {
	for _, a := range list {
		if strings.ToLower(strings.TrimSpace(a)) == want {
			return true
		}
	}
	return false
}
