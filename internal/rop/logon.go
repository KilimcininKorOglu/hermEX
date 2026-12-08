package rop

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// logonFolderFIDs are the 13 private-mailbox special folders RopLogon returns,
// in the fixed LOGON_PMB_RESPONSE order ([MS-OXCSTOR] 2.2.1.1.3): Root,
// DeferredAction, SpoolerQueue, IPM-subtree, Inbox, Outbox, Sent, Deleted,
// CommonViews, Schedule, Finder, Views, Shortcuts.
var logonFolderFIDs = [13]uint64{
	mapi.PrivateFIDRoot, mapi.PrivateFIDDeferredAction, mapi.PrivateFIDSpoolerQueue,
	mapi.PrivateFIDIPMSubtree, mapi.PrivateFIDInbox, mapi.PrivateFIDOutbox,
	mapi.PrivateFIDSentItems, mapi.PrivateFIDDeletedItems, mapi.PrivateFIDCommonViews,
	mapi.PrivateFIDSchedule, mapi.PrivateFIDFinder, mapi.PrivateFIDViews,
	mapi.PrivateFIDShortcuts,
}

// privateReplID is the replica id a private-mailbox logon reports in
// LOGON_PMB_RESPONSE. The special-folder entry ids themselves carry replica
// id 1 (the store's own replica), per the EID encoding below.
const privateReplID uint16 = 5

// LOGON_PMB_RESPONSE ResponseFlags bits ([MS-OXCSTOR] 2.2.1.1.3).
const (
	responseFlagReserved    = 0x01
	responseFlagOwnerRight  = 0x02
	responseFlagSendAsRight = 0x04
)

// ownerResponseFlags is what a single-owner mailbox logon reports: the
// authenticated user owns the mailbox, so it carries owner and send-as rights.
// (OOF state is not folded in here; v1 keeps it in the webmail settings.)
const ownerResponseFlags = responseFlagReserved | responseFlagOwnerRight | responseFlagSendAsRight

// openLogonStore opens the mailbox a logon targets and returns the RopLogon
// return value for a failure. A mailbox is made when its account is created. One
// that is missing is a user with no mailbox database, which [MS-OXCSTOR] 3.2.5.1
// answers with ecUnknownUser, never with an empty mailbox made on the spot.
func (s *Session) openLogonStore(maildir string) (*objectstore.Store, uint32) {
	st, err := objectstore.OpenExisting(maildir)
	switch {
	case err == nil:
		return st, ecSuccess
	case errors.Is(err, objectstore.ErrNotProvisioned):
		s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MAPI, Name: "logon.unprovisioned",
			User: s.owner, Fields: logging.Fields{"mailbox": maildir}})
		return nil, ecUnknownUser
	default:
		return nil, ecError
	}
}

// ropLogon handles RopLogon ([MS-OXCSTOR] 2.2.1.1): it opens the mailbox store,
// registers the logon object at the output handle slot, and writes the private
// LOGON_PMB_RESPONSE. It returns false only when the request body is malformed
// (dispatch then stops); a store-open failure is reported in band as an error
// ReturnValue (a well-formed response), so dispatch can continue.
func (s *Session) openAuthorizedLogonStore(out *ext.Push, hindex uint8, maildir string, delegate bool, ownerSMTP string) (*objectstore.Store, bool, bool) {
	if delegate && !s.mayReach(out, hindex, ownerSMTP) {
		s.recordROPAudit("mailbox.delegate_open", directory.AuditOutcomeDenied, ownerSMTP, "out_of_org")
		return nil, false, false
	}
	st, ec := s.openLogonStore(maildir)
	if ec != ecSuccess {
		writeErr(out, ropLogon, hindex, ec)
		return nil, false, false
	}
	sendsOnBehalf, ok := s.authorizeLogon(out, st, hindex, delegate)
	if !ok {
		if delegate {
			s.recordROPAudit("mailbox.delegate_open", directory.AuditOutcomeDenied, ownerSMTP, "no_permission")
		}
		return nil, false, false
	}
	return st, sendsOnBehalf, true
}

const (
	wrongServerWindow  = 10 * time.Second
	wrongServerMaxHits = 5
	serverESSDNPrefix  = "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Configuration/cn=Servers/cn="
)

func (s *Session) ropLogon(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	logonFlags, essdn, framed := pullLogonRequest(p)
	if !framed {
		return false
	}
	if s.writeWrongServerIfRemote(out, hindex, logonFlags, essdn) {
		return true
	}
	st, delegate, sendsOnBehalf, ownerSMTP, ok := s.openLogonTargetStore(out, hindex, essdn)
	if !ok {
		return true
	}
	// Mirror the reference logon's identity: MailboxGuid is the store record key
	// (the mailbox GUID) and ReplGuid is the mapping signature, both persisted at
	// mailbox creation, so the entry ids the store later hands out resolve
	// against the same GUIDs this logon advertises.
	mailboxGUID, errM := st.StoreGUID()
	replGUID, errR := st.MappingSignature()
	if errM != nil || errR != nil {
		s.closeStore(st)
		writeErr(out, ropLogon, hindex, ecError)
		return true
	}
	if delegate {
		// Register the caller as this store's delegate so every folder/message op
		// authorizes against the caller's permissions (the owner short-circuit in
		// authorize covers an owner logon, which is never registered here), and record
		// the mailbox owner as the From identity a send-on-behalf submit goes out under.
		s.delegateCallers[st] = s.owner
		s.delegateOwners[st] = ownerSMTP
		s.recordROPAudit("mailbox.delegate_open", directory.AuditOutcomeSuccess, ownerSMTP, "logon")
	}
	h := s.alloc(&object{kind: kindLogon, store: st, logon: s.logonIdentityFor(ownerSMTP)})
	setHandle(handles, hindex, h)

	// Response header: RopId, OutputHandleIndex (echoed), ReturnValue.
	out.Uint8(ropLogon)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	// LOGON_PMB_RESPONSE body.
	out.Uint8(logonFlags)
	for _, fid := range logonFolderFIDs {
		out.Uint64(uint64(mapi.MakeEIDEx(1, fid)))
	}
	out.Uint8(logonResponseFlags(delegate, sendsOnBehalf)) // ResponseFlags
	out.GUID(mailboxGUID)                                  // MailboxGuid (PR_STORE_RECORD_KEY)
	out.Uint16(privateReplID)                              // ReplId
	out.GUID(replGUID)                                     // ReplGuid (PR_MAPPING_SIGNATURE)
	pushLogonTime(out, time.Now().UTC())                   // LogonTime (8 bytes)
	out.Uint64(0)                                          // GwartTime
	out.Uint32(0)                                          // StoreState
	return true
}

// logonResponseFlags is a logon's ResponseFlags. An owner logon carries owner +
// send-as rights. A delegate logon carries the reserved bit, plus the send-as
// right when the caller is on the mailbox's delegate list and so may send on its
// behalf; a folder-grant-only delegate carries the reserved bit alone. (hermEX
// advertises send-on-behalf capability through this bit; it models no separate
// send-as list.)
func logonResponseFlags(delegate, sendsOnBehalf bool) uint8 {
	switch {
	case !delegate:
		return ownerResponseFlags
	case sendsOnBehalf:
		return responseFlagReserved | responseFlagSendAsRight
	}
	return responseFlagReserved
}

// pullLogonRequest reads a RopLogon request. OpenFlags and StoreState are
// discarded: this server has one store mode and reports its own state in the
// response.
func pullLogonRequest(p *ext.Pull) (logonFlags uint8, essdn []byte, ok bool) {
	logonFlags, e1 := p.Uint8()
	e2 := p.Skip(4) // OpenFlags
	e3 := p.Skip(4) // StoreState
	essdnSize, e4 := p.Uint16()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return 0, nil, false
	}
	essdn, err := p.Raw(int(essdnSize))
	if err != nil {
		return 0, nil, false
	}
	return logonFlags, essdn, true
}

// logonTarget resolves which mailbox this logon opens. The Essdn names the
// target; only a positively-resolved DIFFERENT mailbox is a delegate open. An
// empty, unparseable, or self-resolving Essdn opens the caller's own mailbox, so
// an owner is never misrouted or locked out (even when logged in under an alias
// whose Essdn names the primary address). ownerSMTP is the delegated mailbox
// owner's address, the send-on-behalf From.
func (s *Session) logonTarget(essdn []byte) (maildir string, delegate bool, ownerSMTP string) {
	if len(essdn) == 0 || s.accounts == nil {
		return s.mailbox, false, ""
	}
	smtp, ok := essdnToSMTP(string(essdn))
	if !ok {
		return s.mailbox, false, ""
	}
	md, ok := s.accounts.Resolve(smtp)
	if !ok || md == s.mailbox {
		return s.mailbox, false, ""
	}
	return md, true, smtp
}

func (s *Session) writeWrongServerIfRemote(out *ext.Push, hindex, logonFlags uint8, essdn []byte) bool {
	if s.router == nil {
		return false
	}
	target := s.wrongServerTargetSMTP(essdn)
	if target == "" {
		return false
	}
	dec, ok := s.router.ResolveUser(target)
	if !ok || dec.Local {
		return false
	}
	if !strings.EqualFold(target, s.owner) && !s.mayReach(out, hindex, target) {
		s.recordROPAudit("mailbox.delegate_open", directory.AuditOutcomeDenied, target, "out_of_org")
		return true
	}
	if s.exceededWrongServerRate(target, time.Now()) {
		writeErr(out, ropLogon, hindex, ecServerPaused)
		return true
	}
	writeWrongServerResponse(out, hindex, logonFlags, serverESSDNFor(dec))
	return true
}

func (s *Session) openLogonTargetStore(out *ext.Push, hindex uint8, essdn []byte) (st *objectstore.Store, delegate, sendsOnBehalf bool, ownerSMTP string, ok bool) {
	if archSt, _, matched, archOK := s.tryOpenArchiveStore(out, hindex, essdn); matched {
		return archSt, false, false, "", archOK
	}
	maildir, delegate, ownerSMTP := s.logonTarget(essdn)
	st, sendsOnBehalf, ok = s.openAuthorizedLogonStore(out, hindex, maildir, delegate, ownerSMTP)
	return st, delegate, sendsOnBehalf, ownerSMTP, ok
}

func (s *Session) wrongServerTargetSMTP(essdn []byte) string {
	if len(essdn) > 0 {
		if target := s.archiveTargetSMTP(essdn); target != "" {
			return target
		}
		if smtp, ok := essdnToSMTP(string(essdn)); ok {
			return smtp
		}
	}
	return s.owner
}

func (s *Session) exceededWrongServerRate(target string, now time.Time) bool {
	if s.wrongServerAt == nil {
		s.wrongServerAt = make(map[string][]time.Time)
	}
	key := strings.ToLower(strings.TrimSpace(target))
	cutoff := now.Add(-wrongServerWindow)
	recent := s.wrongServerAt[key][:0]
	for _, ts := range s.wrongServerAt[key] {
		if !ts.Before(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= wrongServerMaxHits {
		s.wrongServerAt[key] = recent
		return true
	}
	s.wrongServerAt[key] = append(recent, now)
	return false
}

func serverESSDNFor(dec cluster.RouteDecision) string {
	host := strings.TrimSpace(dec.Server.Hostname)
	if host == "" {
		host = strings.TrimSpace(dec.Server.Name)
	}
	if host == "" {
		host = "pod-" + strconv.Itoa(dec.NodeID)
	}
	dn := serverESSDNPrefix + host
	if len(dn) > 254 {
		dn = dn[:254]
	}
	return dn
}

func writeWrongServerResponse(out *ext.Push, hindex, logonFlags uint8, serverESSDN string) {
	out.Uint8(ropLogon)
	out.Uint8(hindex)
	out.Uint32(ecWrongServer)
	out.Uint8(logonFlags)
	// #nosec G115 -- serverESSDN length is clamped <= 254 bytes so length+NUL fits in uint8
	out.Uint8(uint8(len(serverESSDN) + 1))
	out.Raw(append([]byte(serverESSDN), 0))
}

// mayReach reports whether the caller may open ownerSMTP's mailbox at all,
// writing the logon error when not. A mailbox of another organization is never
// opened, whatever its folder grants say: they speak for the owner's own
// organization only.
func (s *Session) mayReach(out *ext.Push, hindex uint8, ownerSMTP string) bool {
	reach, err := directory.MayReach(s.accounts, s.owner, ownerSMTP)
	switch {
	case err != nil:
		writeErr(out, ropLogon, hindex, ecError)
		return false
	case !reach:
		writeErr(out, ropLogon, hindex, ecAccessDenied)
		return false
	}
	return true
}

// authorizeLogon gates a delegate open and reports whether the caller may send
// on the mailbox's behalf. An owner logon passes through untouched.
//
// A delegate may open the mailbox only with some access to it, a designated
// delegate, or a grant on any folder. The per-folder gates then govern what they
// can actually read and change. Delegate-list membership additionally confers
// the send-on-behalf right, advertised in the response flags.
//
// ok=false means the store was closed and the error response written.
func (s *Session) authorizeLogon(out *ext.Push, st *objectstore.Store, hindex uint8, delegate bool) (sendsOnBehalf, ok bool) {
	if !delegate {
		return false, true
	}
	allowed, onList, err := s.mayOpenDelegate(st, s.owner)
	if err != nil {
		s.closeStore(st)
		writeErr(out, ropLogon, hindex, ecError)
		return false, false
	}
	if !allowed {
		s.logAuthzDeny(ropLogon, st, 0, 0)
		s.closeStore(st)
		writeErr(out, ropLogon, hindex, ecAccessDenied)
		return false, false
	}
	return onList, true
}

// ropRelease handles RopRelease ([MS-OXCROPS] 2.2.15.3): it frees the referenced
// handle and emits no response (Release has no response buffer).
func (s *Session) ropRelease(handles []uint32, hindex uint8) {
	s.release(handleAt(handles, hindex))
}

// essdnToSMTP recovers the target mailbox's SMTP address from a RopLogon Essdn,
// an X500 address-book DN whose final "/cn=" component is the SMTP address, the
// reversible form the GAL hands out. ok is false when the DN carries no such
// component (so the caller falls back to opening its own mailbox). The match is
// case-insensitive on the "/cn=" stem; the address case is preserved for the
// directory lookup. A trailing NUL (the wire string terminator) is trimmed.
func essdnToSMTP(dn string) (string, bool) {
	dn = strings.TrimRight(dn, "\x00")
	i := strings.LastIndex(strings.ToLower(dn), "/cn=")
	if i < 0 {
		return "", false
	}
	smtp := dn[i+len("/cn="):]
	if smtp == "" || !strings.Contains(smtp, "@") {
		return "", false
	}
	return smtp, true
}

// mayOpenDelegate reports whether caller may open store as a delegate and whether
// they are on its delegate list. A caller may open when designated on the delegate
// list, when they are an additional store owner (full mailbox access), or when they
// hold an explicit per-user grant on any folder. The open gate is deliberately
// caller-specific, it counts only the caller's OWN grants, never the universal
// "default" member, so the always-present default free/busy grant does not let every
// authenticated user open every mailbox. (The per-folder gates then govern what the
// opened session can actually read and change, and those DO honour the default grant,
// open vs per-folder use different criteria on purpose.) A default-member or group
// grant alone does not enable a store-open; that is the documented v1 limitation
// (free/busy is served via NSPI/EWS/CalDAV, not a ROP logon, so free/busy sharing is
// unaffected). onList reports the delegate-list membership the caller separately needs
// to send on the mailbox's behalf, store ownership confers access, not send-on-behalf.
func (s *Session) mayOpenDelegate(store *objectstore.Store, caller string) (mayOpen, onList bool, err error) {
	onList, err = s.onDelegateList(store, caller)
	if err != nil || onList {
		return onList, onList, err
	}
	owner, err := store.IsStoreOwner(caller)
	if err != nil || owner {
		return owner, false, err
	}
	grant, err := store.HasFolderGrant(caller)
	return grant, false, err
}

// pushLogonTime serializes a LogonTime ([MS-OXCROPS] 2.2.1.1.3): Seconds,
// Minutes, Hour, DayOfWeek (Sunday=0), Day, Month each as a byte, then Year as
// a 16-bit value.
func pushLogonTime(out *ext.Push, t time.Time) {
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Second()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Minute()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Hour()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Weekday()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Day()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint8(uint8(t.Month()))
	// #nosec G115 -- a calendar field of the current time
	out.Uint16(uint16(t.Year()))
}
