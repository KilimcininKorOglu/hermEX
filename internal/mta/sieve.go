package mta

import (
	"bytes"
	"fmt"
	"log"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
)

// SieveDirectory provides live-polled global Sieve settings, per-domain rule
// ordering, and RFC 5233 subaddress configuration without requiring a daemon restart.
type SieveDirectory interface {
	GetSieveSettings() (directory.SieveSettings, bool, error)
	EffectiveSieveRuleMode(domain string) (string, error)
	PlusAddressingEnabled(domain string) bool
}

type sieveConfig struct {
	dir    SieveDirectory
	logger *logging.Logger
}

var sieveCtx atomic.Pointer[sieveConfig]

// EnableSieve wires live directory-backed Sieve settings into MTA delivery.
// A nil dir clears the override (restoring default sieve_first behavior).
func EnableSieve(dir SieveDirectory, logger *logging.Logger) {
	if dir == nil {
		sieveCtx.Store(nil)
		return
	}
	sieveCtx.Store(&sieveConfig{dir: dir, logger: logger})
}

type sievePolicy struct {
	mode     string
	cfg      directory.SieveSettings
	plusAddr bool
	enabled  bool
}

func resolveSievePolicy(accounts directory.Accounts, rcptAddr string) sievePolicy {
	pol := sievePolicy{
		mode: directory.DefaultSieveRuleMode,
		cfg: directory.SieveSettings{
			RuleMode:       directory.DefaultSieveRuleMode,
			MaxScriptBytes: directory.DefaultSieveMaxScriptBytes,
			MaxScripts:     directory.DefaultSieveMaxScripts,
			MaxActions:     directory.DefaultSieveMaxActions,
			MaxRedirects:   directory.DefaultSieveMaxRedirects,
		},
		plusAddr: true,
		enabled:  true,
	}
	dir := activeSieveDir(accounts)
	if !sieveUserAllowed(dir, accounts, rcptAddr) {
		pol.enabled = false
		return pol
	}
	if dir == nil {
		return pol
	}
	applyDirSieveSettings(dir, rcptAddr, &pol)
	return pol
}

func activeSieveDir(accounts directory.Accounts) SieveDirectory {
	if ctx := sieveCtx.Load(); ctx != nil && ctx.dir != nil {
		return ctx.dir
	}
	if d, ok := accounts.(SieveDirectory); ok {
		return d
	}
	return nil
}

type sievePrivilegeChecker interface {
	Privileges(user string) (directory.ServicePrivileges, bool)
}

func sieveUserAllowed(dir SieveDirectory, accounts directory.Accounts, rcptAddr string) bool {
	if auth, ok := accounts.(sievePrivilegeChecker); ok {
		if privs, found := auth.Privileges(rcptAddr); found && !privs.Sieve {
			return false
		}
	}
	if auth, ok := dir.(sievePrivilegeChecker); ok {
		if privs, found := auth.Privileges(rcptAddr); found && !privs.Sieve {
			return false
		}
	}
	return true
}

func applyDirSieveSettings(dir SieveDirectory, rcptAddr string, pol *sievePolicy) {
	if s, ok, err := dir.GetSieveSettings(); err == nil && ok {
		pol.cfg = s
		if directory.ValidSieveRuleMode(s.RuleMode) {
			pol.mode = s.RuleMode
		}
	}
	domain := domainPart(rcptAddr)
	if m, err := dir.EffectiveSieveRuleMode(domain); err == nil && directory.ValidSieveRuleMode(m) {
		pol.mode = m
	}
	pol.plusAddr = dir.PlusAddressingEnabled(domain)
}

type storeMailboxLookup struct {
	st *objectstore.Store
}

func (l storeMailboxLookup) MailboxExists(name string) (bool, error) {
	fid, ok, err := l.st.ResolveFolderPath(name)
	if !ok || fid == 0 || err != nil {
		return false, err
	}
	return true, nil
}

func (l storeMailboxLookup) SpecialUseMailbox(attr string) (string, bool, error) {
	fid, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return "", false, nil
	}
	paths, err := l.st.FolderPaths()
	if err != nil {
		return "", false, err
	}
	for i := range paths {
		if paths[i].ID == fid {
			return paths[i].Path, true, nil
		}
	}
	return "", false, nil
}

func (l storeMailboxLookup) HasSpecialUse(mailbox, attr string) (bool, error) {
	wantFID, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return false, nil
	}
	gotFID, found, err := l.st.ResolveFolderPath(mailbox)
	if err != nil || !found {
		return false, err
	}
	return gotFID == wantFID, nil
}

func loadAndEvalSieve(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw []byte, received time.Time) (sieve.Outcome, string, bool) {
	rec, hasActive, err := st.GetActiveSieveScript()
	if err != nil {
		logPassFailure("sieve.load", rcptAddr, nil, err)
		return sieve.Outcome{}, "", false
	}
	if !hasActive {
		return sieve.Outcome{}, "", false
	}
	sc, err := sieve.Parse(rec.Script)
	if err != nil {
		logPassFailure("sieve.parse", rcptAddr, logging.Fields{"script": rec.Name}, err)
		return sieve.Outcome{}, "", false
	}
	in := sieve.Input{
		Raw:          raw,
		EnvelopeFrom: bareAddress(from),
		EnvelopeTo:   bareAddress(rcptAddr),
		OwnerAddrs:   ownerAddresses(accounts, rcptAddr),
		Now:          received,
		Zone:         directory.UserZone(accounts, rcptAddr),
		Mailboxes:    storeMailboxLookup{st: st},
		Options: sieve.Options{
			MaxActions:     pol.cfg.MaxActions,
			MaxRedirects:   pol.cfg.MaxRedirects,
			PlusAddressing: pol.plusAddr,
		},
	}
	out := sieve.Evaluate(sc, in)
	if out.RuntimeErr != nil {
		logPassFailure("sieve.eval", rcptAddr, logging.Fields{"script": rec.Name}, out.RuntimeErr)
		return sieve.Outcome{}, "", false
	}
	return out, rec.Name, true
}

func deliverPreFilingSieve(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw, stored []byte, received time.Time, inboxFID int64) (handled, kept bool, info objectstore.MessageInfo, vacSent bool) {
	defer recoverSievePanic(rcptAddr, &handled)
	out, scriptName, ok := loadAndEvalSieve(accounts, st, pol, from, rcptAddr, raw, received)
	if !ok {
		return false, false, objectstore.MessageInfo{}, false
	}
	handled = true
	bytesToStore := selectStoredBytes(out, from, stored)
	if out.Reject != "" {
		if pErr := st.PreservePreFilingDiscard(inboxFID, bytesToStore, received); pErr != nil {
			logPassFailure("sieve.preserve_reject", rcptAddr, nil, pErr)
		}
		emitSieveReject(rcptAddr, from, out.Reject, raw, received)
		return true, false, objectstore.MessageInfo{}, false
	}
	keepFallback := fileIntoTargets(st, out.FileInto, bytesToStore, received)
	vacSent = runSieveSideEffects(accounts, st, out, scriptName, rcptAddr, from, raw, received)
	if out.ImplicitKeep || out.ExplicitKeep || keepFallback {
		var err error
		info, err = st.AppendMessage(inboxFID, bytesToStore, received, sieveFlagsToMask(out.KeepFlags))
		if err != nil {
			logPassFailure("sieve.keep", rcptAddr, nil, err)
			return false, false, objectstore.MessageInfo{}, false
		}
		kept = true
	} else if len(out.FileInto) == 0 {
		if pErr := st.PreservePreFilingDiscard(inboxFID, bytesToStore, received); pErr != nil {
			logPassFailure("sieve.preserve_discard", rcptAddr, nil, pErr)
		}
	}
	return handled, kept, info, vacSent
}

func deliverPostRulesSieve(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, info *objectstore.MessageInfo, folder int64, from, rcptAddr string, raw, stored []byte, received time.Time) (stillInInbox, vacSent bool) {
	stillInInbox = true
	defer recoverSievePostPanic(rcptAddr)
	out, scriptName, ok := loadAndEvalSieve(accounts, st, pol, from, rcptAddr, raw, received)
	if !ok {
		return true, false
	}
	bytesToStore := selectStoredBytes(out, from, stored)
	if out.Reject != "" {
		discardRespectingHold(st, folder, info.UID, rcptAddr)
		emitSieveReject(rcptAddr, from, out.Reject, raw, received)
		return false, false
	}
	keepFallback := fileIntoTargets(st, out.FileInto, bytesToStore, received)
	vacSent = runSieveSideEffects(accounts, st, out, scriptName, rcptAddr, from, raw, received)
	keepInbox := out.ImplicitKeep || out.ExplicitKeep || keepFallback
	if !keepInbox {
		discardRespectingHold(st, folder, info.UID, rcptAddr)
		return false, vacSent
	}
	updated, err := updateKeptInboxCopy(st, folder, *info, out, bytesToStore, received)
	if err != nil {
		logPassFailure("sieve.post_update", rcptAddr, nil, err)
		return true, vacSent
	}
	*info = updated
	return true, vacSent
}

func recoverSievePanic(rcptAddr string, handled *bool) {
	if r := recover(); r != nil {
		log.Printf("mta: sieve pre-filing panicked for <%s>, fail-open: %v", rcptAddr, r)
		logPassFailure("sieve.panic", rcptAddr, nil, fmt.Errorf("%v", r))
		*handled = false
	}
}

func recoverSievePostPanic(rcptAddr string) {
	if r := recover(); r != nil {
		log.Printf("mta: sieve post-rules panicked for <%s>, fail-open: %v", rcptAddr, r)
		logPassFailure("sieve.post_panic", rcptAddr, nil, fmt.Errorf("%v", r))
	}
}

func deleteQuietly(st *objectstore.Store, folder int64, uid uint32, owner string) {
	if err := st.DeleteMessage(folder, uid); err != nil {
		logPassFailure("sieve.delete", owner, logging.Fields{"uid": uid}, err)
	}
}

func discardRespectingHold(st *objectstore.Store, folder int64, uid uint32, owner string) {
	if err := st.HoldSafeDeleteUID(folder, uid); err != nil {
		logPassFailure("sieve.discard_hold", owner, logging.Fields{"uid": uid}, err)
	}
}

func updateKeptInboxCopy(st *objectstore.Store, folder int64, info objectstore.MessageInfo, out sieve.Outcome, bytesToStore []byte, received time.Time) (objectstore.MessageInfo, error) {
	flags := info.Flags | sieveFlagsToMask(out.KeepFlags)
	if out.ModifiedRaw != nil {
		updated, err := st.AppendMessage(folder, bytesToStore, received, flags)
		if err != nil {
			return info, err
		}
		deleteQuietly(st, folder, info.UID, "editheader-reappend")
		return updated, nil
	}
	if flags != info.Flags {
		if err := st.SetMessageFlags(folder, info.UID, flags); err != nil {
			return info, err
		}
		info.Flags = flags
	}
	return info, nil
}

func selectStoredBytes(out sieve.Outcome, from string, defaultStored []byte) []byte {
	if out.ModifiedRaw != nil {
		return withReturnPath(out.ModifiedRaw, from)
	}
	return defaultStored
}

func fileIntoTargets(st *objectstore.Store, actions []sieve.FileAction, stored []byte, received time.Time) bool {
	needFallbackKeep := false
	for i := range actions {
		fa := actions[i]
		fid, ok, err := resolveFileIntoTarget(st, fa)
		if err != nil {
			logPassFailure("sieve.fileinto", fa.Mailbox, nil, err)
			if !fa.IsCopy {
				needFallbackKeep = true
			}
			continue
		}
		if !ok {
			if !fa.IsCopy {
				needFallbackKeep = true
			}
			continue
		}
		appended, err := st.AppendMessage(fid, stored, received, sieveFlagsToMask(fa.Flags))
		if err != nil || appended.ID == 0 {
			logPassFailure("sieve.fileinto.append", fa.Mailbox, nil, err)
			if !fa.IsCopy {
				needFallbackKeep = true
			}
		}
	}
	return needFallbackKeep
}

func resolveFileIntoTarget(st *objectstore.Store, fa sieve.FileAction) (int64, bool, error) {
	if fa.SpecialUse != "" {
		if fid, ok := objectstore.SpecialUseFolderID(fa.SpecialUse); ok {
			return fid, true, nil
		}
	}
	if fa.Create {
		fid, err := st.EnsureFolderPath(fa.Mailbox)
		return fid, err == nil, err
	}
	return st.ResolveFolderPath(fa.Mailbox)
}

func sieveFlagsToMask(flags []string) int64 {
	var mask int64
	for i := range flags {
		switch strings.ToLower(strings.TrimSpace(flags[i])) {
		case `\seen`:
			mask |= objectstore.FlagSeen
		case `\answered`:
			mask |= objectstore.FlagAnswered
		case `\flagged`:
			mask |= objectstore.FlagFlagged
		case `\deleted`:
			mask |= objectstore.FlagDeleted
		case `\draft`:
			mask |= objectstore.FlagDraft
		}
	}
	return mask
}

func runSieveSideEffects(accounts directory.Accounts, st *objectstore.Store, out sieve.Outcome, scriptName, rcptAddr, from string, raw []byte, received time.Time) bool {
	msg, perr := mail.ReadMessage(bytes.NewReader(raw))
	if perr != nil || autoReplySuppressed(msg.Header, from, rcptAddr) {
		return false
	}
	runSieveRedirects(out.Redirects, msg, rcptAddr, raw)
	if out.Vacation == nil {
		return false
	}
	return runSieveVacation(accounts, st, out.Vacation, scriptName, msg, rcptAddr, from, received)
}

func runSieveRedirects(redirects []sieve.RedirectAction, msg *mail.Message, owner string, raw []byte) {
	if OnRuleForward == nil || len(redirects) == 0 || msg.Header.Get(forwardMarkerHeader) != "" {
		return
	}
	marked := append([]byte(forwardMarkerHeader+": "+owner+"\r\n"), raw...)
	for i := range redirects {
		r := redirects[i]
		if r.Address == "" {
			continue
		}
		OnRuleForward(owner, []string{r.Address}, marked)
	}
}

func emitSieveReject(owner, envelopeFrom, reason string, raw []byte, received time.Time) {
	if OnRuleSend == nil || envelopeFrom == "" {
		return
	}
	msg, perr := mail.ReadMessage(bytes.NewReader(raw))
	if perr != nil || autoReplySuppressed(msg.Header, envelopeFrom, owner) {
		return
	}
	report, err := BounceWithStatus(domainPart(owner), envelopeFrom, owner, reason, "5.7.1", received)
	if err != nil {
		logPassFailure("sieve.reject", owner, nil, err)
		return
	}
	OnRuleSend(owner, []string{envelopeFrom}, report)
}

func runSieveVacation(accounts directory.Accounts, st *objectstore.Store, v *sieve.VacationAction, scriptName string, msg *mail.Message, rcptAddr, from string, received time.Time) bool {
	to := bareAddress(from)
	if to == "" {
		return false
	}
	replyFrom := rcptAddr
	if strings.TrimSpace(v.From) != "" {
		replyFrom = v.From
	}
	subj := composeAutoReplySubject(v.Subject, msg.Header.Get("Subject"))
	reply, err := buildAutoReply(replyFrom, to, subj, v.Reason, msg.Header.Get("Message-ID"), received)
	if err != nil {
		logPassFailure("sieve.vacation.build", rcptAddr, nil, err)
		return false
	}
	key := "sieve:" + scriptName + ":" + v.HandleKey
	win := time.Duration(v.Days) * 24 * time.Hour
	first, err := st.ClaimAutoReplyWithin(key, to, win, received)
	if err != nil {
		logPassFailure("sieve.vacation.claim", rcptAddr, nil, err)
		return false
	}
	if !first {
		return false
	}
	if OnRuleSend == nil {
		return false
	}
	unresolved, err := Deliver(accounts, replyFrom, []string{to}, reply, received)
	if err != nil {
		logPassFailure("sieve.vacation.deliver", rcptAddr, nil, err)
		return true
	}
	if err := relayAutomated(accounts, replyFrom, unresolved, reply); err != nil {
		logPassFailure("sieve.vacation.relay", rcptAddr, nil, err)
	}
	return true
}

// deliverToInbox executes Inbox filing according to the domain's configured
// sieve_rule_mode (sieve_first, sieve_only, or rules_first) plus OOF/meeting hooks.
func deliverToInbox(accounts directory.Accounts, st *objectstore.Store, from, rcptAddr string, raw, stored []byte, received time.Time, folder int64) error {
	pol := resolveSievePolicy(accounts, rcptAddr)
	if pol.enabled && pol.mode != directory.SieveRuleModeRulesFirst {
		handled, kept, info, vacSent := deliverPreFilingSieve(accounts, st, pol, from, rcptAddr, raw, stored, received, folder)
		if handled {
			if kept {
				applyPostInboxFiling(accounts, st, pol, info, rcptAddr, from, raw, received, vacSent)
			}
			return nil
		}
	}
	return deliverAppendFirst(accounts, st, pol, from, rcptAddr, raw, stored, received, folder)
}

func deliverAppendFirst(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw, stored []byte, received time.Time, folder int64) error {
	info, err := st.AppendMessage(folder, stored, received, 0)
	if err != nil {
		return err
	}
	if !applyConversationAlwaysMove(st, info) && shouldRunInboxRulesAfterAppend(pol) {
		applyInboxRules(accounts, st, info, rcptAddr, from, raw, received)
	}
	stillInInbox, vacSent := runPostRulesSieveIfNeeded(accounts, st, pol, &info, folder, from, rcptAddr, raw, stored, received)
	if !stillInInbox {
		return nil
	}
	applySnoozeThreadAwaken(st, info, received)
	runInboxDecorations(accounts, st, from, rcptAddr, raw, received, info, vacSent)
	return nil
}

func shouldRunInboxRulesAfterAppend(pol sievePolicy) bool {
	return !pol.enabled || pol.mode != directory.SieveRuleModeSieveOnly
}

func runPostRulesSieveIfNeeded(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, info *objectstore.MessageInfo, folder int64, from, rcptAddr string, raw, stored []byte, received time.Time) (bool, bool) {
	if !pol.enabled || pol.mode != directory.SieveRuleModeRulesFirst {
		return true, false
	}
	existing, err := st.MessageByUID(folder, info.UID)
	if err != nil || existing.UID != info.UID {
		return true, false
	}
	return deliverPostRulesSieve(accounts, st, pol, info, folder, from, rcptAddr, raw, stored, received)
}

func applyPostInboxFiling(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, info objectstore.MessageInfo, rcptAddr, from string, raw []byte, received time.Time, vacSent bool) {
	if !applyConversationAlwaysMove(st, info) && pol.mode != directory.SieveRuleModeSieveOnly {
		applyInboxRules(accounts, st, info, rcptAddr, from, raw, received)
	}
	applySnoozeThreadAwaken(st, info, received)
	runInboxDecorations(accounts, st, from, rcptAddr, raw, received, info, vacSent)
}

func applySnoozeThreadAwaken(st *objectstore.Store, info objectstore.MessageInfo, received time.Time) {
	defer func() {
		if r := recover(); r != nil {
			logPassFailure("snooze-awaken", "", logging.Fields{"uid": info.UID}, r)
		}
	}()
	if _, err := st.AwakenSnoozedThread(info, received); err != nil {
		logPassFailure("snooze-awaken", "", logging.Fields{"uid": info.UID}, err)
	}
}

func runInboxDecorations(accounts directory.Accounts, st *objectstore.Store, from, rcptAddr string, raw []byte, received time.Time, info objectstore.MessageInfo, suppressOOF bool) {
	if hasMessageHeader(raw, "X-Hermex-Delegate-Routed") {
		return
	}
	if !autoProcessMeeting(accounts, st, from, rcptAddr, info) && !suppressOOF {
		maybeAutoReply(accounts, st, rcptAddr, from, raw, received)
	}
	autoProcessReply(accounts, st, from, info)
	autoProcessCancel(st, from, info)
	routeMeetingToDelegates(accounts, st, from, rcptAddr, info, raw)
}

func routeMeetingToDelegates(accounts directory.Accounts, st *objectstore.Store, sender, recipient string, info objectstore.MessageInfo, raw []byte) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: delegate meeting routing panicked for uid %d, skipped: %v", info.UID, r)
			logPassFailure("meeting-delegate-route", recipient, logging.Fields{"uid": info.UID}, r)
		}
	}()
	if OnMeetingDelegateRoute == nil {
		return
	}
	if err := OnMeetingDelegateRoute(st, accounts, sender, recipient, info, raw); err != nil {
		logPassFailure("meeting-delegate-route", recipient, logging.Fields{"uid": info.UID}, err)
	}
}

func hasMessageHeader(raw []byte, headerName string) bool {
	head := raw
	if idx := bytes.Index(head, []byte("\r\n\r\n")); idx >= 0 {
		head = head[:idx]
	} else if idx := bytes.Index(head, []byte("\n\n")); idx >= 0 {
		head = head[:idx]
	}
	lines := strings.Split(string(head), "\n")
	for i := range lines {
		trimmed := strings.TrimRight(lines[i], "\r")
		if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
			if strings.EqualFold(strings.TrimSpace(trimmed[:colon]), headerName) {
				return true
			}
		}
	}
	return false
}
