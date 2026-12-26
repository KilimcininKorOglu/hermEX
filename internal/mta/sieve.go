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
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
	"hermex/internal/voting"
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
	mode               string
	cfg                directory.SieveSettings
	plusAddr           bool
	enabled            bool
	hasExplicitMinZero bool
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
		pol.hasExplicitMinZero = s.MinVacationSeconds == 0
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

type globalScriptResolver interface {
	ResolveSieveGlobalScript(domain, name string) (directory.SieveGlobalScript, bool, error)
}

type serverMetadataReader interface {
	GetIMAPServerMetadata(entry string) (string, bool, error)
}

type deliveryMeta struct {
	spam          sieve.SpamInfo
	virus         sieve.VirusInfo
	env           map[string]string
	targetFolder  string
	skipSafetyNet bool
}

func buildSessionDeliveryMeta(s *session, t target, sc scoring, avInfo sieve.VirusInfo, folder int64) deliveryMeta {
	thresh := 8
	if sc.scored && s.thresholds != nil {
		if ov, ok, err := s.thresholds.SpamThresholdForMaildir(t.path); err == nil && ok && ov > 0 {
			thresh = ov
		}
	}
	return deliveryMeta{
		spam: sieve.SpamInfo{
			Tested:    sc.scored,
			Score:     sc.verdict.Score,
			Threshold: thresh,
			Spam:      folder == int64(mapi.PrivateFIDJunk) || sc.verdict.Spam,
		},
		virus: avInfo,
		env: map[string]string{
			"domain":    domainPart(t.addr),
			"host":      s.authservID,
			"remote-ip": remoteIPString(s.remoteAddr),
			"location":  "MDA",
			"phase":     "during",
		},
		targetFolder: t.targetFolder,
	}
}

type combinedScriptLookup struct {
	st     *objectstore.Store
	global globalScriptResolver
	domain string
}

func (l combinedScriptLookup) GetScript(isGlobal bool, name string) (string, bool, error) {
	if isGlobal {
		if l.global == nil {
			return "", false, nil
		}
		rec, ok, err := l.global.ResolveSieveGlobalScript(l.domain, name)
		return rec.Script, ok, err
	}
	rec, err := l.st.GetSieveScript(name)
	if err == objectstore.ErrNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return rec.Script, true, nil
}

type storeDuplicateLookup struct {
	st *objectstore.Store
}

func (l storeDuplicateLookup) IsDuplicate(handle, uniqueID string, now time.Time) (bool, error) {
	return l.st.IsSieveDuplicate(handle, uniqueID, now)
}

type storeMetadataLookup struct {
	st     *objectstore.Store
	server serverMetadataReader
}

func (l storeMetadataLookup) GetMailboxMetadata(mailbox, entry string) (string, bool, error) {
	fid, ok, err := l.st.ResolveFolderPath(mailbox)
	if err != nil || !ok {
		return "", false, err
	}
	return l.st.GetIMAPMetadata(fid, entry)
}

func (l storeMetadataLookup) GetServerMetadata(entry string) (string, bool, error) {
	if l.server == nil {
		return "", false, nil
	}
	return l.server.GetIMAPServerMetadata(entry)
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

func loadAndEvalSieveWithMeta(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw []byte, received time.Time, meta deliveryMeta) (sieve.Outcome, string, bool) {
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
	in := buildSieveInput(accounts, st, pol, from, rcptAddr, raw, received, meta)
	out := sieve.Evaluate(sc, in)
	if out.RuntimeErr != nil {
		logPassFailure("sieve.eval", rcptAddr, logging.Fields{"script": rec.Name}, out.RuntimeErr)
		return sieve.Outcome{}, "", false
	}
	commitSieveDuplicates(st, rcptAddr, out.DuplicateRecords, received)
	return out, rec.Name, true
}

func buildSieveInput(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw []byte, received time.Time, meta deliveryMeta) sieve.Input {
	globalRes, srvMeta := resolveSieveDirs(accounts)
	return sieve.Input{
		Raw:          raw,
		EnvelopeFrom: bareAddress(from),
		EnvelopeTo:   bareAddress(rcptAddr),
		OwnerAddrs:   ownerAddresses(accounts, rcptAddr),
		Now:          received,
		Zone:         directory.UserZone(accounts, rcptAddr),
		Mailboxes:    storeMailboxLookup{st: st},
		MailboxIDs:   NewSieveMailboxIDLookup(st),
		ExtLists:     NewSieveExtListLookup(st, accounts, rcptAddr, domainPart(rcptAddr)),
		Scripts:      combinedScriptLookup{st: st, global: globalRes, domain: domainPart(rcptAddr)},
		Duplicates:   storeDuplicateLookup{st: st},
		Metadata:     storeMetadataLookup{st: st, server: srvMeta},
		Spam:         meta.spam,
		Virus:        meta.virus,
		Env:          meta.env,
		Options: sieve.Options{
			MaxActions:            pol.cfg.MaxActions,
			MaxRedirects:          pol.cfg.MaxRedirects,
			PlusAddressing:        pol.plusAddr,
			MinVacationSeconds:    pol.cfg.MinVacationSeconds,
			MaxVacationSeconds:    pol.cfg.MaxVacationSeconds,
			AllowZeroVacationSec:  pol.hasExplicitMinZero,
			MaxENotifyActions:     pol.cfg.ENotifyMaxPerMessage,
			ENotifyWebhookEnabled: pol.cfg.ENotifyWebhookEnabled,
		},
	}
}

func resolveSieveDirs(accounts directory.Accounts) (globalScriptResolver, serverMetadataReader) {
	dir := activeSieveDir(accounts)
	var globalRes globalScriptResolver
	if gr, ok := dir.(globalScriptResolver); ok {
		globalRes = gr
	} else if gr, ok := accounts.(globalScriptResolver); ok {
		globalRes = gr
	}
	var srvMeta serverMetadataReader
	if sr, ok := dir.(serverMetadataReader); ok {
		srvMeta = sr
	} else if sr, ok := accounts.(serverMetadataReader); ok {
		srvMeta = sr
	}
	return globalRes, srvMeta
}

func commitSieveDuplicates(st *objectstore.Store, rcptAddr string, recs []sieve.DuplicateRecord, now time.Time) {
	if len(recs) == 0 {
		return
	}
	objRecs := make([]objectstore.SieveDuplicateRecord, len(recs))
	for i, r := range recs {
		objRecs[i] = objectstore.SieveDuplicateRecord{
			Handle:       r.Handle,
			UniqueID:     r.UniqueID,
			ExpiresAt:    r.ExpiresAt,
			RefreshOnHit: r.RefreshOnHit,
		}
	}
	if err := st.RecordSieveDuplicates(objRecs, now); err != nil {
		logPassFailure("sieve.duplicates", rcptAddr, nil, err)
	}
}

func deliverPreFilingSieveWithMeta(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw, stored []byte, received time.Time, targetFID int64, meta deliveryMeta) (handled, kept bool, info objectstore.MessageInfo, vacSent bool) {
	defer recoverSievePanic(rcptAddr, &handled)
	out, scriptName, ok := loadAndEvalSieveWithMeta(accounts, st, pol, from, rcptAddr, raw, received, meta)
	if !ok {
		return false, false, objectstore.MessageInfo{}, false
	}
	handled = true
	suppressAutoReply := targetFID != int64(mapi.PrivateFIDInbox) || meta.spam.Spam
	bytesToStore := selectStoredBytes(out, from, stored)
	if out.Reject != "" {
		preserveRejectedPreFiling(st, targetFID, rcptAddr, from, out.Reject, raw, bytesToStore, received, suppressAutoReply)
		return true, false, objectstore.MessageInfo{}, false
	}
	keepFallback := fileIntoTargets(st, out.FileInto, bytesToStore, received)
	vacSent = runSieveSideEffectsWithGuard(accounts, st, pol, out, scriptName, rcptAddr, from, raw, received, suppressAutoReply)
	if out.ImplicitKeep || out.ExplicitKeep || keepFallback {
		var err error
		info, err = st.AppendMessage(targetFID, bytesToStore, received, sieveFlagsToMask(out.KeepFlags))
		if err != nil {
			logPassFailure("sieve.keep", rcptAddr, nil, err)
			return false, false, objectstore.MessageInfo{}, false
		}
		return true, true, info, vacSent
	}
	if len(out.FileInto) == 0 {
		preserveDiscardedPreFiling(st, targetFID, rcptAddr, bytesToStore, received)
	}
	return handled, false, info, vacSent
}

func preserveRejectedPreFiling(st *objectstore.Store, targetFID int64, rcptAddr, from, reason string, raw, bytesToStore []byte, received time.Time, suppressAutoReply bool) {
	if pErr := st.PreservePreFilingDiscard(targetFID, bytesToStore, received); pErr != nil {
		logPassFailure("sieve.preserve_reject", rcptAddr, nil, pErr)
	}
	if !suppressAutoReply {
		emitSieveReject(rcptAddr, from, reason, raw, received)
	}
}

func preserveDiscardedPreFiling(st *objectstore.Store, targetFID int64, rcptAddr string, bytesToStore []byte, received time.Time) {
	if pErr := st.PreservePreFilingDiscard(targetFID, bytesToStore, received); pErr != nil {
		logPassFailure("sieve.preserve_discard", rcptAddr, nil, pErr)
	}
}

func deliverPostRulesSieveWithMeta(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, info *objectstore.MessageInfo, folder int64, from, rcptAddr string, raw, stored []byte, received time.Time, meta deliveryMeta) (stillInInbox, vacSent bool) {
	stillInInbox = true
	defer recoverSievePostPanic(rcptAddr)
	out, scriptName, ok := loadAndEvalSieveWithMeta(accounts, st, pol, from, rcptAddr, raw, received, meta)
	if !ok {
		return true, false
	}
	suppressAutoReply := folder != int64(mapi.PrivateFIDInbox) || meta.spam.Spam
	bytesToStore := selectStoredBytes(out, from, stored)
	if out.Reject != "" {
		discardRespectingHold(st, folder, info.UID, rcptAddr)
		if !suppressAutoReply {
			emitSieveReject(rcptAddr, from, out.Reject, raw, received)
		}
		return false, false
	}
	keepFallback := fileIntoTargets(st, out.FileInto, bytesToStore, received)
	vacSent = runSieveSideEffectsWithGuard(accounts, st, pol, out, scriptName, rcptAddr, from, raw, received, suppressAutoReply)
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

func runSieveSideEffectsWithGuard(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, out sieve.Outcome, scriptName, rcptAddr, from string, raw []byte, received time.Time, suppressVacation bool) bool {
	msg, perr := mail.ReadMessage(bytes.NewReader(raw))
	if perr != nil || autoReplySuppressed(msg.Header, from, rcptAddr) {
		return false
	}
	runSieveRedirects(out.Redirects, msg, rcptAddr, raw)
	DispatchSieveNotifications(accounts, st, out.Notifications, msg, rcptAddr, received, pol.cfg.ENotifyWebhookEnabled, pol.cfg.ENotifyWebhookAllowInternal)
	if suppressVacation || out.Vacation == nil {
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
	if to == "" || OnRuleSend == nil {
		return false
	}
	replyFrom := vacationReplyFrom(rcptAddr, v.From)
	subj := composeAutoReplySubject(v.Subject, msg.Header.Get("Subject"))
	reply, err := buildAutoReply(replyFrom, to, subj, v.Reason, msg.Header.Get("Message-ID"), received)
	if err != nil {
		logPassFailure("sieve.vacation.build", rcptAddr, nil, err)
		return false
	}
	if !claimSieveVacationWindow(st, v, scriptName, rcptAddr, to, received) {
		return false
	}
	FileSieveFCC(st, v.FCC, reply, received, rcptAddr)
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

func vacationReplyFrom(rcptAddr, override string) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	return rcptAddr
}

func claimSieveVacationWindow(st *objectstore.Store, v *sieve.VacationAction, scriptName, rcptAddr, to string, received time.Time) bool {
	if v.HasSeconds && v.Seconds == 0 {
		return true
	}
	win := time.Duration(v.Days) * 24 * time.Hour
	if v.HasSeconds {
		win = time.Duration(v.Seconds) * time.Second
	}
	key := "sieve:" + scriptName + ":" + v.HandleKey
	first, err := st.ClaimAutoReplyWithin(key, to, win, received)
	if err != nil {
		logPassFailure("sieve.vacation.claim", rcptAddr, nil, err)
		return false
	}
	return first
}

func deliverNonInbox(accounts directory.Accounts, st *objectstore.Store, from, rcptAddr string, raw, stored []byte, received time.Time, folder int64, meta deliveryMeta) error {
	if folder == int64(mapi.PrivateFIDJunk) {
		pol := resolveSievePolicy(accounts, rcptAddr)
		if pol.enabled && pol.mode != directory.SieveRuleModeRulesFirst {
			handled, _, _, _ := deliverPreFilingSieveWithMeta(accounts, st, pol, from, rcptAddr, raw, stored, received, folder, meta)
			if handled {
				return nil
			}
		}
	}
	info, err := st.AppendMessage(folder, stored, received, 0)
	if err != nil {
		return err
	}
	if info.ID == 0 {
		return nil
	}
	return nil
}

// deliverToInboxWithMeta executes Inbox filing according to the domain's configured
// sieve_rule_mode (sieve_first, sieve_only, or rules_first) plus OOF/meeting hooks.
func deliverToInboxWithMeta(accounts directory.Accounts, st *objectstore.Store, from, rcptAddr string, raw, stored []byte, received time.Time, folder int64, meta deliveryMeta) error {
	pol := resolveSievePolicy(accounts, rcptAddr)
	if pol.enabled && pol.mode != directory.SieveRuleModeRulesFirst {
		handled, kept, info, vacSent := deliverPreFilingSieveWithMeta(accounts, st, pol, from, rcptAddr, raw, stored, received, folder, meta)
		if handled {
			if kept {
				applyPostInboxFiling(accounts, st, pol, info, rcptAddr, from, raw, received, vacSent)
			}
			return nil
		}
	}
	return deliverAppendFirstWithMeta(accounts, st, pol, from, rcptAddr, raw, stored, received, folder, meta)
}

func deliverAppendFirstWithMeta(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, from, rcptAddr string, raw, stored []byte, received time.Time, folder int64, meta deliveryMeta) error {
	info, err := st.AppendMessage(folder, stored, received, 0)
	if err != nil {
		return err
	}
	if !applyConversationAlwaysMove(st, info) && shouldRunInboxRulesAfterAppend(pol) {
		applyInboxRules(accounts, st, info, rcptAddr, from, raw, received)
	}
	stillInInbox, vacSent := runPostRulesSieveIfNeeded(accounts, st, pol, &info, folder, from, rcptAddr, raw, stored, received, meta)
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

func runPostRulesSieveIfNeeded(accounts directory.Accounts, st *objectstore.Store, pol sievePolicy, info *objectstore.MessageInfo, folder int64, from, rcptAddr string, raw, stored []byte, received time.Time, meta deliveryMeta) (bool, bool) {
	if !pol.enabled || pol.mode != directory.SieveRuleModeRulesFirst {
		return true, false
	}
	existing, err := st.MessageByUID(folder, info.UID)
	if err != nil || existing.UID != info.UID {
		return true, false
	}
	return deliverPostRulesSieveWithMeta(accounts, st, pol, info, folder, from, rcptAddr, raw, stored, received, meta)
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
	autoProcessVotingResponse(accounts, st, from, rcptAddr, raw, received, info)
	routeMeetingToDelegates(accounts, st, from, rcptAddr, info, raw)
}

func autoProcessVotingResponse(accounts directory.Accounts, st *objectstore.Store, sender, recipient string, raw []byte, received time.Time, info objectstore.MessageInfo) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: voting-response pass panicked for uid %d, skipped: %v", info.UID, r)
			logPassFailure("voting-response", recipient, logging.Fields{"uid": info.UID}, r)
		}
	}()
	if handled, err := voting.ProcessInboundResponse(st, accounts, sender, recipient, raw, info.ID, received); err != nil {
		logPassFailure("voting-response", recipient, logging.Fields{"uid": info.UID, "handled": handled}, err)
	}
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
