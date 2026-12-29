package mta

import (
	"crypto/subtle"
	"io"
	"maps"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/observability"
	"hermex/internal/sieve"
	"hermex/internal/smtp"
)

type lmtpRcptEntry struct {
	addr         string
	targetStart  int
	targetEnd    int
	hasModerated bool
	hasForward   bool
	spamTrap     bool
	virtual      bool
	verpBounce   bool
}

// NewLMTPSession creates an RFC 2033 LMTP session bound to local and cluster
// delivery only. Authentication never turns an LMTP connection into an
// external submission relay.
func (b *Backend) NewLMTPSession(remoteAddr string) (smtp.Session, error) {
	sess, err := b.NewSession(remoteAddr)
	if err != nil {
		return nil, err
	}
	s := sess.(*session)
	s.lmtp = true
	if len(b.LMTPSecret) > 0 {
		s.lmtpSecret = append([]byte(nil), b.LMTPSecret...)
	}
	return s, nil
}

func (s *session) authLMTP(username, password string) bool {
	if s.limiter != nil && !s.limiter.Allowed(s.remoteAddr, username) {
		return false
	}
	if s.matchLMTPSecret(username, password) {
		s.recordLMTPAuthLimiter(username, true)
		s.lmtpAuthed = true
		return true
	}
	authn, ok := s.accounts.(directory.Authenticator)
	if !ok {
		return false
	}
	if _, authed := directory.AuthenticateClientContext(authn, username, password, "smtp", s.remoteAddr); !authed {
		s.failLMTPDirectoryAuth(authn, username)
		return false
	}
	if privs, known := authn.Privileges(username); !known || !privs.SMTP {
		return false
	}
	directory.RecordProtocolLogin(authn, directory.LoginEventInput{
		Email: username, Protocol: "lmtp", AuthMethod: "password",
		Outcome: directory.LoginOutcomeSuccess, ClientIP: s.remoteAddr,
	})
	s.recordLMTPAuthLimiter(username, true)
	s.lmtpAuthed = true
	return true
}

func (s *session) failLMTPDirectoryAuth(authn directory.Authenticator, username string) {
	directory.RecordProtocolLogin(authn, directory.LoginEventInput{
		Email: username, Protocol: "lmtp", AuthMethod: "password",
		Outcome: directory.LoginOutcomeFailure, ClientIP: s.remoteAddr,
	})
	s.recordLMTPAuthLimiter(username, false)
	s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "lmtp.auth.fail", User: username, RemoteAddr: s.remoteAddr})
}

func (s *session) recordLMTPAuthLimiter(username string, ok bool) {
	if s.limiter == nil {
		return
	}
	if ok {
		s.limiter.Succeed(s.remoteAddr, username)
		return
	}
	s.limiter.Fail(s.remoteAddr, username)
}

func (s *session) matchLMTPSecret(username, password string) bool {
	if len(s.lmtpSecret) == 0 {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(username), "hermex-lmtp") && !strings.EqualFold(strings.TrimSpace(username), "lmtp") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(password), s.lmtpSecret) == 1
}

func totalForwardRcpts(groups []forwardGroup) int {
	n := 0
	for i := range groups {
		n += len(groups[i].rcpts)
	}
	return n
}

func (s *session) recordLMTPRcpt(to string, tStart, modStart, trapStart, virtStart, verpStart, fwdStart int) {
	s.lmtpEntries = append(s.lmtpEntries, lmtpRcptEntry{
		addr:         to,
		targetStart:  tStart,
		targetEnd:    len(s.targets),
		hasModerated: len(s.moderatedLists) > modStart,
		spamTrap:     len(s.spamTraps) > trapStart,
		virtual:      len(s.inboundVirtual) > virtStart,
		verpBounce:   len(s.verpEnvelopes) > verpStart,
		hasForward:   totalForwardRcpts(s.forwards) > fwdStart,
	})
}

func (s *session) emitAllLMTPEntries(emit func(error), err error) {
	for range s.lmtpEntries {
		emit(err)
	}
}

// DataLMTP executes the full inbound delivery pipeline and emits exactly one
// outcome per accepted RCPT command in original RCPT order (including duplicates).
func (s *session) DataLMTP(r io.Reader, emit func(err error)) {
	raw, err := io.ReadAll(r)
	if err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.MTA, Name: "data.read.fail",
			RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "lmtp": true}, Err: err.Error(),
		})
		s.emitAllLMTPEntries(emit, &smtp.TempError{Message: "4.3.0 could not read the message, please retry later"})
		return
	}
	received := time.Now()
	var endSpan func()
	raw, endSpan = s.initSessionTraceContext(raw)
	defer endSpan()
	sc, avInfo, done := s.prepareLMTPMessage(raw, received, emit)
	if done {
		return
	}
	s.deliverLMTPEntries(raw, sc, avInfo, received, emit)
}

func (s *session) prepareLMTPMessage(raw []byte, received time.Time, emit func(error)) (scoring, sieve.VirusInfo, bool) {
	s.traceStart(raw, received)
	if handled, trapErr := s.handleSpamTrapData(raw, received); handled {
		s.emitAllLMTPEntries(emit, trapErr)
		return scoring{}, sieve.VirusInfo{}, true
	}
	if s.authUser == "" {
		raw = StripUntrustedArchiveHeaders(raw)
	}
	avDec, avInfo := s.avVerdictWithStatus(raw, received)
	if avDec == avTempFail {
		s.emitAllLMTPEntries(emit, &smtp.TempError{Message: "4.7.1 virus scanner temporarily unavailable, retry later"})
		return scoring{}, avInfo, true
	}
	if avDec == avHandled {
		s.emitAllLMTPEntries(emit, nil)
		return scoring{}, avInfo, true
	}
	if handled, archErr := s.applySessionArchivePolicy(&raw, received); handled {
		s.emitAllLMTPEntries(emit, archErr)
		return scoring{}, avInfo, true
	}
	if s.onlyVERPBounces() {
		s.processVERPBounces(raw, received)
		s.emitAllLMTPEntries(emit, nil)
		return scoring{}, avInfo, true
	}
	sc, nextRaw, rejectErr := s.scoreAndStripInbound(raw, received)
	if rejectErr != nil {
		s.emitAllLMTPEntries(emit, rejectErr)
		return sc, avInfo, true
	}
	if handled, gateErr := s.applySessionPolicyGates(&sc, &nextRaw, received); handled {
		s.emitAllLMTPEntries(emit, gateErr)
		return sc, avInfo, true
	}
	return sc, avInfo, false
}

func (s *session) deliverLMTPEntries(raw []byte, sc scoring, avInfo sieve.VirusInfo, received time.Time, emit func(error)) {
	consumed := s.collectConsumedLMTP(sc, raw, received)
	if _, sigErr := applySessionCentralSignatures(s.accounts, "", s.from, &sc, raw, len(s.targets) > 0, false, received); sigErr != nil {
		s.emitAllLMTPEntries(emit, &smtp.PermError{Message: "5.7.1 " + sigErr.Error()})
		return
	}
	modErr := s.holdSessionModeratedLists(sc.original, received)
	fwdErr := s.queueForwards(sc.original, received)

	var succeededTargets []target
	anyVERP := false
	for _, entry := range s.lmtpEntries {
		if entry.verpBounce {
			anyVERP = true
		}
		okTargets, entryErr := s.deliverOneLMTPEntry(entry, consumed, modErr, fwdErr, sc, avInfo, received)
		succeededTargets = append(succeededTargets, okTargets...)
		emit(entryErr)
	}
	if len(succeededTargets) > 0 {
		s.emitTargetSuccessDSNs(succeededTargets, received)
		s.ingestReports(raw, received, sc)
		s.journalSession(sc.original, received)
	}
	if len(succeededTargets) > 0 || anyVERP {
		s.processVERPBounces(raw, received)
	}
}

func (s *session) collectConsumedLMTP(sc scoring, raw []byte, received time.Time) map[string]bool {
	consumed := map[string]bool{}
	if acme := interceptACMEChallenges(s.spool, s.targets, raw, received); len(acme) > 0 {
		maps.Copy(consumed, acme)
	}
	if routed := s.evaluateInboundRoutes(sc, raw, received); len(routed) > 0 {
		maps.Copy(consumed, routed)
	}
	s.enqueueMatrixInboundWebhooks(sc, raw, received)
	return consumed
}

func (s *session) deliverOneLMTPEntry(entry lmtpRcptEntry, consumed map[string]bool, modErr, fwdErr error, sc scoring, avInfo sieve.VirusInfo, received time.Time) ([]target, error) {
	if entry.hasModerated {
		return nil, modErr
	}
	if entry.spamTrap || entry.virtual || entry.verpBounce {
		return nil, nil
	}
	var firstErr error
	var okTargets []target
	for i := entry.targetStart; i < entry.targetEnd; i++ {
		t := s.targets[i]
		if s.skipLMTPTarget(t.addr, consumed) {
			continue
		}
		if err := s.deliverOneLMTPTarget(t, sc, avInfo, received); err != nil {
			firstErr = pickLMTPError(firstErr, err)
			continue
		}
		okTargets = append(okTargets, t)
	}
	if entry.hasForward && fwdErr != nil {
		firstErr = pickLMTPError(firstErr, fwdErr)
	}
	return okTargets, firstErr
}

func (s *session) skipLMTPTarget(addr string, consumed map[string]bool) bool {
	key := strings.ToLower(strings.TrimSpace(addr))
	return consumed[key] || s.milterDeleted[key]
}

func pickLMTPError(cur, next error) error {
	if cur == nil {
		return next
	}
	return cur
}

func (s *session) deliverOneLMTPTarget(t target, sc scoring, avInfo sieve.VirusInfo, received time.Time) error {
	if t.publicFolder != nil {
		return s.deliverSessionPublicFolder(t, sc, received)
	}
	if isMailboxMoveLocked(s.accounts, t.addr) {
		return &smtp.TempError{Message: "4.3.2 mailbox move in progress, please retry later"}
	}
	tRaw, tFolder := s.recipientFiling(t, sc)
	tRaw = markDeliveryHeaders(t, tRaw)
	tRaw, tFolder, becSkip := applyBECOverrideMap(s.becOverrides, t.addr, tRaw, tFolder, s.from)
	if becSkip {
		return nil
	}
	meta := buildSessionDeliveryMeta(s, t, sc, avInfo, tFolder)
	if t.remote {
		return s.deliverRemoteLMTPTarget(t, tRaw, tFolder, meta, received)
	}
	return s.deliverLocalLMTPTarget(t, tRaw, sc.original, tFolder, meta, received)
}

func (s *session) deliverRemoteLMTPTarget(t target, tRaw []byte, tFolder int64, meta deliveryMeta, received time.Time) error {
	tid := s.traceIDs[strings.ToLower(t.addr)]
	err := deliverRemoteTargetLMTPFirstWithContext(s.traceSpan.ctx, s.authservID, t, s.from, tRaw, nil, tFolder, meta, received, tid, s.traceSpan.rootSpanID)
	traceClusterHandoff(s.traceIDs, t.addr, t.homeserver, "lmtp", err, received, "", s.traceSpan.rootSpanID)
	if err != nil {
		observability.RecordMTADelivery("deferred", addrDomain(t.addr))
		s.logDeliveryFailure(t, err)
		return err
	}
	observability.RecordMTADelivery("delivered", addrDomain(t.addr))
	s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "delivery.ok", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "lmtp": true}})
	return nil
}

func (s *session) deliverLocalLMTPTarget(t target, tRaw, origRaw []byte, tFolder int64, meta deliveryMeta, received time.Time) error {
	if err := deliverWithMeta(s.accounts, s.from, t.addr, t.path, tRaw, received, tFolder, meta); err != nil {
		traceLocalDeliveryWithSpan(s.traceIDs, t.addr, tFolder, 0, err, received, s.traceSpan.rootSpanID, s.traceSpan.parentSpanID)
		observability.RecordMTADelivery("deferred", addrDomain(t.addr))
		s.logDeliveryFailure(t, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	traceLocalDeliveryWithSpan(s.traceIDs, t.addr, tFolder, 0, nil, received, s.traceSpan.rootSpanID, s.traceSpan.parentSpanID)
	processInboundAutocrypt(s.accounts, t.addr, t.path, origRaw, received, tFolder == int64(mapi.PrivateFIDJunk), s.logger)
	observability.RecordMTADelivery("delivered", addrDomain(t.addr))
	s.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "delivery.ok", User: t.addr, RemoteAddr: s.remoteAddr, Fields: logging.Fields{"from": s.from, "lmtp": true}})
	return nil
}
