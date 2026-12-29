package mta

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antibec"
	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/logging"
	"hermex/internal/milter"
	"hermex/internal/relay"
	"hermex/internal/smtp"
	"hermex/internal/transportrule"
)

type milterState struct {
	runner *milter.Runner
	quar   becQuarantineStore
	logger *logging.Logger
}

var milterCtx atomic.Pointer[milterState]

// SetMilterState installs the active Milter client runner and optional
// quarantine store used when external Milters return SMFIR_QUARANTINE.
func SetMilterState(rows []directory.MilterFilter, quar becQuarantineStore, logger *logging.Logger) {
	runner := milter.NewRunner(logger)
	runner.SetFilters(rows)
	milterCtx.Store(&milterState{runner: runner, quar: quar, logger: logger})
}

// ClearMilterState disables external Milter evaluation (used in tests).
func ClearMilterState() {
	milterCtx.Store(nil)
}

func (s *session) applySessionMilter(sc *scoring, raw *[]byte, received time.Time) (bool, error) {
	st := milterCtx.Load()
	if st == nil || st.runner == nil {
		return false, nil
	}
	isSub := s.authUser != ""
	if !st.runner.HasFilters(isSub) {
		return false, nil
	}
	rcpts, rcptMeta := s.collectSessionRecipients()
	if len(rcpts) == 0 || len(rcptMeta) == 0 {
		return false, nil
	}
	res := st.runner.RunMessage(isSub, s.buildMilterInput(rcpts, sc.original))
	s.applyMilterMutations(sc, raw, res)
	return s.applyMilterVerdict(st, rcpts, res, received)
}

func (s *session) buildMilterInput(rcpts []string, raw []byte) milter.EvalInput {
	authType := ""
	if s.authUser != "" {
		authType = "PLAIN"
	}
	return milter.EvalInput{
		Hostname:   s.authservID,
		ClientIP:   clientIP(s.remoteAddr),
		ClientPort: clientPort(s.remoteAddr),
		TLSVersion: s.tlsVersion,
		TLSCipher:  s.tlsCipher,
		AuthUser:   s.authUser,
		AuthType:   authType,
		MailFrom:   s.from,
		Recipients: rcpts,
		Raw:        raw,
	}
}

func clientPort(remoteAddr string) uint16 {
	_, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return uint16(port)
}

func (s *session) applyMilterMutations(sc *scoring, raw *[]byte, res milter.EvalResult) {
	if !bytes.Equal(res.Raw, sc.original) {
		*raw = res.Raw
		sc.original = res.Raw
		if sc.scored {
			sc.raw = antispam.Tag(sc.original, sc.verdict)
		} else {
			sc.raw = res.Raw
		}
	}
	if res.ChangeFrom != "" {
		s.from = res.ChangeFrom
	}
	s.applyMilterRecipients(res.AddRecipients, res.DelRecipients)
}

func (s *session) applyMilterRecipients(addList, delList []string) {
	if len(delList) > 0 {
		if s.lmtp {
			s.markLMTPMilterDeleted(delList)
		} else {
			s.removeMilterRecipients(delList)
		}
	}
	if len(addList) > 0 && !s.lmtp {
		s.addMilterRecipients(addList)
	}
}

func (s *session) markLMTPMilterDeleted(delList []string) {
	if s.milterDeleted == nil {
		s.milterDeleted = make(map[string]bool, len(delList))
	}
	for _, raw := range delList {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			s.milterDeleted[low] = true
		}
	}
}

func (s *session) removeMilterRecipients(delList []string) {
	drop := make(map[string]bool, len(delList))
	for _, raw := range delList {
		if low := strings.ToLower(strings.TrimSpace(raw)); low != "" {
			drop[low] = true
		}
	}
	s.targets = filterTargetsByDrop(s.targets, drop)
	s.relayTargets = filterDSNByDrop(s.relayTargets, drop)
	s.forwards = filterForwardsByDrop(s.forwards, drop)
}

func filterTargetsByDrop(in []target, drop map[string]bool) []target {
	out := make([]target, 0, len(in))
	for i := range in {
		if !drop[strings.ToLower(strings.TrimSpace(in[i].addr))] {
			out = append(out, in[i])
		}
	}
	return out
}

func filterDSNByDrop(in []relay.DSNRecipient, drop map[string]bool) []relay.DSNRecipient {
	out := make([]relay.DSNRecipient, 0, len(in))
	for i := range in {
		if !drop[strings.ToLower(strings.TrimSpace(in[i].Addr))] {
			out = append(out, in[i])
		}
	}
	return out
}

func filterForwardsByDrop(groups []forwardGroup, drop map[string]bool) []forwardGroup {
	out := make([]forwardGroup, 0, len(groups))
	for i := range groups {
		kept := filterDSNByDrop(groups[i].rcpts, drop)
		if len(kept) > 0 {
			groups[i].rcpts = kept
			out = append(out, groups[i])
		}
	}
	return out
}

func (s *session) addMilterRecipients(addList []string) {
	for _, raw := range addList {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if t, ok := resolveDeliveryTarget(s.accounts, addr); ok {
			s.targets = append(s.targets, t)
			continue
		}
		if s.spool == nil {
			continue
		}
		rcpt := relay.DSNRecipient{Addr: addr}
		if s.authUser != "" {
			s.relayTargets = append(s.relayTargets, rcpt)
			continue
		}
		dom := domainPart(s.from)
		if dom == "" {
			dom = s.authservID
		}
		s.addForward(dom, rcpt)
	}
}

func (s *session) applyMilterVerdict(st *milterState, rcpts []string, res milter.EvalResult, received time.Time) (bool, error) {
	switch res.Verdict {
	case milter.VerdictReject:
		code := int(res.SMTPCode)
		if code < 500 || code > 599 {
			code = 550
		}
		return true, &smtp.PermError{Code: code, Message: nonEmpty(res.SMTPReply, "5.7.1 message rejected by milter")}
	case milter.VerdictTempfail:
		code := int(res.SMTPCode)
		if code < 400 || code > 499 {
			code = 451
		}
		return true, &smtp.TempError{Code: code, Message: nonEmpty(res.SMTPReply, "4.7.1 message deferred by milter")}
	case milter.VerdictDiscard:
		return true, nil
	}
	if res.Quarantined {
		quarantineMilterMessage(st, s.accounts, s.from, rcpts, res.Raw, res.FilterName, res.QuarantineReason, received)
		return true, nil
	}
	return false, nil
}

func quarantineMilterMessage(st *milterState, accounts directory.Accounts, from string, rcpts []string, raw []byte, filterName, reason string, when time.Time) {
	if st.quar == nil {
		logMilterFail(st.logger, "quarantine_unavailable", filterName, fmt.Errorf("quarantine store not configured"))
		return
	}
	var domID int64
	if dl, ok := accounts.(interface {
		DomainID(string) (int64, bool, error)
	}); ok && len(rcpts) > 0 {
		if id, found, err := dl.DomainID(domainPart(rcpts[0])); err == nil && found {
			domID = id
		}
	}
	retain := directory.AVDefaultRetainDays
	if cfg, err := st.quar.GetAVQuarantineSettings(); err == nil && cfg.RetainDays >= directory.AVMinRetainDays {
		retain = cfg.RetainDays
	}
	id, err := st.quar.QuarantineMessage(directory.QuarantineEntry{
		Direction:    "milter",
		MailFrom:     from,
		Recipients:   rcpts,
		Subject:      subjectOf(raw),
		VirusName:    nonEmpty(reason, "milter quarantine"),
		InfectedFile: filterName,
		DomainID:     domID,
		CreatedAt:    when.Unix(),
		SizeBytes:    int64(len(raw)),
		ExpiresAt:    when.Add(time.Duration(retain) * 24 * time.Hour).Unix(),
	})
	if err != nil {
		logMilterFail(st.logger, "quarantine_record", filterName, err)
		return
	}
	if sErr := st.quar.SaveQuarantinePayload(id, raw, when.Unix()); sErr != nil {
		logMilterFail(st.logger, "quarantine_payload", filterName, sErr)
	}
}

func logMilterFail(logger *logging.Logger, op, filter string, err error) {
	if logger == nil || err == nil {
		return
	}
	logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      "milter.client." + op,
		Fields:    logging.Fields{"filter": filter},
		Err:       err.Error(),
	})
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

// MilterEvalDeps wires optional security checks into MilterEvaluator for
// both production cmd/mta and unit tests.
type MilterEvalDeps struct {
	Scorer      SpamScorer
	AuthServID  string
	AntivirusFn func(raw []byte) (action, reason string)
	DLPFn       func(from string, rcpts []string, raw []byte) (dlp.EvalResult, bool, error)
	AntiBECFn   func(from, rcpt string, raw []byte) (antibec.EvalResult, bool, error)
	TransportFn func(from string, rcpts []string, raw []byte) (transportrule.EvalResult, bool, error)
	Logger      *logging.Logger
}

// MilterEvaluator runs hermEX security policies on behalf of external Postfix or
// Sendmail MTAs without delivering the message.
type MilterEvaluator struct {
	deps MilterEvalDeps
}

// NewMilterEvaluator builds a MilterEvaluator backed by the live MTA hooks.
func NewMilterEvaluator(dir AntiBECDirectory, scorer SpamScorer, hostname string, logger *logging.Logger) *MilterEvaluator {
	return NewMilterEvaluatorWithDeps(MilterEvalDeps{
		Scorer:     scorer,
		AuthServID: hostname,
		AntivirusFn: func(raw []byte) (string, string) {
			return scanRawForMilter(raw)
		},
		DLPFn: CheckDLP,
		AntiBECFn: func(from, rcpt string, raw []byte) (antibec.EvalResult, bool, error) {
			if dir == nil {
				return antibec.EvalResult{}, false, nil
			}
			domID, orgID, found, err := dir.DomainScope(domainPart(rcpt))
			if err != nil || !found {
				return antibec.EvalResult{}, false, err
			}
			res, pol, evalErr := EvaluateAntiBECForDomain(dir, domID, orgID, from, raw)
			if evalErr != nil {
				return antibec.EvalResult{}, false, evalErr
			}
			if res.Action == "" {
				res.Action = pol.VIPAction
			}
			return res, true, nil
		},
		TransportFn: func(from string, rcpts []string, raw []byte) (transportrule.EvalResult, bool, error) {
			return evaluateMessageRules(trCtx.Load(), from, "", rcpts, raw)
		},
		Logger: logger,
	})
}

// NewMilterEvaluatorWithDeps builds a MilterEvaluator with explicit callbacks.
func NewMilterEvaluatorWithDeps(deps MilterEvalDeps) *MilterEvaluator {
	return &MilterEvaluator{deps: deps}
}

func scanRawForMilter(raw []byte) (action, reason string) {
	av := avCtx.Load()
	if av == nil || av.scanner == nil || len(raw) > av.maxScan {
		return "", ""
	}
	res, err := av.scanner.Scan(raw)
	if scanIncomplete(res, err) {
		return milter.VerdictTempfail, "4.7.1 virus scanner temporarily unavailable"
	}
	if !res.Clean && res.VirusName != "" {
		return milter.VerdictReject, "5.7.1 virus detected: " + res.VirusName
	}
	return "", ""
}

type milterEvalStage struct {
	enabled bool
	run     func(milter.ServerRequest, []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict)
}

// EvaluateMilter evaluates every enabled policy stage in order and returns
// SMFIR_* headers, quarantine, reject, tempfail, or accept to the remote MTA.
func (e *MilterEvaluator) EvaluateMilter(pol milter.ServerPolicy, req milter.ServerRequest) milter.ServerVerdict {
	stages := []milterEvalStage{
		{enabled: pol.RunAntivirus, run: func(r milter.ServerRequest, h []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
			stop, v := e.evalAV(r.Raw, h)
			if stop {
				return h, true, v
			}
			aHdr, aStop, aVerdict := evaluateArchiveForMilter(r.MailFrom, r.Recipients, r.Raw)
			h = append(h, aHdr...)
			if aStop {
				aVerdict.AddHeaders = h
				return h, true, aVerdict
			}
			return h, false, milter.ServerVerdict{}
		}},
		{enabled: pol.RunAntispam, run: e.evalAntispam},
		{enabled: pol.RunDLP, run: e.evalDLP},
		{enabled: pol.RunAntiBEC, run: e.evalAntiBEC},
		{enabled: pol.RunTransportRules, run: e.evalTransport},
	}
	var headers []milter.ServerHeader
	for _, st := range stages {
		if !st.enabled {
			continue
		}
		var stop bool
		var v milter.ServerVerdict
		headers, stop, v = st.run(req, headers)
		if stop {
			return v
		}
	}
	return milter.ServerVerdict{Action: milter.VerdictAccept, AddHeaders: headers}
}

func (e *MilterEvaluator) evalAV(raw []byte, headers []milter.ServerHeader) (bool, milter.ServerVerdict) {
	if e.deps.AntivirusFn == nil {
		return false, milter.ServerVerdict{}
	}
	action, reason := e.deps.AntivirusFn(raw)
	switch action {
	case milter.VerdictReject:
		return true, milter.ServerVerdict{Action: milter.VerdictReject, SMTPCode: 554, SMTPReply: reason, AddHeaders: headers}
	case milter.VerdictTempfail:
		return true, milter.ServerVerdict{Action: milter.VerdictTempfail, SMTPCode: 451, SMTPReply: reason, AddHeaders: headers}
	case "quarantine":
		return true, milter.ServerVerdict{Action: milter.VerdictAccept, QuarantineReason: reason, AddHeaders: headers}
	default:
		return false, milter.ServerVerdict{}
	}
}

func (e *MilterEvaluator) evalAntispam(req milter.ServerRequest, headers []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
	if e.deps.Scorer == nil {
		return headers, false, milter.ServerVerdict{}
	}
	fromDom := fromHeaderDomain(req.Raw)
	v := e.deps.Scorer.Score(antispam.Input{
		Raw: req.Raw, ClientIP: req.ClientIP, MailFrom: req.MailFrom, FromDomain: fromDom,
	})
	flag := "No"
	if v.Spam {
		flag = "Yes"
	}
	headers = append(headers,
		milter.ServerHeader{Name: "X-Spam-Flag", Value: flag},
		milter.ServerHeader{Name: "X-Spam-Score", Value: fmt.Sprintf("%d", v.Score)},
		milter.ServerHeader{Name: "X-Spam-Status", Value: fmt.Sprintf("%s, score=%d", flag, v.Score)},
	)
	if e.deps.AuthServID != "" {
		field := antispam.AuthResultsField(e.deps.AuthServID, v, req.MailFrom, fromDom)
		if val := stripHeaderPrefix(field, "Authentication-Results:"); val != "" {
			headers = append(headers, milter.ServerHeader{Name: "Authentication-Results", Value: val})
		}
	}
	if v.DMARCSMTPReject {
		return headers, true, milter.ServerVerdict{
			Action: milter.VerdictReject, SMTPCode: 550, SMTPReply: "5.7.1 message rejected due to DMARC policy", AddHeaders: headers,
		}
	}
	return headers, false, milter.ServerVerdict{}
}

func stripHeaderPrefix(field, prefix string) string {
	trimmed := strings.TrimSpace(field)
	if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return strings.TrimSpace(trimmed[len(prefix):])
	}
	return trimmed
}

func (e *MilterEvaluator) evalDLP(req milter.ServerRequest, headers []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
	if e.deps.DLPFn == nil || len(req.Recipients) == 0 {
		return headers, false, milter.ServerVerdict{}
	}
	res, matched, err := e.deps.DLPFn(req.MailFrom, req.Recipients, req.Raw)
	if err != nil || !matched {
		return headers, false, milter.ServerVerdict{}
	}
	headers = append(headers, milter.ServerHeader{Name: "X-Hermex-DLP-Action", Value: res.Decision})
	primary, hasPrimary := res.PrimaryRule()
	switch res.Decision {
	case directory.DLPActionBlock:
		reason := "5.7.1 blocked by DLP policy"
		if hasPrimary && strings.TrimSpace(primary.Rule.RejectReason) != "" {
			reason = "5.7.1 " + strings.TrimSpace(primary.Rule.RejectReason)
		}
		return headers, true, milter.ServerVerdict{Action: milter.VerdictReject, SMTPCode: 550, SMTPReply: reason, AddHeaders: headers}
	case directory.DLPActionModerate:
		qReason := "dlp policy hold"
		if hasPrimary {
			qReason = "dlp: " + primary.Rule.Name
		}
		return headers, true, milter.ServerVerdict{Action: milter.VerdictAccept, QuarantineReason: qReason, AddHeaders: headers}
	default:
		return headers, false, milter.ServerVerdict{}
	}
}

func (e *MilterEvaluator) evalAntiBEC(req milter.ServerRequest, headers []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
	if e.deps.AntiBECFn == nil {
		return headers, false, milter.ServerVerdict{}
	}
	for _, rcpt := range req.Recipients {
		res, ok, err := e.deps.AntiBECFn(req.MailFrom, rcpt, req.Raw)
		if err != nil || !ok || !res.IsExternal || res.Allowlisted || !res.BECMatched {
			continue
		}
		headers = append(headers, milter.ServerHeader{Name: "X-Hermex-BEC-Alert", Value: res.MatchType})
		if res.Action == directory.AntiBECActionReject {
			return headers, true, milter.ServerVerdict{
				Action: milter.VerdictReject, SMTPCode: 550, SMTPReply: "5.7.1 message rejected by Anti-BEC policy", AddHeaders: headers,
			}
		}
		if res.Action == directory.AntiBECActionQuarantine {
			return headers, true, milter.ServerVerdict{
				Action: milter.VerdictAccept, QuarantineReason: "antibec: " + res.MatchType, AddHeaders: headers,
			}
		}
	}
	return headers, false, milter.ServerVerdict{}
}

func (e *MilterEvaluator) evalTransport(req milter.ServerRequest, headers []milter.ServerHeader) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
	if e.deps.TransportFn == nil || len(req.Recipients) == 0 {
		return headers, false, milter.ServerVerdict{}
	}
	res, active, err := e.deps.TransportFn(req.MailFrom, req.Recipients, req.Raw)
	if err != nil || !active {
		return headers, false, milter.ServerVerdict{}
	}
	if allBlockedResult(res) {
		return headers, true, milter.ServerVerdict{
			Action: milter.VerdictReject, SMTPCode: 550, SMTPReply: "5.7.1 " + res.Blocked[0].Reason, AddHeaders: headers,
		}
	}
	if len(res.Deliveries) == 0 && len(res.Moderated) > 0 {
		return headers, true, milter.ServerVerdict{
			Action: milter.VerdictAccept, QuarantineReason: "transport-rule moderation", AddHeaders: headers,
		}
	}
	if len(res.Deliveries) > 0 {
		for _, hdr := range res.Deliveries[0].AddHeaders {
			headers = append(headers, milter.ServerHeader{Name: hdr.Name, Value: hdr.Value})
		}
	}
	return headers, false, milter.ServerVerdict{}
}
