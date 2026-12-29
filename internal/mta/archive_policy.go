package mta

import (
	"bytes"
	"errors"
	"fmt"
	stdmime "mime"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/milter"
	"hermex/internal/observability"
	"hermex/internal/quarantine"
	"hermex/internal/sieve"
	"hermex/internal/smtp"
)

// ArchiveWarningHeaderName is stamped on messages matching a warn-mode archive policy.
const ArchiveWarningHeaderName = "X-HermEX-Archive-Warning"

// ArchiveBlockedError is returned when archive policy rejects or quarantines a submission.
type ArchiveBlockedError struct {
	Signature string
	Filename  string
	Reason    string
	Action    string
}

func (e *ArchiveBlockedError) Error() string {
	if e.Reason != "" {
		return "5.7.1 " + e.Reason
	}
	return fmt.Sprintf("5.7.1 blocked by archive policy (%s)", e.Signature)
}

// TerminalDelivery reports true so send-later drops archive-blocked mail.
func (*ArchiveBlockedError) TerminalDelivery() bool { return true }

// Is matches ErrArchiveBlocked so callers can use errors.Is.
func (*ArchiveBlockedError) Is(target error) bool {
	return target == ErrArchiveBlocked
}

// ErrArchiveBlocked is a sentinel matching *ArchiveBlockedError.
var ErrArchiveBlocked error = &ArchiveBlockedError{Reason: "blocked by archive policy"}

type archivePolicyDirectory interface {
	EffectiveDomainArchivePolicy(domain string) (directory.ArchivePolicySettings, int64, error)
	QuarantineMessage(directory.QuarantineEntry) (int64, error)
	DomainOrgAdminEmails(domainID int64) ([]string, error)
}

type archivePolicyConfig struct {
	dir      archivePolicyDirectory
	quarPath func(int64) string
	hostname string
	logger   *logging.Logger
}

var archivePolicyCtx atomic.Pointer[archivePolicyConfig]

// EnableArchivePolicy installs the ClamAV-independent archive policy engine
// across SMTP, LMTP, submission, fetchmail, milter, and stored-content paths.
func EnableArchivePolicy(dir archivePolicyDirectory, quarPath func(int64) string, hostname string, logger *logging.Logger) {
	if dir == nil {
		archivePolicyCtx.Store(nil)
		return
	}
	archivePolicyCtx.Store(&archivePolicyConfig{
		dir:      dir,
		quarPath: quarPath,
		hostname: strings.ToLower(strings.TrimSpace(hostname)),
		logger:   logger,
	})
}

func toAVArchivePolicy(s directory.ArchivePolicySettings) antivirus.ArchivePolicy {
	return antivirus.ArchivePolicy{
		Enabled:               s.Enabled,
		EncryptedAction:       s.EncryptedAction,
		BombAction:            s.BombAction,
		MaxRatio:              s.MaxRatio,
		MaxUncompressedBytes:  s.MaxUncompressedBytes,
		MaxEntries:            s.MaxEntries,
		MaxDepth:              s.MaxDepth,
		ExemptOfficeEncrypted: s.ExemptOfficeEncrypted,
	}
}

func (c *archivePolicyConfig) resolvePolicy(mode avMode, from string, recipients []string) (directory.ArchivePolicySettings, int64, string, bool) {
	direction := "inbound"
	if mode == avStored {
		direction = "stored"
	}
	domain := firstDomain(recipients)
	if mode == avSubmission && strings.TrimSpace(from) != "" {
		direction = "outbound"
		domain = domainOf(from)
	}
	pol, domID, err := c.dir.EffectiveDomainArchivePolicy(domain)
	if err != nil {
		logging.SettingsReadFailed(c.logger, "mta", "archive_policy", "archive policy evaluation skipped", err)
		return directory.ArchivePolicySettings{}, 0, direction, false
	}
	return pol, domID, direction, pol.Enabled
}

func firstDomain(addrs []string) string {
	for i := range addrs {
		if d := domainOf(addrs[i]); d != "" {
			return d
		}
	}
	return ""
}

// EvaluateArchivePolicy inspects raw according to the caller's effective global
// or per-domain archive policy without depending on ClamAV availability.
func EvaluateArchivePolicy(accounts directory.Accounts, mode avMode, from string, recipients []string, raw []byte, label string, when time.Time) (avDecision, []byte, error) {
	cfg := archivePolicyCtx.Load()
	if cfg == nil || len(raw) == 0 {
		return avProceed, raw, nil
	}
	pol, domID, direction, active := cfg.resolvePolicy(mode, from, recipients)
	if !active {
		return avProceed, raw, nil
	}
	avPol := toAVArchivePolicy(pol)
	res := antivirus.InspectMessageArchives(raw, avPol)
	if res.Action == antivirus.ArchiveActionAllow || len(res.Findings) == 0 {
		return avProceed, raw, nil
	}
	primary, ok := res.PrimaryFinding(avPol)
	if !ok {
		return avProceed, raw, nil
	}
	return cfg.enforceFinding(accounts, mode, domID, direction, from, recipients, raw, label, res, primary, when)
}

func (c *archivePolicyConfig) enforceFinding(accounts directory.Accounts, mode avMode, domID int64, direction, from string, recipients []string, raw []byte, label string, res antivirus.ArchiveResult, primary antivirus.ArchiveFinding, when time.Time) (avDecision, []byte, error) {
	switch res.Action {
	case antivirus.ArchiveActionWarn:
		c.emit(logging.LevelWarn, "archive.warn", from, logging.Fields{"signature": primary.Signature, "file": primary.Filename, "direction": direction})
		return avProceed, applyArchiveWarningHeaders(raw, res.Findings), nil
	case antivirus.ArchiveActionReject:
		observability.RecordAVScan("infected")
		c.emit(logging.LevelWarn, "archive.reject", from, logging.Fields{"signature": primary.Signature, "file": primary.Filename, "direction": direction})
		return avHandled, raw, buildArchiveBlockedError(primary, antivirus.ArchiveActionReject)
	case antivirus.ArchiveActionQuarantine:
		return c.quarantineFinding(accounts, mode, domID, direction, from, recipients, raw, label, primary, when)
	default:
		return avProceed, raw, nil
	}
}

func (c *archivePolicyConfig) quarantineFinding(accounts directory.Accounts, mode avMode, domID int64, direction, from string, recipients []string, raw []byte, label string, primary antivirus.ArchiveFinding, when time.Time) (avDecision, []byte, error) {
	entry := c.buildArchiveQuarantineEntry(domID, direction, from, recipients, raw, label, primary, when)
	id, err := c.dir.QuarantineMessage(entry)
	if err != nil {
		observability.RecordAVScan("error")
		c.emit(logging.LevelError, "archive.quarantine.fail", from, logging.Fields{"signature": primary.Signature, "err": err.Error()})
		if mode == avInboundSMTP {
			return avTempFail, raw, nil
		}
		return avHandled, raw, buildArchiveBlockedError(primary, antivirus.ArchiveActionQuarantine)
	}
	c.persistAndNotify(accounts, id, entry, raw, when)
	observability.RecordAVScan("infected")
	c.emit(logging.LevelWarn, "archive.quarantined", from, logging.Fields{"id": id, "signature": primary.Signature, "file": primary.Filename, "direction": direction})
	if mode == avSubmission {
		return avHandled, raw, buildArchiveBlockedError(primary, antivirus.ArchiveActionQuarantine)
	}
	return avHandled, raw, nil
}

func (c *archivePolicyConfig) buildArchiveQuarantineEntry(domID int64, direction, from string, recipients []string, raw []byte, label string, primary antivirus.ArchiveFinding, when time.Time) directory.QuarantineEntry {
	subject := subjectOf(raw)
	file := quarantine.SanitizeZipEntryName(primary.Filename)
	if label != "" {
		subject = label
		if primary.Filename == "" {
			file = quarantine.SanitizeZipEntryName(label)
		}
	}
	return directory.QuarantineEntry{
		Direction:    direction,
		MailFrom:     from,
		Recipients:   recipients,
		Subject:      subject,
		VirusName:    primary.Signature,
		InfectedFile: file,
		DomainID:     domID,
		CreatedAt:    when.Unix(),
		SizeBytes:    int64(len(raw)),
		ExpiresAt:    when.Add(time.Duration(c.retainDays()) * 24 * time.Hour).Unix(),
	}
}

func (c *archivePolicyConfig) retainDays() int {
	ss, ok := c.dir.(avSettingsStore)
	if !ok {
		return directory.AVDefaultRetainDays
	}
	cfg, err := ss.GetAVQuarantineSettings()
	if err != nil || cfg.RetainDays < directory.AVMinRetainDays {
		return directory.AVDefaultRetainDays
	}
	return cfg.RetainDays
}

func (c *archivePolicyConfig) persistAndNotify(accounts directory.Accounts, id int64, entry directory.QuarantineEntry, raw []byte, when time.Time) {
	if ps, ok := c.dir.(avPayloadStore); ok {
		if wErr := ps.SaveQuarantinePayload(id, raw, when.Unix()); wErr != nil {
			c.emit(logging.LevelError, "archive.quarantine.payload.fail", entry.MailFrom, logging.Fields{"id": id, "err": wErr.Error()})
		}
	} else if c.quarPath != nil {
		if wErr := writeQuarantineEml(c.quarPath(id), raw); wErr != nil {
			c.emit(logging.LevelError, "archive.quarantine.eml.fail", entry.MailFrom, logging.Fields{"id": id, "err": wErr.Error()})
		}
	}
	admins, aErr := c.dir.DomainOrgAdminEmails(entry.DomainID)
	if aErr != nil {
		c.emit(logging.LevelError, "archive.admins.fail", entry.MailFrom, logging.Fields{"id": id, "err": aErr.Error()})
	}
	affected := entry.Recipients
	if entry.Direction == "outbound" {
		affected = []string{entry.MailFrom}
	}
	notifyQuarantine(accounts, directory.QuarantineRecord{ID: id, QuarantineEntry: entry, Status: directory.AVStatusHeld}, affected, admins, c.hostname, when,
		func(rcpt string, unresolved []string, err error) {
			f := logging.Fields{"id": id, "rcpt": rcpt}
			if err != nil {
				f["err"] = err.Error()
			}
			if len(unresolved) > 0 {
				f["unresolved"] = strings.Join(unresolved, ",")
			}
			c.emit(logging.LevelError, "archive.notify.fail", entry.MailFrom, f)
		})
}

func (c *archivePolicyConfig) emit(level logging.Level, name, from string, f logging.Fields) {
	if c.logger == nil {
		return
	}
	if f == nil {
		f = logging.Fields{}
	}
	f["from"] = from
	c.logger.Emit(logging.Event{Level: level, Subsystem: logging.MTA, Name: name, Fields: f})
}

func (s *session) scanSessionAVAndArchive(raw *[]byte, received time.Time) (sieve.VirusInfo, bool, error) {
	avDec, avInfo := s.avVerdictWithStatus(*raw, received)
	switch avDec {
	case avTempFail:
		return avInfo, true, &smtp.TempError{Message: "4.7.1 virus scanner temporarily unavailable, retry later"}
	case avHandled:
		return avInfo, true, nil
	}
	handled, archErr := s.applySessionArchivePolicy(raw, received)
	return avInfo, handled, archErr
}

func checkSubmissionAVAndArchive(accounts directory.Accounts, from string, recipients []string, raw []byte, extConsumed int, received time.Time, traceIDs map[string]string) ([]byte, error) {
	if avDec, virusInfo := scanMessageLabelledWithTrace(accounts, avSubmission, from, recipients, raw, received, "", traceIDs); avDec == avHandled && virusInfo.Tested {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return raw, ErrVirusBlocked
	}
	return checkSubmissionArchivePolicy(accounts, from, recipients, raw, extConsumed, received)
}

func checkSubmissionArchivePolicy(accounts directory.Accounts, from string, recipients []string, raw []byte, extConsumed int, received time.Time) ([]byte, error) {
	archDec, archRaw, archErr := EvaluateArchivePolicy(accounts, avSubmission, from, recipients, raw, "", received)
	if archErr != nil {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return raw, archErr
	}
	if archDec == avHandled {
		refundOrgDailySend(accounts, from, extConsumed, received)
		return raw, ErrArchiveBlocked
	}
	return archRaw, nil
}

func (s *session) applySessionArchivePolicy(raw *[]byte, received time.Time) (bool, error) {
	mode := avSubmission
	if s.authUser == "" {
		mode = avInboundSMTP
	}
	external := relayAddrs(s.relayTargets)
	external = append(external, s.inboundVirtual...)
	for _, g := range s.forwards {
		external = append(external, relayAddrs(g.rcpts)...)
	}
	dec, nextRaw, err := EvaluateArchivePolicy(s.accounts, mode, s.from, avRecipients(s.targets, external), *raw, "", received)
	if err != nil {
		if blk, ok := isArchiveBlockedErr(err); ok {
			return true, &smtp.PermError{Code: 550, Message: blk.Error()}
		}
		return true, &smtp.PermError{Code: 550, Message: err.Error()}
	}
	switch dec {
	case avTempFail:
		return true, &smtp.TempError{Message: "4.7.1 archive policy quarantine temporarily unavailable, retry later"}
	case avHandled:
		return true, nil
	default:
		*raw = nextRaw
		return false, nil
	}
}

func buildArchiveBlockedError(f antivirus.ArchiveFinding, action string) *ArchiveBlockedError {
	reason := fmt.Sprintf("archive policy violation (%s): %s", f.Signature, f.Detail)
	return &ArchiveBlockedError{Signature: f.Signature, Filename: f.Filename, Reason: reason, Action: action}
}

func isArchiveBlockedErr(err error) (*ArchiveBlockedError, bool) {
	return errors.AsType[*ArchiveBlockedError](err)
}

func applyArchiveWarningHeaders(raw []byte, findings []antivirus.ArchiveFinding) []byte {
	if len(findings) == 0 {
		return raw
	}
	eol := "\r\n"
	if !bytes.Contains(raw, []byte("\r\n")) {
		eol = "\n"
	}
	var prefix []byte
	for i := range findings {
		val := oneLine(findings[i].Signature + " (" + findings[i].Filename + "): " + findings[i].Detail)
		if val == "" {
			continue
		}
		prefix = append(prefix, ArchiveWarningHeaderName+": "+encodeArchiveHeaderWord(val)+eol...)
	}
	if len(prefix) == 0 {
		return raw
	}
	out := make([]byte, 0, len(prefix)+len(raw))
	out = append(out, prefix...)
	return append(out, raw...)
}

func encodeArchiveHeaderWord(v string) string {
	for i := range len(v) {
		if v[i] >= 0x80 {
			return stdmime.QEncoding.Encode("utf-8", v)
		}
	}
	return v
}

// StripUntrustedArchiveHeaders drops forged X-HermEX-Archive-Warning headers on
// unauthenticated inbound intake.
func StripUntrustedArchiveHeaders(raw []byte) []byte {
	const prefix = "x-hermex-archive-warning:"
	var out []byte
	copied := false
	i := 0
	for i < len(raw) {
		next := bytes.IndexByte(raw[i:], '\n')
		if next < 0 {
			next = len(raw)
		} else {
			next += i + 1
		}
		line := raw[i:next]
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if !copied {
				return raw
			}
			return append(out, raw[i:]...)
		}
		if len(trimmed) >= len(prefix) && strings.HasPrefix(strings.ToLower(string(trimmed[:len(prefix)])), prefix) {
			if !copied {
				out = append([]byte(nil), raw[:i]...)
				copied = true
			}
			i = skipFoldedArchiveHeader(raw, next)
			continue
		}
		if copied {
			out = append(out, line...)
		}
		i = next
	}
	if !copied {
		return raw
	}
	return out
}

func skipFoldedArchiveHeader(raw []byte, pos int) int {
	for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t') {
		next := bytes.IndexByte(raw[pos:], '\n')
		if next < 0 {
			return len(raw)
		}
		pos += next + 1
	}
	return pos
}

func evaluateArchiveForMilter(from string, recipients []string, raw []byte) (headers []milter.ServerHeader, stop bool, verdict milter.ServerVerdict) {
	cfg := archivePolicyCtx.Load()
	if cfg == nil || len(raw) == 0 {
		return nil, false, milter.ServerVerdict{}
	}
	pol, _, _, active := cfg.resolvePolicy(avInboundSMTP, from, recipients)
	if !active {
		return nil, false, milter.ServerVerdict{}
	}
	avPol := toAVArchivePolicy(pol)
	res := antivirus.InspectMessageArchives(raw, avPol)
	primary, ok := res.PrimaryFinding(avPol)
	if res.Action == antivirus.ArchiveActionAllow || !ok {
		return nil, false, milter.ServerVerdict{}
	}
	return buildMilterArchiveVerdict(res, primary)
}

func buildMilterArchiveVerdict(res antivirus.ArchiveResult, primary antivirus.ArchiveFinding) ([]milter.ServerHeader, bool, milter.ServerVerdict) {
	switch res.Action {
	case antivirus.ArchiveActionWarn:
		out := make([]milter.ServerHeader, 0, len(res.Findings))
		for i := range res.Findings {
			out = append(out, milter.ServerHeader{
				Name:  ArchiveWarningHeaderName,
				Value: oneLine(res.Findings[i].Signature + " (" + res.Findings[i].Filename + "): " + res.Findings[i].Detail),
			})
		}
		return out, false, milter.ServerVerdict{}
	case antivirus.ArchiveActionQuarantine:
		return nil, true, milter.ServerVerdict{
			Action:           milter.VerdictAccept,
			QuarantineReason: fmt.Sprintf("archive policy: %s (%s)", primary.Signature, primary.Filename),
		}
	case antivirus.ArchiveActionReject:
		return nil, true, milter.ServerVerdict{
			Action:    milter.VerdictReject,
			SMTPCode:  550,
			SMTPReply: fmt.Sprintf("5.7.1 archive policy violation (%s): %s", primary.Signature, primary.Detail),
		}
	default:
		return nil, false, milter.ServerVerdict{}
	}
}
