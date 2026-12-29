package mta

import (
	"bytes"
	"log"
	"mime"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/quarantine"
	"hermex/internal/sieve"
)

// virusBlocked is the error a submission returns when its message was quarantined.
// It is terminal (TerminalDelivery) so the send-later sweep drops the scheduled
// Outbox copy rather than retrying, which would re-quarantine it forever.
type virusBlocked struct{}

func (virusBlocked) Error() string          { return "message quarantined: a virus was detected" }
func (virusBlocked) TerminalDelivery() bool { return true }

// ErrVirusBlocked is returned by DeliverAndRelay when a message matched a virus
// signature and was quarantined instead of sent. Submission callers surface it to
// the sender and skip filing a Sent copy.
var ErrVirusBlocked error = virusBlocked{}

// avMaxScan caps the bytes streamed to clamd; it matches clamd's default
// StreamMaxLength, so a larger message is passed unscanned rather than tripping
// an INSTREAM size-limit error.
const avMaxScan = 25 * 1024 * 1024

// avMode selects the gating and the clamd-down policy at a delivery point.
type avMode int

const (
	// avInboundSMTP is unauthenticated MX intake: gate on the recipient domains'
	// inbound toggle; an unreachable clamd temp-fails (the sender retries).
	avInboundSMTP avMode = iota
	// avSubmission is authenticated submission (SMTP MSA, webmail, EWS, ROP): gate
	// on the sender domain's outbound toggle OR any recipient's inbound toggle
	// (local->local); an unreachable clamd fails open.
	avSubmission
	// avFetchmail is inbound external retrieval: gate on the recipient domain's
	// inbound toggle; an unreachable clamd fails open (no SMTP sender to defer).
	avFetchmail
	// avStored is content a user places directly into a mailbox over a client
	// protocol (an EWS attachment, an imported .eml, an IMAP APPEND, a MAPI
	// attachment save) rather than sending it as mail. It lands in that mailbox,
	// so it gates on the owning domain's inbound toggle; an unreachable clamd
	// fails open, as on every other authenticated path.
	avStored
)

// avDecision is what the caller should do after a scan attempt.
type avDecision int

const (
	avProceed  avDecision = iota // not scanned or clean: deliver normally
	avHandled                    // quarantined: skip delivery
	avTempFail                   // clamd unreachable on inbound SMTP: caller returns a 451
)

// avDirectory is the directory capability the scanner needs. *directory.SQLDirectory
// satisfies it; injected via SetScanner so the mail path is fail-closed-absent
// (no scanner configured means no scanning).
type avDirectory interface {
	GetDomainAVScan(domain string) (inbound, outbound bool, err error)
	DomainID(domain string) (int64, bool, error)
	QuarantineMessage(directory.QuarantineEntry) (int64, error)
	DomainOrgAdminEmails(domainID int64) ([]string, error)
}

type avPayloadStore interface {
	SaveQuarantinePayload(id int64, body []byte, createdAt int64) error
}

type avSettingsStore interface {
	GetAVQuarantineSettings() (directory.AVQuarantineSettings, error)
}

type avConfig struct {
	scanner  *antivirus.Scanner
	dir      avDirectory
	quarPath func(int64) string
	hostname string
	logger   *logging.Logger
	maxScan  int
}

var avCtx atomic.Pointer[avConfig]

// SetScanner installs (or clears, with a nil scanner or dir) the package-level
// antivirus scanner the delivery paths consult. A daemon calls it once at startup
// from its clamd_addr config; with no scanner set, scanMessage always proceeds.
func SetScanner(scanner *antivirus.Scanner, dir avDirectory, quarPath func(int64) string, hostname string, logger *logging.Logger) {
	if scanner == nil || dir == nil || quarPath == nil {
		avCtx.Store(nil)
		return
	}
	avCtx.Store(&avConfig{scanner: scanner, dir: dir, quarPath: quarPath, hostname: hostname, logger: logger, maxScan: avMaxScan})
}

// EnableScanning installs the package-level scanner from a daemon's clamd address,
// or leaves scanning off when it is empty or unparseable. Every daemon that
// delivers or submits mail calls this once at startup, since the scanner is
// process-local.
func EnableScanning(clamdAddr string, dir avDirectory, quarPath func(int64) string, hostname string, logger *logging.Logger) {
	if clamdAddr == "" {
		log.Print("antivirus off: no clamd_addr configured")
		return
	}
	scanner, err := antivirus.New(clamdAddr)
	if err != nil {
		log.Printf("antivirus disabled, bad clamd_addr %q: %v", clamdAddr, err)
		return
	}
	SetScanner(scanner, dir, quarPath, hostname, logger)
	log.Printf("antivirus enabled (clamd %s)", clamdAddr)
}

// ScanFetched scans a message pulled into a local mailbox by fetchmail. It reports
// true when the message matched a virus and was quarantined, so the caller must
// not deliver it; an unreachable clamd fails open (returns false). It exposes the
// fetchmail leg of scanMessage to cmd/fetchmail.
func ScanFetched(accounts directory.Accounts, mailbox string, raw []byte, when time.Time) bool {
	if dec, _, err := EvaluateArchivePolicy(accounts, avFetchmail, "", []string{mailbox}, raw, "", when); dec == avHandled || err != nil {
		return true
	}
	return scanMessage(accounts, avFetchmail, "", []string{mailbox}, raw, when) == avHandled
}

// ScanStored scans content a user is placing directly into a mailbox rather than
// sending it as mail: an EWS CreateAttachment body, an imported .eml, an IMAP
// APPEND literal, a MAPI attachment save. It reports true when the content
// matched a virus and was quarantined, so the caller must refuse the operation
// and store nothing.
//
// The delivery hooks never see these bytes: nothing about them passes through
// SMTP or fetchmail, so without this an authenticated (or compromised) account
// can park malware in its own mailbox, or in a shared one it may edit, and wait
// for someone to open it.
//
// owner is the mailbox the content is being written into; label names the item
// (an attachment file name, a message subject) so the quarantine record says what
// was refused. An unreachable clamd fails open, matching every other
// authenticated path.
func ScanStored(accounts directory.Accounts, owner, label string, raw []byte, when time.Time) bool {
	return scanStored(accounts, owner, label, raw, when) == avHandled
}

// scanStored is ScanStored's decision-returning form, so the tests can tell "not
// scanned" from "clean".
func scanStored(accounts directory.Accounts, owner, label string, raw []byte, when time.Time) avDecision {
	if dec, _, err := EvaluateArchivePolicy(accounts, avStored, owner, []string{owner}, raw, label, when); dec == avHandled || err != nil {
		return avHandled
	}
	return scanMessageLabelled(accounts, avStored, owner, []string{owner}, raw, when, label)
}

// scanIncomplete reports whether a scan gave no verdict, so the caller's fail
// policy applies. A named virus is a verdict even beside an error: failing open
// on it would deliver mail clamd identified as infected.
func scanIncomplete(res antivirus.Result, err error) bool {
	return err != nil && res.VirusName == ""
}

// scanMessage scans raw at a delivery point and reports what the caller should do.
// from is the envelope sender, recipients the envelope recipients. On a virus hit
// it quarantines the message, writes the raw bytes to disk, and notifies the
// affected party plus the domain/org admins, then returns avHandled so the caller
// skips delivery.
func scanMessage(accounts directory.Accounts, mode avMode, from string, recipients []string, raw []byte, when time.Time) avDecision {
	return scanMessageLabelled(accounts, mode, from, recipients, raw, when, "")
}

// scanMessageLabelled is scanMessage with an explicit subject label, which the
// stored-content path supplies (an attachment has no Subject header of its own).
func scanMessageLabelled(accounts directory.Accounts, mode avMode, from string, recipients []string, raw []byte, when time.Time, label string) avDecision {
	dec, _ := scanMessageLabelledWithStatus(accounts, mode, from, recipients, raw, when, label)
	return dec
}

func scanMessageLabelledWithStatus(accounts directory.Accounts, mode avMode, from string, recipients []string, raw []byte, when time.Time, label string) (avDecision, sieve.VirusInfo) {
	return scanMessageLabelledWithTrace(accounts, mode, from, recipients, raw, when, label, nil)
}

func scanMessageLabelledWithTrace(accounts directory.Accounts, mode avMode, from string, recipients []string, raw []byte, when time.Time, label string, traceIDs map[string]string) (avDecision, sieve.VirusInfo) {
	av := avCtx.Load()
	if av == nil {
		return avProceed, sieve.VirusInfo{}
	}

	scope, direction, scanOn := av.gate(mode, from, recipients)
	if !scanOn {
		return avProceed, sieve.VirusInfo{}
	}

	if len(raw) > av.maxScan {
		observability.RecordAVScan("skipped")
		av.emit(logging.LevelWarn, "av.skip.toolarge", from, logging.Fields{"bytes": len(raw)})
		return avProceed, sieve.VirusInfo{}
	}

	res, failed, decision := av.scanRaw(mode, from, raw)
	if failed {
		recordAVTrace(traceIDs, decision, res.VirusName, when)
		return decision, sieve.VirusInfo{}
	}
	if res.Clean {
		observability.RecordAVScan("clean")
		recordAVTrace(traceIDs, avProceed, "", when)
		return avProceed, sieve.VirusInfo{Tested: true, Level: 1}
	}

	entry := av.buildAVQuarantineEntry(scope, direction, from, recipients, raw, res.VirusName, label, when)
	id, qerr := av.dir.QuarantineMessage(entry)
	if qerr != nil {
		observability.RecordAVScan("error")
		av.emit(logging.LevelError, "av.quarantine.fail", from, logging.Fields{"virus": res.VirusName, "err": qerr.Error()})
		if mode == avInboundSMTP {
			recordAVTrace(traceIDs, avTempFail, res.VirusName, when)
			return avTempFail, sieve.VirusInfo{Tested: true, Level: 5}
		}
		recordAVTrace(traceIDs, avHandled, res.VirusName, when)
		return avHandled, sieve.VirusInfo{Tested: true, Level: 5}
	}
	av.fileQuarantine(accounts, id, entry, raw, when)
	observability.RecordAVScan("infected")
	av.emit(logging.LevelWarn, "av.quarantined", from, logging.Fields{"id": id, "virus": res.VirusName, "direction": direction})
	recordAVTrace(traceIDs, avHandled, res.VirusName, when)
	return avHandled, sieve.VirusInfo{Tested: true, Level: 5}
}

func recordAVTrace(traceIDs map[string]string, dec avDecision, virusName string, when time.Time) {
	if len(traceIDs) == 0 {
		return
	}
	s := session{traceIDs: traceIDs}
	s.traceAV(dec, virusName, when)
}

func (av *avConfig) buildAVQuarantineEntry(scope int64, direction, from string, recipients []string, raw []byte, virusName, label string, when time.Time) directory.QuarantineEntry {
	subject := subjectOf(raw)
	infectedFile := quarantine.PrimaryAttachmentName(raw)
	if label != "" {
		subject = label
		infectedFile = quarantine.SanitizeZipEntryName(label)
	}
	return directory.QuarantineEntry{
		Direction:    direction,
		MailFrom:     from,
		Recipients:   recipients,
		Subject:      subject,
		VirusName:    virusName,
		InfectedFile: infectedFile,
		DomainID:     scope,
		CreatedAt:    when.Unix(),
		SizeBytes:    int64(len(raw)),
		ExpiresAt:    when.Add(time.Duration(av.retainDays()) * 24 * time.Hour).Unix(),
	}
}

func (av *avConfig) retainDays() int {
	ss, ok := av.dir.(avSettingsStore)
	if !ok {
		return directory.AVDefaultRetainDays
	}
	cfg, err := ss.GetAVQuarantineSettings()
	if err != nil || cfg.RetainDays < directory.AVMinRetainDays {
		return directory.AVDefaultRetainDays
	}
	return cfg.RetainDays
}

// scanRaw runs the scan and applies the fail policy to a scan with no verdict:
// failed is true and decision is what the caller returns. A verdict that came
// back beside an error is logged and returned, because the verdict stands.
func (av *avConfig) scanRaw(mode avMode, from string, raw []byte) (res antivirus.Result, failed bool, decision avDecision) {
	res, err := av.scanner.Scan(raw)
	if scanIncomplete(res, err) {
		observability.RecordAVScan("unavailable")
		av.emit(logging.LevelError, "av.scanner.unavailable", from, logging.Fields{"err": err.Error()})
		if mode == avInboundSMTP {
			return res, true, avTempFail
		}
		return res, true, avProceed // authenticated submission and fetchmail fail open
	}
	if err != nil {
		observability.RecordAVScan("error")
		// clamd named a virus and the connection then failed: the verdict stands.
		av.emit(logging.LevelError, "av.scanner.error", from, logging.Fields{"err": err.Error(), "virus": res.VirusName})
	}
	return res, false, avProceed
}

// fileQuarantine stores the quarantined message in MariaDB (or legacy disk path
// for mock callers) and notifies the affected parties plus the domain/org admins.
func (av *avConfig) fileQuarantine(accounts directory.Accounts, id int64, entry directory.QuarantineEntry, raw []byte, when time.Time) {
	from := entry.MailFrom
	av.persistQuarantinePayload(id, from, raw, when)
	// A failed lookup returns no admins, which is indistinguishable from a domain
	// that has none: without this line a directory outage silently skips every
	// admin alert for a virus event and the log shows a clean quarantine.
	admins, aerr := av.dir.DomainOrgAdminEmails(entry.DomainID)
	if aerr != nil {
		av.emit(logging.LevelError, "av.admins.fail", from, logging.Fields{"id": id, "err": aerr.Error()})
	}
	affected := entry.Recipients
	if entry.Direction == "outbound" {
		affected = []string{from}
	}
	notifyQuarantine(accounts, directory.QuarantineRecord{ID: id, QuarantineEntry: entry, Status: "held"}, affected, admins, av.hostname, when,
		func(rcpt string, unresolved []string, err error) {
			f := logging.Fields{"id": id, "rcpt": rcpt}
			if err != nil {
				f["err"] = err.Error()
			}
			if len(unresolved) > 0 {
				f["unresolved"] = strings.Join(unresolved, ",")
			}
			av.emit(logging.LevelError, "av.notify.fail", from, f)
		})
}

type avFlags struct {
	inbound  bool
	outbound bool
	id       int64
}

// gate decides whether to scan and, if so, the scoping domain id and the
// direction label, applying the per-mode toggle rules.
func (av *avConfig) gate(mode avMode, from string, recipients []string) (scope int64, direction string, on bool) {
	if mode == avSubmission {
		if f, ok := av.flags(domainOf(from)); ok && f.outbound {
			return f.id, "outbound", true
		}
	}
	// Stored content is labelled for what it is: it was neither received nor
	// sent, so calling it inbound would misreport where it came from. Both inbound
	// modes, and the local->local leg of submission, gate on a recipient domain
	// whose inbound toggle is set.
	label := "inbound"
	if mode == avStored {
		label = "stored"
	}
	id, ok := av.inboundScope(recipients)
	if !ok {
		return 0, "", false
	}
	return id, label, true
}

// inboundScope returns the id of the first recipient domain whose inbound toggle
// is set, which is the domain a quarantine record is scoped to.
func (av *avConfig) inboundScope(recipients []string) (int64, bool) {
	for _, rcpt := range recipients {
		if f, ok := av.flags(domainOf(rcpt)); ok && f.inbound {
			return f.id, true
		}
	}
	return 0, false
}

// flags resolves a domain's scan toggles and id, reporting ok=false when the
// domain is unknown or both toggles are off (so a lookup error fails open).
func (av *avConfig) flags(domain string) (avFlags, bool) {
	in, out, err := av.dir.GetDomainAVScan(domain)
	if err != nil || (!in && !out) {
		return avFlags{}, false
	}
	id, found, err := av.dir.DomainID(domain)
	if err != nil || !found {
		return avFlags{}, false
	}
	return avFlags{inbound: in, outbound: out, id: id}, true
}

func (av *avConfig) emit(level logging.Level, name, from string, f logging.Fields) {
	if av.logger == nil {
		return
	}
	if f == nil {
		f = logging.Fields{}
	}
	f["from"] = from
	av.logger.Emit(logging.Event{Level: level, Subsystem: logging.MTA, Name: name, Fields: f})
}

// subjectOf extracts the decoded Subject header from a raw message (empty on a
// parse failure), for the quarantine record and notice.
func subjectOf(raw []byte) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	subj := m.Header.Get("Subject")
	if dec, err := (&mime.WordDecoder{}).DecodeHeader(subj); err == nil {
		return dec
	}
	return subj
}

// writeQuarantineEml writes raw to path atomically and durably, so neither a
// reader nor a restart after a power loss finds a partial quarantine message.
func writeQuarantineEml(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteFile(path, raw, 0o600)
}

func (av *avConfig) persistQuarantinePayload(id int64, from string, raw []byte, when time.Time) {
	if ps, ok := av.dir.(avPayloadStore); ok {
		if werr := ps.SaveQuarantinePayload(id, raw, when.Unix()); werr != nil {
			av.emit(logging.LevelError, "av.quarantine.payload.fail", from, logging.Fields{"id": id, "err": werr.Error()})
		}
		return
	}
	if av.quarPath == nil {
		return
	}
	if werr := writeQuarantineEml(av.quarPath(id), raw); werr != nil {
		av.emit(logging.LevelError, "av.quarantine.eml.fail", from, logging.Fields{"id": id, "err": werr.Error()})
	}
}

// avRecipients flattens a session's local and relay recipients into one list for
// the scanner.
func avRecipients(local []target, relay []string) []string {
	out := make([]string, 0, len(local)+len(relay))
	for _, t := range local {
		out = append(out, t.addr)
	}
	return append(out, relay...)
}
