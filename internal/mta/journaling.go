package mta

import (
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/journal"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/transportrule"
)

// JournalDirectory defines the directory operations used by MTA compliance
// journaling evaluation.
type JournalDirectory interface {
	ListActiveJournalRules() ([]directory.JournalRule, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
}

type journalConfig struct {
	dir      JournalDirectory
	hostname string
	logger   *logging.Logger
}

var jrCtx atomic.Pointer[journalConfig]

// EnableJournaling installs the package-level MS-XJRNL compliance journaling
// engine across SMTP intake, authenticated submission, and fetchmail paths.
// Passing nil clears the engine.
func EnableJournaling(dir JournalDirectory, hostname string, logger *logging.Logger) {
	if dir == nil {
		jrCtx.Store(nil)
		return
	}
	jrCtx.Store(&journalConfig{
		dir:      dir,
		hostname: strings.ToLower(strings.TrimSpace(hostname)),
		logger:   logger,
	})
}

func (s *session) recordExpandedLineage(listAddr string, leaves []string) {
	orig := strings.ToLower(strings.TrimSpace(listAddr))
	if orig == "" || len(leaves) == 0 {
		return
	}
	if s.journalLineage == nil {
		s.journalLineage = map[string]journal.JournalRecipient{}
	}
	for i := range leaves {
		low := strings.ToLower(strings.TrimSpace(leaves[i]))
		if low == "" {
			continue
		}
		if _, exists := s.journalLineage[low]; !exists {
			s.journalLineage[low] = journal.JournalRecipient{
				Address:      low,
				ExpandedFrom: orig,
			}
		}
	}
}

func (s *session) recordForwardedLineage(owner, dest string) {
	lowDest := strings.ToLower(strings.TrimSpace(dest))
	lowOwner := strings.ToLower(strings.TrimSpace(owner))
	if lowDest == "" || lowOwner == "" {
		return
	}
	if s.journalLineage == nil {
		s.journalLineage = map[string]journal.JournalRecipient{}
	}
	rec := journal.JournalRecipient{
		Address:       lowDest,
		ForwardedFrom: lowOwner,
	}
	if parent, exists := s.journalLineage[lowOwner]; exists && parent.ExpandedFrom != "" {
		rec.ExpandedFrom = parent.ExpandedFrom
	}
	s.journalLineage[lowDest] = rec
}

func (s *session) sessionJournalRecipients() []journal.JournalRecipient {
	addrs := make([]string, 0, len(s.targets)+len(s.relayTargets))
	for i := range s.targets {
		addrs = append(addrs, s.targets[i].addr)
	}
	for i := range s.relayTargets {
		addrs = append(addrs, s.relayTargets[i].Addr)
	}
	for i := range s.forwards {
		for j := range s.forwards[i].rcpts {
			addrs = append(addrs, s.forwards[i].rcpts[j].Addr)
		}
	}
	return buildJournalRecipients(addrs, s.journalLineage, nil, nil)
}

func (s *session) journalSession(raw []byte, received time.Time) {
	rcpts := s.sessionJournalRecipients()
	dispatchJournal(s.accounts, s.spool, s.from, raw, rcpts, received)
}

func (s *session) journalSessionRuleItems(raw []byte, items []transportrule.DeliveryItem, received time.Time) {
	if len(items) == 0 {
		return
	}
	addrs := make([]string, 0, len(items))
	for i := range items {
		addrs = append(addrs, items[i].Target)
	}
	rcpts := buildJournalRecipients(addrs, s.journalLineage, nil, nil)
	dispatchJournal(s.accounts, s.spool, s.from, raw, rcpts, received)
}

func journalSubmission(accounts directory.Accounts, spool *relay.Spool, from string, raw []byte, addrs []string, expanded, forwarded map[string]string, received time.Time) {
	rcpts := buildJournalRecipients(addrs, nil, expanded, forwarded)
	dispatchJournal(accounts, spool, from, raw, rcpts, received)
}

func journalSubmissionRuleItems(accounts directory.Accounts, spool *relay.Spool, from string, raw []byte, items []transportrule.DeliveryItem, expanded, forwarded map[string]string, received time.Time) {
	if len(items) == 0 {
		return
	}
	addrs := make([]string, 0, len(items))
	for i := range items {
		addrs = append(addrs, items[i].Target)
	}
	rcpts := buildJournalRecipients(addrs, nil, expanded, forwarded)
	dispatchJournal(accounts, spool, from, raw, rcpts, received)
}

func journalFetched(accounts directory.Accounts, sender string, addrs []string, raw []byte, received time.Time) {
	rcpts := buildJournalRecipients(addrs, nil, nil, nil)
	dispatchJournal(accounts, nil, sender, raw, rcpts, received)
}

func buildJournalRecipients(addrs []string, lineage map[string]journal.JournalRecipient, expanded, forwarded map[string]string) []journal.JournalRecipient {
	seen := map[string]bool{}
	out := make([]journal.JournalRecipient, 0, len(addrs))
	for i := range addrs {
		low := strings.ToLower(strings.TrimSpace(addrs[i]))
		if low == "" || seen[low] {
			continue
		}
		seen[low] = true
		rec := journal.JournalRecipient{
			Address:       low,
			ExpandedFrom:  expanded[low],
			ForwardedFrom: forwarded[low],
		}
		if prev, ok := lineage[low]; ok {
			if rec.ExpandedFrom == "" {
				rec.ExpandedFrom = prev.ExpandedFrom
			}
			if rec.ForwardedFrom == "" {
				rec.ForwardedFrom = prev.ForwardedFrom
			}
		}
		out = append(out, rec)
	}
	return out
}

type journalDomainResolver struct {
	dir JournalDirectory
}

func (r journalDomainResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	return r.dir.DomainScope(domain)
}

// dispatchJournal evaluates active MS-XJRNL journal rules and delivers reports
// fail-open: errors are logged but never fail normal message acceptance or delivery.
func dispatchJournal(accounts directory.Accounts, spool *relay.Spool, sender string, raw []byte, rcpts []journal.JournalRecipient, received time.Time) {
	cfg := jrCtx.Load()
	if cfg == nil || cfg.dir == nil || len(rcpts) == 0 {
		return
	}
	dispatchWORMJournal(cfg, sender, raw, rcpts, received)
	rules, err := cfg.dir.ListActiveJournalRules()
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "journal_rules", "journaling skipped", err)
		return
	}
	if len(rules) == 0 {
		return
	}
	addrs := make([]string, len(rcpts))
	for i := range rcpts {
		addrs[i] = rcpts[i].Address
	}
	matched, err := journal.MatchJournalRules(rules, journalDomainResolver{dir: cfg.dir}, journal.EvalContext{
		Sender:     sender,
		Recipients: addrs,
		Raw:        raw,
		Now:        received,
	})
	if err != nil {
		logJournalFailure(cfg.logger, "", err, "rule evaluation failed")
		return
	}
	for i := range matched {
		emitSingleJournalReport(cfg, accounts, spool, sender, raw, rcpts, matched[i].JournalEmail, received)
	}
}

func emitSingleJournalReport(cfg *journalConfig, accounts directory.Accounts, spool *relay.Spool, sender string, raw []byte, rcpts []journal.JournalRecipient, archiveEmail string, received time.Time) {
	reportRaw, err := journal.BuildJournalReport(journal.EnvelopeReportInput{
		EnvelopeSender: sender,
		Recipients:     rcpts,
		JournalEmail:   archiveEmail,
		Hostname:       cfg.hostname,
		OriginalRaw:    raw,
		ReceivedUTC:    received,
	})
	if err != nil {
		logJournalFailure(cfg.logger, archiveEmail, err, "build journal report failed")
		return
	}
	reportSender := journalReportSender(cfg.hostname, archiveEmail)
	if mboxPath, isLocal := accounts.Resolve(archiveEmail); isLocal && mboxPath != "" {
		unresolved, dErr := Deliver(accounts, reportSender, []string{archiveEmail}, reportRaw, received)
		if dErr != nil {
			logJournalFailure(cfg.logger, archiveEmail, dErr, "local journal delivery failed")
			return
		}
		if len(unresolved) > 0 {
			logJournalFailure(cfg.logger, archiveEmail, nil, "local journal recipient remained unresolved")
		}
		return
	}
	if spool != nil {
		if sErr := spool.Enqueue(reportSender, []string{archiveEmail}, reportRaw, received); sErr != nil {
			logJournalFailure(cfg.logger, archiveEmail, sErr, "journal relay spool failed")
		}
		return
	}
	logJournalFailure(cfg.logger, archiveEmail, nil, "external journal target without relay spool")
}

func journalReportSender(hostname, archiveEmail string) string {
	host := strings.ToLower(strings.TrimSpace(hostname))
	if host == "" {
		host = domainPart(archiveEmail)
	}
	if host == "" {
		host = "localhost"
	}
	return "postmaster@" + host
}

func logJournalFailure(logger *logging.Logger, archiveEmail string, err error, detail string) {
	if logger == nil {
		return
	}
	ev := logging.Event{
		Level:     logging.LevelError,
		Subsystem: logging.MTA,
		Name:      "journal.fail",
		User:      archiveEmail,
		Fields:    logging.Fields{"detail": detail},
	}
	if err != nil {
		ev.Err = err.Error()
	}
	logger.Emit(ev)
}
