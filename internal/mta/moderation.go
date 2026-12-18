package mta

import (
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/transportrule"
)

const defaultModerationExpireHours = 48

type moderationPayloadStore interface {
	SaveModerationPayload(id int64, body []byte, createdAt int64) error
	GetModerationPayload(id int64) ([]byte, bool, error)
	DeleteModerationPayload(id int64) error
}

func holdModerationBatches(cfg *transportRuleConfig, accounts directory.Accounts, spool *relay.Spool, from, authUser string, raw []byte, batches []transportrule.ModeratedBatch, when time.Time) error {
	if len(batches) == 0 {
		return nil
	}
	defaultHours := resolveDefaultExpireHours(cfg)
	subj := subjectOf(raw)
	for i := range batches {
		if err := holdOneModerationBatch(cfg, accounts, spool, from, authUser, subj, raw, batches[i], defaultHours, when); err != nil {
			return err
		}
	}
	return nil
}

func resolveDefaultExpireHours(cfg *transportRuleConfig) int {
	s, found, err := cfg.dir.GetModerationSettings()
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "moderation_settings", "using default 48h moderation expiry", err)
		return defaultModerationExpireHours
	}
	if !found {
		return defaultModerationExpireHours
	}
	return s.DefaultExpireHours
}

func computeExpiresAt(batch transportrule.ModeratedBatch, defaultHours int, now int64) int64 {
	hours := defaultHours
	if batch.ExpireHours != nil {
		hours = *batch.ExpireHours
	}
	if hours <= 0 {
		return 0
	}
	return now + int64(hours)*3600
}

func holdOneModerationBatch(cfg *transportRuleConfig, accounts directory.Accounts, spool *relay.Spool, from, authUser, subject string, raw []byte, batch transportrule.ModeratedBatch, defaultHours int, when time.Time) error {
	mods := resolveBatchModerators(cfg, batch)
	now := when.Unix()
	id, err := cfg.dir.EnqueueModeration(directory.ModerationEntry{
		RuleID:      batch.RuleID,
		RuleName:    batch.RuleName,
		ScopeType:   batch.ScopeType,
		ScopeID:     batch.ScopeID,
		DomainID:    batch.DomainID,
		OrgID:       batch.OrgID,
		Direction:   batch.Direction,
		AuthUser:    authUser,
		MailFrom:    from,
		Recipients:  batch.Recipients,
		Subject:     subject,
		Moderators:  mods,
		AddHeaders:  batch.AddHeaders,
		Disclaimers: batch.Disclaimers,
		CreatedAt:   now,
		ExpiresAt:   computeExpiresAt(batch, defaultHours, now),
	})
	if err != nil {
		return err
	}
	if err := saveModerationBytes(cfg.dir, cfg.modPath, id, raw, now); err != nil {
		if won, rErr := cfg.dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusRejected, "system", "spool write failed", now); rErr != nil || !won {
			logPassFailure("moderation-cleanup", from, logging.Fields{"id": id, "won": won}, rErr)
		}
		return err
	}
	logRuleAction(cfg.logger, "moderation.held", from, strings.Join(batch.Recipients, ","), batch.RuleName)
	notifyModerators(accounts, spool, cfg.hostname, id, from, subject, batch, mods, when)
	return nil
}

func resolveBatchModerators(cfg *transportRuleConfig, batch transportrule.ModeratedBatch) []string {
	if len(batch.Moderators) > 0 {
		return dedupeLowerAddrs(batch.Moderators)
	}
	if batch.DomainID > 0 {
		admins, err := cfg.dir.DomainOrgAdminEmails(batch.DomainID)
		if err == nil && len(admins) > 0 {
			return dedupeLowerAddrs(admins)
		}
	}
	if cfg.hostname != "" {
		return []string{"postmaster@" + cfg.hostname}
	}
	return nil
}

func dedupeLowerAddrs(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for i := range in {
		a := strings.ToLower(strings.TrimSpace(in[i]))
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func writeModerationEml(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteFile(path, raw, 0o600)
}

func notifyModerators(accounts directory.Accounts, spool *relay.Spool, hostname string, id int64, from, subject string, batch transportrule.ModeratedBatch, mods []string, when time.Time) {
	for i := range mods {
		notice := BuildModerationNotice(hostname, id, from, subject, batch.RuleName, batch.Recipients, mods[i], when)
		unresolved, err := Deliver(accounts, "", []string{mods[i]}, notice, when)
		if err != nil {
			logPassFailure("moderation-notify", mods[i], logging.Fields{"id": id}, err)
			continue
		}
		if len(unresolved) > 0 && spool != nil {
			if rErr := spool.Enqueue("", unresolved, notice, when); rErr != nil {
				logPassFailure("moderation-notify-relay", mods[i], logging.Fields{"id": id}, rErr)
			}
		}
	}
}

// BuildModerationNotice composes an RFC 3834 auto-generated email telling a
// moderator that a message awaits approval in the moderation queue.
func BuildModerationNotice(hostname string, id int64, from, subject, ruleName string, recipients []string, to string, when time.Time) []byte {
	if hostname == "" {
		hostname = "localhost"
	}
	var b []byte
	b = appendReplyField(b, "From", "hermEX Moderation <postmaster@"+hostname+">")
	b = appendReplyField(b, "To", to)
	b = appendReplyField(b, "Subject", mime.QEncoding.Encode("utf-8", fmt.Sprintf("Onay bekleyen ileti (#%d)", id)))
	b = appendReplyField(b, "Date", when.UTC().Format(dateLayout))
	b = appendReplyField(b, "Message-ID", "<"+newToken()+"@"+hostname+">")
	b = appendReplyField(b, "Auto-Submitted", "auto-generated")
	b = appendReplyField(b, "MIME-Version", "1.0")
	b = appendReplyField(b, "Content-Type", "text/plain; charset=utf-8")
	b = append(b, "\r\n"...)
	cleanSubj := oneLine(subject)
	if cleanSubj == "" {
		cleanSubj = "(konusuz)"
	}
	body := fmt.Sprintf(
		"Bir e-posta iletisi %q kuralı nedeniyle moderasyon onay kuyruğuna alındı.\r\n\r\n"+
			"Kayıt ID: #%d\r\n"+
			"Gönderen: %s\r\n"+
			"Alıcılar: %s\r\n"+
			"Konu: %s\r\n\r\n"+
			"Admin Panel, CLI veya MCP üzerinden onaylayabilir ya da reddedebilirsiniz.\r\n",
		oneLine(ruleName), id, oneLine(from), oneLine(strings.Join(recipients, ", ")), cleanSubj,
	)
	return append(b, body...)
}

// PreviewModeration reads up to 64 KiB of the raw moderated message from disk.
func PreviewModeration(modPath func(int64) string, id int64) (string, error) {
	return PreviewModerationWithDir(nil, modPath, id)
}

// PreviewModerationWithDir reads up to 64 KiB of the moderated message from MariaDB
// when available, falling back to legacy modPath on disk.
func PreviewModerationWithDir(dir TransportRuleDirectory, modPath func(int64) string, id int64) (string, error) {
	raw, err := readModerationBytes(dir, modPath, id)
	if err != nil {
		return "", err
	}
	const maxPreview = 64 * 1024
	if len(raw) > maxPreview {
		return strings.ToValidUTF8(string(raw[:maxPreview]), ""), nil
	}
	return strings.ToValidUTF8(string(raw), ""), nil
}

func saveModerationBytes(dir TransportRuleDirectory, modPath func(int64) string, id int64, raw []byte, now int64) error {
	if ps, ok := dir.(moderationPayloadStore); ok {
		return ps.SaveModerationPayload(id, raw, now)
	}
	if modPath == nil {
		return fmt.Errorf("moderation path is not configured")
	}
	return writeModerationEml(modPath(id), raw)
}

func readModerationBytes(dir TransportRuleDirectory, modPath func(int64) string, id int64) ([]byte, error) {
	if ps, ok := dir.(moderationPayloadStore); ok {
		if raw, found, err := ps.GetModerationPayload(id); err != nil {
			return nil, err
		} else if found {
			return raw, nil
		}
	}
	if modPath == nil {
		return nil, fmt.Errorf("moderation path is not configured")
	}
	// #nosec G304 -- modPath derives from server DataDir and integer ID
	return os.ReadFile(modPath(id))
}

func removeModerationBytes(dir TransportRuleDirectory, modPath func(int64) string, id int64) error {
	if ps, ok := dir.(moderationPayloadStore); ok {
		if err := ps.DeleteModerationPayload(id); err != nil {
			return err
		}
	}
	if modPath == nil {
		return nil
	}
	if rmErr := os.Remove(modPath(id)); rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	return nil
}

// ApproveModeration atomically marks a pending moderation record approved,
// delivers the held message directly without re-evaluating transport rules, and
// deletes the held .eml file.
func ApproveModeration(accounts directory.Accounts, spool *relay.Spool, fwd *Forwarding, dir TransportRuleDirectory, modPath func(int64) string, id int64, actor, reason string, when time.Time) error {
	rec, raw, err := loadPendingModeration(dir, modPath, id)
	if err != nil {
		return err
	}
	preparedBody, err := applyApprovedDisclaimers(dir, rec, raw)
	if err != nil {
		return err
	}
	won, err := dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusApproved, actor, reason, when.Unix())
	if err != nil {
		return err
	}
	if !won {
		return fmt.Errorf("moderation item %d was already decided", id)
	}
	if err := deliverApprovedModeration(accounts, spool, fwd, rec, preparedBody, when); err != nil {
		return err
	}
	traceModerationDecision(raw, rec.Recipients, "approved", actor, reason, when)
	if rmErr := removeModerationBytes(dir, modPath, id); rmErr != nil {
		return rmErr
	}
	return nil
}

func loadPendingModeration(dir TransportRuleDirectory, modPath func(int64) string, id int64) (directory.ModerationRecord, []byte, error) {
	rec, ok, err := dir.GetModeration(id)
	if err != nil {
		return directory.ModerationRecord{}, nil, err
	}
	if !ok {
		return directory.ModerationRecord{}, nil, fmt.Errorf("moderation item %d not found", id)
	}
	if rec.Status != directory.ModStatusPending {
		return directory.ModerationRecord{}, nil, fmt.Errorf("moderation item %d is %s, not pending", id, rec.Status)
	}
	raw, err := readModerationBytes(dir, modPath, id)
	if err != nil {
		return directory.ModerationRecord{}, nil, fmt.Errorf("read moderated message %d: %w", id, err)
	}
	return rec, raw, nil
}

func applyApprovedDisclaimers(dir TransportRuleDirectory, rec directory.ModerationRecord, raw []byte) ([]byte, error) {
	if len(rec.Disclaimers) == 0 {
		return raw, nil
	}
	profile := resolveSenderProfile(dir, nil, rec.MailFrom)
	res := transportrule.ApplyDisclaimers(raw, rec.MailFrom, profile, rec.Disclaimers)
	if res.Outcome == transportrule.DisclaimerRejected {
		return nil, fmt.Errorf("moderation item %d blocked on release: %s", rec.ID, res.Reason)
	}
	return res.Raw, nil
}

func deliverApprovedModeration(accounts directory.Accounts, spool *relay.Spool, fwd *Forwarding, rec directory.ModerationRecord, raw []byte, when time.Time) error {
	prepared := transportrule.ApplyHeaders(raw, rec.AddHeaders)
	localRaw, relayRaw := prepared, prepared
	if rec.AuthUser != "" && rec.MailFrom != "" {
		localRaw, relayRaw = outgoingCopies(accounts, rec.MailFrom, prepared)
	}
	unresolved, err := Deliver(accounts, rec.MailFrom, rec.Recipients, localRaw, when)
	if err != nil {
		return err
	}
	if len(unresolved) == 0 || spool == nil {
		return nil
	}
	return relayApprovedExternal(accounts, spool, fwd, rec, unresolved, relayRaw, when)
}

func relayApprovedExternal(accounts directory.Accounts, spool *relay.Spool, fwd *Forwarding, rec directory.ModerationRecord, unresolved []string, relayRaw []byte, when time.Time) error {
	var external []string
	for i := range unresolved {
		if ext, err := isRelayable(accounts, unresolved[i]); err == nil && ext {
			external = append(external, unresolved[i])
		}
	}
	if len(external) == 0 {
		return nil
	}
	if rec.AuthUser != "" {
		return spool.Enqueue(rec.MailFrom, external, relayRaw, when)
	}
	fwdDom := moderationForwardDomain(rec)
	envFrom := fwd.ReversePath(rec.MailFrom, fwdDom, when)
	sealed := fwd.Seal(relayRaw, fwdDom, when)
	return spool.EnqueueForward(envFrom, "", "", toDSNRecipients(external), sealed, when)
}

func moderationForwardDomain(rec directory.ModerationRecord) string {
	for i := range rec.Recipients {
		if d := domainPart(rec.Recipients[i]); d != "" {
			return d
		}
	}
	return ""
}

func toDSNRecipients(addrs []string) []relay.DSNRecipient {
	out := make([]relay.DSNRecipient, len(addrs))
	for i := range addrs {
		out[i] = relay.DSNRecipient{Addr: addrs[i]}
	}
	return out
}

// RejectModeration atomically marks a pending moderation record rejected, deletes
// the held .eml file, and sends an RFC 3464 5.7.1 DSN when mail_from is non-empty.
func RejectModeration(accounts directory.Accounts, spool *relay.Spool, dir TransportRuleDirectory, modPath func(int64) string, hostname string, id int64, actor, reason string, when time.Time) error {
	rec, ok, err := dir.GetModeration(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("moderation item %d not found", id)
	}
	if rec.Status != directory.ModStatusPending {
		return fmt.Errorf("moderation item %d is %s, not pending", id, rec.Status)
	}
	won, err := dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusRejected, actor, reason, when.Unix())
	if err != nil {
		return err
	}
	if !won {
		return fmt.Errorf("moderation item %d was already decided", id)
	}
	if raw, rErr := readModerationBytes(dir, modPath, id); rErr == nil {
		traceModerationDecision(raw, rec.Recipients, "rejected", actor, reason, when)
	}
	if rmErr := removeModerationBytes(dir, modPath, id); rmErr != nil {
		return rmErr
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = fmt.Sprintf("message rejected by moderator (%s)", rec.RuleName)
	}
	emitModerationDecisionDSN(accounts, spool, hostname, rec, msg, when)
	return nil
}

// ExpireModerationPass marks all timed-out pending moderation items as expired,
// removes their .eml files, and sends RFC 3464 5.7.1 expiry DSN notices.
func ExpireModerationPass(accounts directory.Accounts, spool *relay.Spool, dir TransportRuleDirectory, modPath func(int64) string, hostname string, now time.Time) (int, error) {
	items, err := dir.ListExpiredModeration(now.Unix(), 200)
	if err != nil {
		return 0, err
	}
	expired := 0
	for i := range items {
		rec := items[i]
		won, dErr := dir.DecideModeration(rec.ID, directory.ModStatusPending, directory.ModStatusExpired, "system", "moderation approval timed out", now.Unix())
		if dErr != nil || !won {
			continue
		}
		if raw, rErr := readModerationBytes(dir, modPath, rec.ID); rErr == nil {
			traceModerationDecision(raw, rec.Recipients, "expired", "system", "moderation approval timed out", now)
		}
		if rmErr := removeModerationBytes(dir, modPath, rec.ID); rmErr != nil {
			logPassFailure("moderation-expire-rm", "", nil, rmErr)
		}
		emitModerationDecisionDSN(accounts, spool, hostname, rec, fmt.Sprintf("moderation approval timed out (%s)", rec.RuleName), now)
		expired++
	}
	return expired, nil
}

func emitModerationDecisionDSN(accounts directory.Accounts, spool *relay.Spool, hostname string, rec directory.ModerationRecord, reason string, when time.Time) {
	if rec.MailFrom == "" {
		return
	}
	emitPolicyRejectDSN(accounts, spool, hostname, rec.MailFrom, strings.Join(rec.Recipients, ", "), "5.7.1 "+reason, when)
}
