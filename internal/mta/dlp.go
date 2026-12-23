package mta

import (
	"errors"
	"fmt"
	"mime"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/sensitivity"
	"hermex/internal/smtp"
	"hermex/internal/transportrule"
)

// DLPBlockedError is returned by submission paths when a DLP rule blocks a
// message. It implements TerminalDelivery so send-later drops permanently
// blocked mail rather than retrying.
type DLPBlockedError struct {
	RuleName  string
	Reason    string
	PolicyTip string
	Matches   []directory.DLPIncidentMatch
}

func (e *DLPBlockedError) Error() string {
	if e.Reason != "" {
		return "5.7.1 " + e.Reason
	}
	return fmt.Sprintf("5.7.1 blocked by DLP rule %q", e.RuleName)
}

// TerminalDelivery reports true so send-later drops DLP-blocked messages.
func (*DLPBlockedError) TerminalDelivery() bool { return true }

// Is matches ErrDLPBlocked so callers can use errors.Is.
func (*DLPBlockedError) Is(target error) bool {
	return target == ErrDLPBlocked
}

// ErrDLPBlocked is a sentinel matching *DLPBlockedError.
var ErrDLPBlocked error = &DLPBlockedError{Reason: "blocked by DLP policy"}

// DLPSendOptions controls user-supplied warn-rule overrides from webmail.
type DLPSendOptions struct {
	Override       bool
	OverrideReason string
}

// DLPDirectory defines the directory operations used by MTA DLP evaluation,
// incident logging, moderation holding, and admin notifications.
type DLPDirectory interface {
	ListActiveDLPRules() ([]directory.DLPRule, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	DomainOrgAdminEmails(domainID int64) ([]string, error)
	RecordDLPIncident(inc directory.DLPIncident) (int64, error)
	EnqueueModeration(directory.ModerationEntry) (int64, error)
	GetModerationSettings() (directory.ModerationSettings, bool, error)
	DecideModeration(id int64, expectedStatus, newStatus, actor, reason string, decidedAt int64) (bool, error)
}

type dlpConfig struct {
	dir      DLPDirectory
	modPath  func(int64) string
	hostname string
	logger   *logging.Logger
}

var dlpCtx atomic.Pointer[dlpConfig]

// EnableDLP installs the package-level DLP rule evaluator across SMTP intake
// and authenticated submission paths. Passing nil clears the engine.
func EnableDLP(dir DLPDirectory, modPath func(int64) string, hostname string, logger *logging.Logger) {
	if dir == nil {
		dlpCtx.Store(nil)
		return
	}
	dlpCtx.Store(&dlpConfig{
		dir:      dir,
		modPath:  modPath,
		hostname: strings.ToLower(strings.TrimSpace(hostname)),
		logger:   logger,
	})
}

type dlpDomainResolver struct {
	dir DLPDirectory
}

func (r dlpDomainResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	return r.dir.DomainScope(domain)
}

// CheckDLP evaluates active DLP rules against sender, recipients, and raw RFC
// 5322 bytes without side effects (no incidents recorded or notifications sent).
func CheckDLP(sender string, recipients []string, raw []byte) (dlp.EvalResult, bool, error) {
	cfg := dlpCtx.Load()
	if cfg == nil || cfg.dir == nil || len(recipients) == 0 {
		return dlp.EvalResult{}, false, nil
	}
	rules, err := cfg.dir.ListActiveDLPRules()
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "dlp_rules", "dlp evaluation skipped", err)
		return dlp.EvalResult{}, false, nil
	}
	if len(rules) == 0 {
		return dlp.EvalResult{}, false, nil
	}
	res, err := dlp.Evaluate(rules, dlp.EvalInput{
		Sender:     sender,
		Recipients: recipients,
		Raw:        raw,
		Resolver:   dlpDomainResolver{dir: cfg.dir},
	})
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "dlp_eval", "dlp evaluation failed, failing open", err)
		return dlp.EvalResult{}, false, nil
	}
	return res, len(res.Matched) > 0, nil
}

// SendAndRelayWithDLP runs SendAndRelay while honoring user warn-rule overrides
// when permitted by the matched warn rules.
func SendAndRelayWithDLP(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time, opts DLPSendOptions) (unresolved []string, keepOwnCopy bool, err error) {
	res, err := sendAndRelayDLP(accounts, spool, from, recipients, raw, received, opts)
	return res.unresolved, res.keepOwnCopy, err
}

func applySubmissionDLPWithTrace(accounts directory.Accounts, spool *relay.Spool, from, authUser string, recipients []string, raw []byte, received time.Time, opts DLPSendOptions, traceIDs map[string]string) (updatedRaw []byte, handled bool, err error) {
	cfg := dlpCtx.Load()
	if cfg == nil {
		return raw, false, nil
	}
	evalRes, matched, err := CheckDLP(from, recipients, raw)
	if err != nil || !matched {
		return raw, false, nil
	}
	subj := subjectOf(raw)
	primary, ok := evalRes.PrimaryRule()
	if !ok {
		return raw, false, nil
	}
	traceDLPResult(traceIDs, evalRes, evalRes.Decision, recipients, received)
	updRaw, sErr := applyDLPSensitivityActions(accounts, from, recipients, evalRes, raw, received)
	if sErr != nil {
		recordDLPMatches(cfg, evalRes, from, recipients, subj, "", received)
		return raw, true, sErr
	}
	raw = updRaw
	reason := strings.TrimSpace(opts.OverrideReason)
	switch evalRes.Decision {
	case directory.DLPActionBlock:
		recordDLPMatches(cfg, evalRes, from, recipients, subj, "", received)
		notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, received)
		return raw, true, buildDLPBlockedError(primary)
	case directory.DLPActionModerate:
		return handleDLPModerate(cfg, accounts, spool, evalRes, primary, from, authUser, recipients, subj, raw, received)
	case directory.DLPActionWarn:
		return handleDLPWarn(cfg, accounts, spool, evalRes, primary, from, recipients, subj, raw, opts.Override, reason, received)
	case directory.DLPActionAudit:
		recordDLPMatches(cfg, evalRes, from, recipients, subj, "", received)
		notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, received)
		return raw, false, nil
	default:
		return raw, false, nil
	}
}

func applyDLPSensitivityActions(accounts directory.Accounts, from string, recipients []string, evalRes dlp.EvalResult, raw []byte, received time.Time) ([]byte, error) {
	if evalRes.ApplySensitivityLabel == "" && !evalRes.RequireEncryption {
		return raw, nil
	}
	out := raw
	for _, rcpt := range recipients {
		upd, err := applySensitivityForRuleItem(accounts, from, rcpt, evalRes.ApplySensitivityLabel, evalRes.RequireEncryption, raw, received)
		if err != nil {
			return raw, err
		}
		if len(recipients) == 1 {
			out = upd
		}
	}
	if len(recipients) > 1 && evalRes.ApplySensitivityLabel != "" {
		return stampLabelOnly(evalRes.ApplySensitivityLabel, raw, received), nil
	}
	return out, nil
}

func stampLabelOnly(labelID string, raw []byte, received time.Time) []byte {
	cfg := sensitivityCtx.Load()
	if cfg == nil || cfg.prov == nil {
		return raw
	}
	lbl, ok, err := cfg.prov.GetSensitivityLabelByUUID(labelID)
	if err != nil || !ok || !lbl.Enabled {
		return raw
	}
	return sensitivity.StampMIMEHeaders(raw, lbl, received)
}

func handleDLPModerate(cfg *dlpConfig, accounts directory.Accounts, spool *relay.Spool, evalRes dlp.EvalResult, primary dlp.MatchedRule, from, authUser string, recipients []string, subj string, raw []byte, when time.Time) ([]byte, bool, error) {
	if cfg.modPath == nil {
		recordDLPMatches(cfg, evalRes, from, recipients, subj, "", when)
		notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, when)
		return raw, true, buildDLPBlockedError(primary)
	}
	trCfg := &transportRuleConfig{
		dir:      dlpModAdapter{cfg.dir},
		modPath:  cfg.modPath,
		hostname: cfg.hostname,
		logger:   cfg.logger,
	}
	var exp *int
	if primary.Rule.ExpireHours > 0 {
		v := primary.Rule.ExpireHours
		exp = &v
	}
	batch := transportrule.ModeratedBatch{
		RuleID:      primary.Rule.ID,
		RuleName:    primary.Rule.Name,
		ScopeType:   primary.Rule.ScopeType,
		ScopeID:     primary.Rule.ScopeID,
		DomainID:    primary.SenderDomID,
		OrgID:       primary.SenderOrgID,
		Direction:   primary.Direction,
		Recipients:  recipients,
		Moderators:  primary.Rule.Moderators,
		ExpireHours: exp,
	}
	if err := holdOneModerationBatch(trCfg, accounts, spool, from, authUser, subj, raw, batch, resolveDefaultExpireHours(trCfg), when); err != nil {
		return raw, true, err
	}
	recordDLPMatches(cfg, evalRes, from, recipients, subj, "", when)
	notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, when)
	return raw, true, nil
}

func handleDLPWarn(cfg *dlpConfig, accounts directory.Accounts, spool *relay.Spool, evalRes dlp.EvalResult, primary dlp.MatchedRule, from string, recipients []string, subj string, raw []byte, wantOverride bool, reason string, when time.Time) ([]byte, bool, error) {
	overridden := wantOverride && evalRes.AllowOverride
	if overridden {
		recordDLPMatchesWithAction(cfg, evalRes, directory.DLPActionOverride, from, recipients, subj, reason, when)
		notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, when)
		return dlp.ApplyAlertHeaders(raw, evalRes.Matched, reason), false, nil
	}
	recordDLPMatches(cfg, evalRes, from, recipients, subj, "", when)
	notifyDLPAdmins(cfg, accounts, spool, primary, from, recipients, subj, when)
	notifyDLPWarningSender(cfg, accounts, spool, primary, evalRes.Matched, from, recipients, subj, when)
	return dlp.ApplyAlertHeaders(raw, evalRes.Matched, ""), false, nil
}

func (s *session) applySessionDLP(sc *scoring, raw *[]byte, received time.Time) (bool, error) {
	if dlpCtx.Load() == nil {
		return false, nil
	}
	rcpts, rcptMeta := s.collectSessionRecipients()
	if len(rcpts) == 0 || len(rcptMeta) == 0 {
		return false, nil
	}
	nextRaw, handled, err := applySubmissionDLPWithTrace(s.accounts, s.spool, s.from, s.authUser, rcpts, sc.original, received, DLPSendOptions{}, s.traceIDs)
	if err != nil {
		if blk, ok := asDLPBlocked(err); ok {
			return true, &smtp.PermError{Message: blk.Error()}
		}
		return true, &smtp.TempError{Message: "4.3.0 temporary DLP policy failure, please retry later"}
	}
	if handled {
		return true, nil
	}
	if len(nextRaw) != len(sc.original) {
		*raw = nextRaw
		sc.original = nextRaw
		sc.raw = nextRaw
	}
	return false, nil
}

func asDLPBlocked(err error) (*DLPBlockedError, bool) {
	return errors.AsType[*DLPBlockedError](err)
}

func buildDLPBlockedError(primary dlp.MatchedRule) *DLPBlockedError {
	reason := strings.TrimSpace(primary.Rule.RejectReason)
	if reason == "" {
		reason = fmt.Sprintf("blocked by DLP rule %q", primary.Rule.Name)
	}
	return &DLPBlockedError{
		RuleName:  primary.Rule.Name,
		Reason:    reason,
		PolicyTip: primary.Rule.PolicyTip,
		Matches:   primary.Matches,
	}
}

type dlpModAdapter struct {
	DLPDirectory
}

func (a dlpModAdapter) ListActiveTransportRules() ([]directory.TransportRule, error) {
	return nil, nil
}

func (a dlpModAdapter) SenderProfile(string) (map[string]string, error) {
	return nil, nil
}

func (a dlpModAdapter) GetModeration(int64) (directory.ModerationRecord, bool, error) {
	return directory.ModerationRecord{}, false, nil
}

func (a dlpModAdapter) ListExpiredModeration(int64, int) ([]directory.ModerationRecord, error) {
	return nil, nil
}

func recordDLPMatches(cfg *dlpConfig, res dlp.EvalResult, sender string, rcpts []string, subj, overrideReason string, when time.Time) {
	recordDLPMatchesWithAction(cfg, res, "", sender, rcpts, subj, overrideReason, when)
}

func recordDLPMatchesWithAction(cfg *dlpConfig, res dlp.EvalResult, overrideAction, sender string, rcpts []string, subj, overrideReason string, when time.Time) {
	for i := range res.Matched {
		m := res.Matched[i]
		act := m.Rule.Action
		if overrideAction != "" && act == directory.DLPActionWarn {
			act = overrideAction
		}
		inc := directory.DLPIncident{
			RuleID:         m.Rule.ID,
			RuleName:       m.Rule.Name,
			ScopeType:      m.Rule.ScopeType,
			ScopeID:        m.Rule.ScopeID,
			DomainID:       m.SenderDomID,
			OrgID:          m.SenderOrgID,
			Direction:      m.Direction,
			Action:         act,
			Sender:         sender,
			Recipients:     rcpts,
			Subject:        subj,
			Matches:        m.Matches,
			TotalMatches:   m.TotalMatches,
			OverrideReason: overrideReason,
			CreatedAt:      when.Unix(),
		}
		if incID, err := cfg.dir.RecordDLPIncident(inc); err != nil || incID == 0 {
			logPassFailure("dlp-record-incident", sender, logging.Fields{"rule": m.Rule.Name, "id": incID}, err)
		}
	}
	if cfg.logger != nil && len(res.Matched) > 0 {
		if primary, ok := res.PrimaryRule(); ok {
			cfg.logger.Emit(logging.Event{
				Level:     logging.LevelInfo,
				Subsystem: logging.MTA,
				Name:      "dlp." + res.Decision,
				User:      sender,
				Fields: logging.Fields{
					"rule":    primary.Rule.Name,
					"matches": dlp.FormatMatchSummary(primary.Matches),
				},
			})
		}
	}
}

func notifyDLPWarningSender(cfg *dlpConfig, accounts directory.Accounts, spool *relay.Spool, primary dlp.MatchedRule, matched []dlp.MatchedRule, sender string, rcpts []string, subj string, when time.Time) {
	if sender == "" || accounts == nil {
		return
	}
	if path, isLocal := accounts.Resolve(sender); !isLocal || path == "" {
		return
	}
	notice := BuildDLPWarningNotice(cfg.hostname, primary.Rule, matched, sender, rcpts, subj, when)
	deliverDLPNotice(accounts, spool, sender, notice, "dlp-warn-notify", when)
}

func notifyDLPAdmins(cfg *dlpConfig, accounts directory.Accounts, spool *relay.Spool, primary dlp.MatchedRule, sender string, rcpts []string, subj string, when time.Time) {
	if !primary.Rule.NotifyAdmins || accounts == nil {
		return
	}
	targets := resolveDLPNotifyTargets(cfg, primary)
	for i := range targets {
		notice := BuildDLPAdminNotice(cfg.hostname, primary, sender, rcpts, subj, targets[i], when)
		deliverDLPNotice(accounts, spool, targets[i], notice, "dlp-admin-notify", when)
	}
}

func resolveDLPNotifyTargets(cfg *dlpConfig, primary dlp.MatchedRule) []string {
	if len(primary.Rule.NotifyEmails) > 0 {
		return dedupeLowerAddrs(primary.Rule.NotifyEmails)
	}
	if primary.SenderDomID > 0 {
		admins, err := cfg.dir.DomainOrgAdminEmails(primary.SenderDomID)
		if err == nil && len(admins) > 0 {
			return dedupeLowerAddrs(admins)
		}
	}
	if cfg.hostname != "" {
		return []string{"postmaster@" + cfg.hostname}
	}
	return nil
}

func deliverDLPNotice(accounts directory.Accounts, spool *relay.Spool, to string, msg []byte, label string, when time.Time) {
	unresolved, err := Deliver(accounts, "", []string{to}, msg, when)
	if err != nil {
		logPassFailure(label, to, nil, err)
		return
	}
	if len(unresolved) > 0 && spool != nil {
		if rErr := spool.Enqueue("", unresolved, msg, when); rErr != nil {
			logPassFailure(label+"-relay", to, nil, rErr)
		}
	}
}

// BuildDLPWarningNotice composes an RFC 3834 sender policy notification listing
// matched rules and masked previews without exposing raw secrets.
func BuildDLPWarningNotice(hostname string, rule directory.DLPRule, matched []dlp.MatchedRule, to string, rcpts []string, subject string, when time.Time) []byte {
	host := noticeHostname(hostname)
	var b []byte
	b = appendReplyField(b, "From", "hermEX DLP <postmaster@"+host+">")
	b = appendReplyField(b, "To", to)
	b = appendReplyField(b, "Subject", mime.QEncoding.Encode("utf-8", fmt.Sprintf("DLP politika uyarısı: %s", oneLine(rule.Name))))
	b = appendReplyField(b, "Date", when.UTC().Format(dateLayout))
	b = appendReplyField(b, "Message-ID", "<"+newToken()+"@"+host+">")
	b = appendReplyField(b, "Auto-Submitted", "auto-generated")
	b = appendReplyField(b, "MIME-Version", "1.0")
	b = appendReplyField(b, "Content-Type", "text/plain; charset=utf-8")
	b = append(b, "\r\n"...)

	cleanSubj := oneLine(subject)
	if cleanSubj == "" {
		cleanSubj = "(konusuz)"
	}
	tip := oneLine(rule.PolicyTip)
	if tip == "" {
		tip = "İletiniz hassas veri eşleşmesi nedeniyle DLP politikası kapsamında işaretlendi."
	}
	body := fmt.Sprintf(
		"İletinizde %q DLP kuralı tetiklendi.\r\n\r\n"+
			"Politika Notu: %s\r\n"+
			"Alıcılar: %s\r\n"+
			"Konu: %s\r\n"+
			"Maskelenmiş Eşleşmeler: %s\r\n",
		oneLine(rule.Name), tip, oneLine(strings.Join(rcpts, ", ")), cleanSubj, formatAllMaskedMatches(matched),
	)
	return append(b, body...)
}

// BuildDLPAdminNotice composes an RFC 3834 administrator alert for a DLP match
// containing only masked previews.
func BuildDLPAdminNotice(hostname string, primary dlp.MatchedRule, sender string, rcpts []string, subject, to string, when time.Time) []byte {
	host := noticeHostname(hostname)
	var b []byte
	b = appendReplyField(b, "From", "hermEX DLP <postmaster@"+host+">")
	b = appendReplyField(b, "To", to)
	b = appendReplyField(b, "Subject", mime.QEncoding.Encode("utf-8", fmt.Sprintf("DLP ihlali (%s): %s", primary.Rule.Action, oneLine(primary.Rule.Name))))
	b = appendReplyField(b, "Date", when.UTC().Format(dateLayout))
	b = appendReplyField(b, "Message-ID", "<"+newToken()+"@"+host+">")
	b = appendReplyField(b, "Auto-Submitted", "auto-generated")
	b = appendReplyField(b, "MIME-Version", "1.0")
	b = appendReplyField(b, "Content-Type", "text/plain; charset=utf-8")
	b = append(b, "\r\n"...)

	cleanSubj := oneLine(subject)
	if cleanSubj == "" {
		cleanSubj = "(konusuz)"
	}
	body := fmt.Sprintf(
		"DLP kuralı eşleşmesi algılandı.\r\n\r\n"+
			"Kural: %s\r\n"+
			"Aksiyon: %s\r\n"+
			"Yön: %s\r\n"+
			"Gönderen: %s\r\n"+
			"Alıcılar: %s\r\n"+
			"Konu: %s\r\n"+
			"Maskelenmiş Eşleşmeler: %s\r\n",
		oneLine(primary.Rule.Name), primary.Rule.Action, primary.Direction,
		oneLine(sender), oneLine(strings.Join(rcpts, ", ")), cleanSubj,
		formatRuleMaskedMatches(primary.Matches),
	)
	return append(b, body...)
}

func noticeHostname(hostname string) string {
	if strings.TrimSpace(hostname) == "" {
		return "localhost"
	}
	return hostname
}

func formatAllMaskedMatches(matched []dlp.MatchedRule) string {
	var parts []string
	for i := range matched {
		if s := formatRuleMaskedMatches(matched[i].Matches); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

func formatRuleMaskedMatches(matches []directory.DLPIncidentMatch) string {
	parts := make([]string, 0, len(matches))
	for i := range matches {
		m := matches[i]
		parts = append(parts, fmt.Sprintf("%s[%s]=%s (x%d)", m.Type, oneLine(m.Source), oneLine(m.MaskedPreview), m.Count))
	}
	return strings.Join(parts, ", ")
}
