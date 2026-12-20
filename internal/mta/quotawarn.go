package mta

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/systpl"
)

// QuotaWarningDirectory is the directory surface needed by QuotaWarningRunner.
type QuotaWarningDirectory interface {
	systpl.TemplateDirectory
	ListUsers() ([]directory.UserInfo, error)
	Resolve(address string) (string, bool)
	GetQuotaWarningState(userEmail string) (directory.QuotaWarningState, bool, error)
	RecordQuotaWarningSent(userEmail string, usedBytes, limitBytes int64, pct int, at time.Time) error
	ClearQuotaWarningState(userEmail string) error
}

// QuotaWarningPolicyResolver supplies per-domain multi-threshold policies when supported.
type QuotaWarningPolicyResolver interface {
	ResolveQuotaWarningPolicy(domain string) (directory.EffectiveQuotaWarningPolicy, error)
}

// QuotaWarningTierRecorder persists threshold escalation and admin notification timestamps.
type QuotaWarningTierRecorder interface {
	RecordQuotaWarningTierSent(userEmail, domainName string, usedBytes, limitBytes int64, pct, thresholdPct int, adminNotified bool, at time.Time) error
}

// QuotaWarningWebhookEmitter emits webhook events for quota transitions when supported.
type QuotaWarningWebhookEmitter interface {
	EmitWebhookEvent(ev directory.WebhookEvent)
}

// QuotaWarningRunStats summarizes one quota warning sweep pass.
type QuotaWarningRunStats struct {
	Checked       int `json:"checked"`
	Warned        int `json:"warned"`
	Cleared       int `json:"cleared"`
	AdminNotified int `json:"admin_notified"`
}

// QuotaWarningRunner checks mailboxes hosted on this node and appends branded
// multi-threshold quota warnings directly to the user's Inbox with instant tier escalation.
type QuotaWarningRunner struct {
	Dir               QuotaWarningDirectory
	Hostname          string
	BaseURL           string
	ThresholdPct      int
	Thresholds        []int
	CooldownHours     int
	NotifyAdmin       bool
	AdminThresholdPct int
	AdminEmail        string
	AdminDeliver      func(to string, raw []byte, when time.Time) error
	Now               func() time.Time
	Logger            *logging.Logger
}

// Run evaluates every mailbox returned by Dir.ListUsers and returns warnings sent.
func (r *QuotaWarningRunner) Run() int {
	return r.RunWithStats().Warned
}

// RunWithStats evaluates every active mailbox and returns checked, warned, cleared, and admin counts.
func (r *QuotaWarningRunner) RunWithStats() QuotaWarningRunStats {
	var stats QuotaWarningRunStats
	if r == nil || r.Dir == nil {
		return stats
	}
	now := r.nowFunc()
	users, err := r.Dir.ListUsers()
	if err != nil {
		r.logErr("", "quotawarn.list", err)
		return stats
	}
	for i := range users {
		uStats := r.processUser(users[i], now())
		stats.Checked += uStats.Checked
		stats.Warned += uStats.Warned
		stats.Cleared += uStats.Cleared
		stats.AdminNotified += uStats.AdminNotified
	}
	return stats
}

func (r *QuotaWarningRunner) nowFunc() func() time.Time {
	if r.Now != nil {
		return r.Now
	}
	return time.Now
}

func (r *QuotaWarningRunner) processUser(u directory.UserInfo, at time.Time) QuotaWarningRunStats {
	var out QuotaWarningRunStats
	if u.Status != directory.UserStatusActive {
		return out
	}
	maildir, ok := r.Dir.Resolve(u.Username)
	if !ok || maildir == "" {
		return out
	}
	out.Checked = 1
	res, cErr := r.checkMailbox(u.Username, u.Username, maildir, at)
	if cErr != nil {
		r.logErr(u.Username, "quotawarn.check", cErr)
		return out
	}
	out.Warned = res.Warned
	out.Cleared = res.Cleared
	out.AdminNotified = res.AdminNotified
	return out
}

func (r *QuotaWarningRunner) resolvePolicy(email string) directory.EffectiveQuotaWarningPolicy {
	dom := directory.AddressDomain(email)
	if pr, ok := r.Dir.(QuotaWarningPolicyResolver); ok {
		pol, err := pr.ResolveQuotaWarningPolicy(dom)
		if err == nil {
			return pol
		}
		r.logErr(email, "quotawarn.policy", err)
	}
	thr := r.fallbackThresholds()
	admThr := r.AdminThresholdPct
	if admThr < 50 || admThr > 100 {
		admThr = 95
	}
	cool := r.CooldownHours
	if cool <= 0 {
		cool = 24
	}
	return directory.EffectiveQuotaWarningPolicy{
		ScopeType:         directory.BrandingScopeGlobal,
		Enabled:           true,
		Thresholds:        thr,
		CooldownHours:     cool,
		NotifyAdmin:       r.NotifyAdmin,
		AdminThresholdPct: admThr,
		AdminEmail:        r.AdminEmail,
	}
}

func (r *QuotaWarningRunner) fallbackThresholds() []int {
	if len(r.Thresholds) > 0 {
		if norm, err := directory.NormalizeQuotaWarnThresholds(r.Thresholds, 0); err == nil {
			return norm
		}
	}
	if r.ThresholdPct >= 50 && r.ThresholdPct <= 100 {
		return []int{r.ThresholdPct}
	}
	return directory.DefaultQuotaWarnThresholds()
}

func (r *QuotaWarningRunner) checkMailbox(email, displayName, maildir string, now time.Time) (res QuotaWarningRunStats, err error) {
	pol := r.resolvePolicy(email)
	if !pol.Enabled {
		return res, nil
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return res, nil
	}
	defer func() {
		if cerr := closeMailbox(st); cerr != nil && err == nil {
			err = cerr
		}
	}()
	q, err := st.GetQuota()
	if err != nil {
		return res, err
	}
	used, err := st.MailboxSize()
	if err != nil {
		return res, err
	}
	limitBytes, kind, ok := effectiveQuotaLimit(q)
	if !ok {
		cleared, cErr := r.clearIfWarned(email, used, 0, now)
		res.Cleared = cleared
		return res, cErr
	}
	return r.evaluateMailboxUsage(st, email, displayName, kind, used, limitBytes, pol, now)
}

type quotaEvalInput struct {
	email       string
	displayName string
	kind        string
	used        int64
	limitBytes  int64
	pct         int
	crossed     int
	pol         directory.EffectiveQuotaWarningPolicy
	prev        directory.QuotaWarningState
	hasPrev     bool
	now         time.Time
}

func (r *QuotaWarningRunner) evaluateMailboxUsage(st *objectstore.Store, email, displayName, kind string, used, limitBytes int64, pol directory.EffectiveQuotaWarningPolicy, now time.Time) (QuotaWarningRunStats, error) {
	var res QuotaWarningRunStats
	pct := int((used * 100) / limitBytes)
	crossed := highestCrossedThreshold(pct, pol.Thresholds)
	if crossed == 0 {
		cleared, err := r.clearIfWarned(email, used, limitBytes, now)
		res.Cleared = cleared
		return res, err
	}
	prev, hasPrev, err := r.Dir.GetQuotaWarningState(email)
	if err != nil {
		return res, err
	}
	in := quotaEvalInput{
		email: email, displayName: displayName, kind: kind,
		used: used, limitBytes: limitBytes, pct: pct, crossed: crossed,
		pol: pol, prev: prev, hasPrev: hasPrev, now: now,
	}
	if !shouldNotifyUser(in) {
		return res, nil
	}
	return r.sendUserAndAdminNotices(st, in)
}

func (r *QuotaWarningRunner) sendUserAndAdminNotices(st *objectstore.Store, in quotaEvalInput) (QuotaWarningRunStats, error) {
	var res QuotaWarningRunStats
	sentUser, err := r.deliverWarning(st, in)
	if err != nil || !sentUser {
		return res, err
	}
	res.Warned = 1
	observability.RecordQuotaWarningSent(in.crossed, "user")
	adminSent := r.maybeNotifyAdmin(in)
	if adminSent {
		res.AdminNotified = 1
		observability.RecordQuotaWarningSent(in.crossed, "admin")
	}
	if err := r.recordWarning(in, adminSent); err != nil {
		return res, err
	}
	r.emitQuotaWebhook(directory.WebhookEventMailboxQuotaWarning, in.email, map[string]any{
		"user_email":     in.email,
		"domain":         directory.AddressDomain(in.email),
		"quota_kind":     in.kind,
		"used_bytes":     in.used,
		"limit_bytes":    in.limitBytes,
		"percent":        in.pct,
		"threshold_pct":  in.crossed,
		"admin_notified": adminSent,
	}, in.now)
	return res, nil
}

func shouldNotifyUser(in quotaEvalInput) bool {
	if !in.hasPrev {
		return true
	}
	if in.crossed > in.prev.LastThresholdPct {
		return true
	}
	cool := time.Duration(in.pol.CooldownHours) * time.Hour
	if cool <= 0 {
		cool = 24 * time.Hour
	}
	return in.now.Sub(time.Unix(in.prev.LastWarnedAt, 0)) >= cool
}

func shouldNotifyAdmin(in quotaEvalInput) bool {
	if !in.pol.NotifyAdmin || in.pct < in.pol.AdminThresholdPct || in.AdminTargetEmpty() {
		return false
	}
	if in.prev.LastAdminWarnedAt == 0 || in.crossed > in.prev.LastAdminThresholdPct {
		return true
	}
	cool := time.Duration(in.pol.CooldownHours) * time.Hour
	if cool <= 0 {
		cool = 24 * time.Hour
	}
	return in.now.Sub(time.Unix(in.prev.LastAdminWarnedAt, 0)) >= cool
}

func (in quotaEvalInput) AdminTargetEmpty() bool {
	return false
}

func (r *QuotaWarningRunner) adminRecipient(email string, pol directory.EffectiveQuotaWarningPolicy) string {
	target := strings.TrimSpace(pol.AdminEmail)
	if target != "" {
		return target
	}
	dom := directory.AddressDomain(email)
	if dom == "" {
		dom = hostOrLocal(r.Hostname)
	}
	return "postmaster@" + dom
}

func (r *QuotaWarningRunner) maybeNotifyAdmin(in quotaEvalInput) bool {
	if !shouldNotifyAdmin(in) || r.AdminDeliver == nil {
		return false
	}
	target := r.adminRecipient(in.email, in.pol)
	if strings.EqualFold(target, in.email) {
		return false
	}
	rendered, useTpl, err := systpl.RenderQuotaWarning(r.Dir, in.email, in.displayName, r.BaseURL, in.kind, in.used, in.limitBytes, in.pct, in.crossed, in.now)
	if err != nil || !useTpl {
		return false
	}
	subj := "[Admin Alert] " + rendered.Subject + " (" + in.email + ")"
	from := "postmaster@" + hostOrLocal(r.Hostname)
	raw, err := systpl.BuildMultipartEmail(from, target, subj, rendered.Text, rendered.HTML, "auto-generated", "", in.now)
	if err != nil {
		r.logErr(in.email, "quotawarn.admin.build", err)
		return false
	}
	if err := r.AdminDeliver(target, raw, in.now); err != nil {
		r.logErr(in.email, "quotawarn.admin.send", err)
		return false
	}
	return true
}

func (r *QuotaWarningRunner) recordWarning(in quotaEvalInput, adminNotified bool) error {
	dom := directory.AddressDomain(in.email)
	if rec, ok := r.Dir.(QuotaWarningTierRecorder); ok {
		return rec.RecordQuotaWarningTierSent(in.email, dom, in.used, in.limitBytes, in.pct, in.crossed, adminNotified, in.now)
	}
	return r.Dir.RecordQuotaWarningSent(in.email, in.used, in.limitBytes, in.pct, in.now)
}

func highestCrossedThreshold(pct int, thresholds []int) int {
	sorted := append([]int(nil), thresholds...)
	slices.Sort(sorted)
	hit := 0
	for _, t := range sorted {
		if pct >= t {
			hit = t
		}
	}
	return hit
}

func effectiveQuotaLimit(q objectstore.QuotaLimits) (limitBytes int64, kind string, ok bool) {
	if q.StorageKB > 0 {
		return int64(q.StorageKB) * 1024, "warning", true
	}
	if q.ReceiveKB > 0 {
		return int64(q.ReceiveKB) * 1024, "receive", true
	}
	return 0, "", false
}

func (r *QuotaWarningRunner) clearIfWarned(email string, used, limitBytes int64, now time.Time) (int, error) {
	prev, found, err := r.Dir.GetQuotaWarningState(email)
	if err != nil || !found {
		return 0, err
	}
	if err := r.Dir.ClearQuotaWarningState(email); err != nil {
		return 0, err
	}
	r.emitQuotaWebhook(directory.WebhookEventMailboxQuotaCleared, email, map[string]any{
		"user_email":        email,
		"domain":            directory.AddressDomain(email),
		"previous_tier_pct": prev.LastThresholdPct,
		"used_bytes":        used,
		"limit_bytes":       limitBytes,
	}, now)
	return 1, nil
}

func (r *QuotaWarningRunner) deliverWarning(st *objectstore.Store, in quotaEvalInput) (bool, error) {
	rendered, useTpl, err := systpl.RenderQuotaWarning(r.Dir, in.email, in.displayName, r.BaseURL, in.kind, in.used, in.limitBytes, in.pct, in.crossed, in.now)
	if err != nil {
		return false, err
	}
	if !useTpl {
		return false, nil
	}
	from := "postmaster@" + hostOrLocal(r.Hostname)
	raw, err := systpl.BuildMultipartEmail(from, in.email, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", in.now)
	if err != nil {
		return false, err
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, in.now, 0); err != nil {
		return false, err
	}
	return true, nil
}

func (r *QuotaWarningRunner) emitQuotaWebhook(eventType, userEmail string, data map[string]any, now time.Time) {
	em, ok := r.Dir.(QuotaWarningWebhookEmitter)
	if !ok {
		return
	}
	em.EmitWebhookEvent(directory.WebhookEvent{
		EventType:  eventType,
		DomainName: directory.AddressDomain(userEmail),
		Actor:      "quotawarn",
		Data:       data,
		OccurredAt: now.Unix(),
	})
}

func (r *QuotaWarningRunner) logErr(user, event string, err error) {
	if r.Logger == nil {
		return
	}
	r.Logger.Emit(logging.Event{
		Level:     logging.LevelError,
		Subsystem: logging.MTA,
		Name:      event,
		User:      user,
		Fields:    logging.Fields{"error": err.Error()},
	})
}
