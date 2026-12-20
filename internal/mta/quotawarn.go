package mta

import (
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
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

// QuotaWarningRunner checks mailboxes hosted on this node and appends a branded
// quota warning email directly to the user's Inbox when usage crosses threshold.
type QuotaWarningRunner struct {
	Dir           QuotaWarningDirectory
	Hostname      string
	BaseURL       string
	ThresholdPct  int
	CooldownHours int
	Now           func() time.Time
	Logger        *logging.Logger
}

// Run evaluates every mailbox returned by Dir.ListUsers and returns warnings sent.
func (r *QuotaWarningRunner) Run() int {
	if r == nil || r.Dir == nil {
		return 0
	}
	now := r.nowFunc()
	users, err := r.Dir.ListUsers()
	if err != nil {
		r.logErr("", "quotawarn.list", err)
		return 0
	}
	sent := 0
	for i := range users {
		if r.processUser(users[i], now()) {
			sent++
		}
	}
	return sent
}

func (r *QuotaWarningRunner) nowFunc() func() time.Time {
	if r.Now != nil {
		return r.Now
	}
	return time.Now
}

func (r *QuotaWarningRunner) processUser(u directory.UserInfo, at time.Time) bool {
	if u.Status != directory.UserStatusActive {
		return false
	}
	maildir, ok := r.Dir.Resolve(u.Username)
	if !ok || maildir == "" {
		return false
	}
	didSend, cErr := r.checkMailbox(u.Username, u.Username, maildir, at)
	if cErr != nil {
		r.logErr(u.Username, "quotawarn.check", cErr)
		return false
	}
	return didSend
}

func (r *QuotaWarningRunner) checkMailbox(email, displayName, maildir string, now time.Time) (sent bool, err error) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return false, nil
	}
	defer func() {
		if cerr := closeMailbox(st); cerr != nil && err == nil {
			err = cerr
		}
	}()
	q, err := st.GetQuota()
	if err != nil {
		return false, err
	}
	used, err := st.MailboxSize()
	if err != nil {
		return false, err
	}
	limitBytes, kind, ok := effectiveQuotaLimit(q)
	if !ok {
		return false, r.clearIfWarned(email)
	}
	pct := int((used * 100) / limitBytes)
	threshold := r.thresholdPct()
	if pct < threshold {
		return false, r.clearIfWarned(email)
	}
	if cooled, cErr := r.inCooldown(email, now); cErr != nil || cooled {
		return false, cErr
	}
	return r.deliverWarning(st, email, displayName, kind, used, limitBytes, pct, threshold, now)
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

func (r *QuotaWarningRunner) thresholdPct() int {
	if r.ThresholdPct >= 50 && r.ThresholdPct <= 100 {
		return r.ThresholdPct
	}
	return 85
}

func (r *QuotaWarningRunner) cooldown() time.Duration {
	if r.CooldownHours > 0 {
		return time.Duration(r.CooldownHours) * time.Hour
	}
	return 24 * time.Hour
}

func (r *QuotaWarningRunner) clearIfWarned(email string) error {
	_, found, err := r.Dir.GetQuotaWarningState(email)
	if err != nil || !found {
		return err
	}
	return r.Dir.ClearQuotaWarningState(email)
}

func (r *QuotaWarningRunner) inCooldown(email string, now time.Time) (bool, error) {
	st, found, err := r.Dir.GetQuotaWarningState(email)
	if err != nil || !found {
		return false, err
	}
	last := time.Unix(st.LastWarnedAt, 0)
	return now.Sub(last) < r.cooldown(), nil
}

func (r *QuotaWarningRunner) deliverWarning(st *objectstore.Store, email, displayName, kind string, used, limitBytes int64, pct, threshold int, now time.Time) (bool, error) {
	rendered, useTpl, err := systpl.RenderQuotaWarning(r.Dir, email, displayName, r.BaseURL, kind, used, limitBytes, pct, threshold, now)
	if err != nil {
		return false, err
	}
	if !useTpl {
		return false, nil
	}
	from := "postmaster@" + hostOrLocal(r.Hostname)
	raw, err := systpl.BuildMultipartEmail(from, email, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", now)
	if err != nil {
		return false, err
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, now, 0); err != nil {
		return false, err
	}
	if err := r.Dir.RecordQuotaWarningSent(email, used, limitBytes, pct, now); err != nil {
		return true, err
	}
	return true, nil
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
