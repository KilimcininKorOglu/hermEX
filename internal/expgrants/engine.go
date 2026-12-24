// Package expgrants runs pre-expiry reminders and automatic revocation for
// expiring mail forwards, delegates, send-as, and send-on-behalf grants.
package expgrants

import (
	"context"
	"fmt"
	"html"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// Store is the directory surface required by the sweeper.
type Store interface {
	GetExpiringGrantSettings() (directory.ExpiringGrantSettings, error)
	ListPreExpiryWarningGrants(nowUnix, windowEndUnix int64, limit int) ([]directory.ExpiringGrant, error)
	ListDueExpiringGrants(nowUnix int64, limit int) ([]directory.ExpiringGrant, error)
	MarkExpiringGrantPreNotified(id, whenUnix int64) error
	MarkExpiringGrantExpired(id, whenUnix int64, notified bool) error
	MarkExpiringGrantError(id, whenUnix int64, msg string) error
	ClearForwardIfMatches(username, target string, expectedExpiry int64) (bool, error)
	GetUser(username string) (directory.UserDetail, bool, error)
	IsLocalDomain(domain string) (bool, error)
}

// MailboxMutator updates per-mailbox delegate, send-as, and send-on-behalf grants.
type MailboxMutator interface {
	GetDelegates(maildir string) ([]string, error)
	SetDelegates(maildir string, list []string) error
	SetDelegateAccess(maildir, grantee string, access objectstore.DelegateAccess) error
	GetDelegateSettings(maildir string) (objectstore.DelegateSettings, error)
	SetDelegateSettings(maildir string, cfg objectstore.DelegateSettings) error
	GetSendAs(maildir string) ([]string, error)
	SetSendAs(maildir string, list []string) error
	GetSendOnBehalf(maildir string) ([]string, error)
	SetSendOnBehalf(maildir string, list []string) error
}

// MailFunc delivers one RFC 5322 notification message to one recipient.
type MailFunc func(ctx context.Context, to string, raw []byte) error

// EventHooks records audit entries and webhook events emitted during a sweep.
type EventHooks struct {
	Audit   func(action, outcome, target string, details map[string]any)
	Webhook func(eventType string, domainID int64, actor string, data map[string]any)
}

// Deps groups the dependencies of RunSweep.
type Deps struct {
	Store            Store
	Mailbox          MailboxMutator
	SendMail         MailFunc
	FromAddr         string
	FromForRecipient func(recipient string) string
	Hooks            EventHooks
}

// SweepReport summarizes one sweeper pass.
type SweepReport struct {
	PreNotified int `json:"pre_notified"`
	Expired     int `json:"expired"`
	Failed      int `json:"failed"`
	Notified    int `json:"notified"`
}

// RunSweep sends due pre-expiry warnings and revokes expired grants.
func RunSweep(ctx context.Context, deps Deps, now time.Time, limit int) (SweepReport, error) {
	if deps.Store == nil {
		return SweepReport{}, fmt.Errorf("expgrants: store is nil")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	settings, err := deps.Store.GetExpiringGrantSettings()
	if err != nil {
		return SweepReport{}, err
	}
	var rep SweepReport
	nowUnix := now.UTC().Unix()
	if settings.NotificationsEnabled && settings.PreExpiryWarningHours > 0 {
		warnEnd := nowUnix + int64(settings.PreExpiryWarningHours)*3600
		if err := sweepPreExpiry(ctx, deps, settings, nowUnix, warnEnd, limit, &rep); err != nil {
			return rep, err
		}
	}
	if err := sweepExpired(ctx, deps, settings, nowUnix, limit, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func sweepPreExpiry(ctx context.Context, deps Deps, settings directory.ExpiringGrantSettings, nowUnix, warnEnd int64, limit int, rep *SweepReport) error {
	rows, err := deps.Store.ListPreExpiryWarningGrants(nowUnix, warnEnd, limit)
	if err != nil {
		return err
	}
	for i := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		handleOnePreExpiry(ctx, deps, settings, rows[i], nowUnix, rep)
	}
	return nil
}

func handleOnePreExpiry(ctx context.Context, deps Deps, _ directory.ExpiringGrantSettings, g directory.ExpiringGrant, nowUnix int64, rep *SweepReport) {
	sent, err := notifyGrant(ctx, deps, g, false, nowUnix)
	if err != nil {
		rep.Failed++
		recordGrantError(deps.Store, g.ID, nowUnix, err)
		return
	}
	if err := deps.Store.MarkExpiringGrantPreNotified(g.ID, nowUnix); err != nil {
		rep.Failed++
		return
	}
	rep.PreNotified++
	rep.Notified += sent
	emitGrantHooks(deps.Hooks, directory.WebhookEventDirectoryGrantExpiring, "expiring_grant.pre_notified", g)
}

func sweepExpired(ctx context.Context, deps Deps, settings directory.ExpiringGrantSettings, nowUnix int64, limit int, rep *SweepReport) error {
	rows, err := deps.Store.ListDueExpiringGrants(nowUnix, limit)
	if err != nil {
		return err
	}
	for i := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		handleOneExpired(ctx, deps, settings, rows[i], nowUnix, rep)
	}
	return nil
}

func handleOneExpired(ctx context.Context, deps Deps, settings directory.ExpiringGrantSettings, g directory.ExpiringGrant, nowUnix int64, rep *SweepReport) {
	if err := removeGrantPermission(deps, g); err != nil {
		rep.Failed++
		recordGrantError(deps.Store, g.ID, nowUnix, err)
		return
	}
	notified := false
	if settings.NotificationsEnabled {
		sent, nErr := notifyGrant(ctx, deps, g, true, nowUnix)
		if nErr != nil {
			recordGrantError(deps.Store, g.ID, nowUnix, nErr)
		} else {
			notified = sent > 0
			rep.Notified += sent
		}
	}
	if err := deps.Store.MarkExpiringGrantExpired(g.ID, nowUnix, notified); err != nil {
		rep.Failed++
		return
	}
	rep.Expired++
	emitGrantHooks(deps.Hooks, directory.WebhookEventDirectoryGrantExpired, "expiring_grant.expired", g)
}

func recordGrantError(st Store, id, nowUnix int64, err error) {
	if err == nil {
		return
	}
	if mErr := st.MarkExpiringGrantError(id, nowUnix, err.Error()); mErr != nil {
		return
	}
}

func removeGrantPermission(deps Deps, g directory.ExpiringGrant) error {
	if g.GrantType == directory.GrantTypeForward {
		_, err := deps.Store.ClearForwardIfMatches(g.OwnerUsername, g.Target, g.ExpiresAt)
		return err
	}
	if deps.Mailbox == nil {
		return fmt.Errorf("expgrants: mailbox mutator not configured")
	}
	u, ok, err := deps.Store.GetUser(g.OwnerUsername)
	if err != nil {
		return err
	}
	if !ok || strings.TrimSpace(u.Maildir) == "" {
		return nil
	}
	switch g.GrantType {
	case directory.GrantTypeDelegate:
		return removeDelegateGrant(deps.Mailbox, u.Maildir, g.Target)
	case directory.GrantTypeSendAs:
		return removeFromGrantList(deps.Mailbox.GetSendAs, deps.Mailbox.SetSendAs, u.Maildir, g.Target)
	case directory.GrantTypeSendOnBehalf:
		return removeFromGrantList(deps.Mailbox.GetSendOnBehalf, deps.Mailbox.SetSendOnBehalf, u.Maildir, g.Target)
	default:
		return fmt.Errorf("expgrants: unsupported grant type %q", g.GrantType)
	}
}

func removeDelegateGrant(mb MailboxMutator, maildir, target string) error {
	if err := removeFromGrantList(mb.GetDelegates, mb.SetDelegates, maildir, target); err != nil {
		return err
	}
	if err := mb.SetDelegateAccess(maildir, target, objectstore.DelegateNoAccess); err != nil {
		return err
	}
	ds, err := mb.GetDelegateSettings(maildir)
	if err != nil {
		return err
	}
	if ds.Flags != nil {
		delete(ds.Flags, strings.ToLower(strings.TrimSpace(target)))
	}
	return mb.SetDelegateSettings(maildir, ds)
}

func removeFromGrantList(get func(string) ([]string, error), set func(string, []string) error, maildir, target string) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	next := slices.DeleteFunc(slices.Clone(cur), func(addr string) bool {
		return strings.EqualFold(strings.TrimSpace(addr), strings.TrimSpace(target))
	})
	if len(next) == len(cur) {
		return nil
	}
	return set(maildir, next)
}

func notifyGrant(ctx context.Context, deps Deps, g directory.ExpiringGrant, expired bool, nowUnix int64) (int, error) {
	if deps.SendMail == nil {
		return 0, nil
	}
	recipients := NotificationRecipients(deps.Store, g)
	if len(recipients) == 0 {
		return 0, nil
	}
	from := strings.TrimSpace(deps.FromAddr)
	if from == "" {
		from = "notifications@localhost"
	}
	sent := 0
	var firstErr error
	for _, rcpt := range recipients {
		raw := BuildNotificationEML(senderForRecipient(deps, from, rcpt), rcpt, g, expired, nowUnix)
		if err := deps.SendMail(ctx, rcpt, raw); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sent++
	}
	if sent == 0 && firstErr != nil {
		return 0, firstErr
	}
	return sent, nil
}

func senderForRecipient(deps Deps, fallback, rcpt string) string {
	if deps.FromForRecipient != nil {
		if candidate := strings.TrimSpace(deps.FromForRecipient(rcpt)); candidate != "" {
			return candidate
		}
	}
	return fallback
}

// NotificationRecipients returns the deduplicated list of internal recipients:
// mailbox owner, internal target/grantee, and the creating administrator.
func NotificationRecipients(st Store, g directory.ExpiringGrant) []string {
	var out []string
	seen := map[string]bool{}
	add := func(addr string) {
		a := strings.ToLower(strings.TrimSpace(addr))
		if a == "" || !strings.Contains(a, "@") || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	add(g.OwnerUsername)
	if targetIsInternal(st, g.Target) {
		add(g.Target)
	}
	add(g.CreatedBy)
	return out
}

func targetIsInternal(st Store, addr string) bool {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return false
	}
	dom := strings.ToLower(strings.TrimSpace(addr[at+1:]))
	local, err := st.IsLocalDomain(dom)
	return err == nil && local
}

// BuildNotificationEML renders a multipart/alternative RFC 5322 reminder or
// revocation notice for one expiring grant.
func BuildNotificationEML(from, to string, g directory.ExpiringGrant, expired bool, nowUnix int64) []byte {
	boundary := fmt.Sprintf("hermex-expgrant-%d-%d", g.ID, nowUnix)
	expStr := time.Unix(g.ExpiresAt, 0).UTC().Format(time.RFC3339)
	subject := fmt.Sprintf("Expiring %s notice for %s", g.GrantType, g.OwnerUsername)
	heading := "Temporary grant expiring soon"
	detail := fmt.Sprintf("The %s grant from %s to %s is scheduled to expire at %s.", g.GrantType, g.OwnerUsername, g.Target, expStr)
	if expired {
		subject = fmt.Sprintf("Expired %s removed for %s", g.GrantType, g.OwnerUsername)
		heading = "Temporary grant expired and removed"
		detail = fmt.Sprintf("The %s grant from %s to %s expired at %s and has been removed automatically.", g.GrantType, g.OwnerUsername, g.Target, expStr)
	}
	plain := detail
	if strings.TrimSpace(g.Reason) != "" {
		plain += "\nReason: " + g.Reason
	}
	htmlBody := fmt.Sprintf(
		"<html><body><h3>%s</h3><p>%s</p>%s</body></html>",
		html.EscapeString(heading),
		html.EscapeString(detail),
		reasonHTML(g.Reason),
	)
	dateHdr := time.Unix(nowUnix, 0).UTC().Format(time.RFC1123Z)
	msgIDDomain := "localhost"
	if at := strings.LastIndexByte(from, '@'); at >= 0 && at+1 < len(from) {
		msgIDDomain = strings.TrimSpace(strings.TrimSuffix(from[at+1:], ">"))
	}
	raw := "From: " + from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: " + dateHdr + "\r\n" +
		fmt.Sprintf("Message-ID: <expgrant-%d-%d@%s>\r\n", g.ID, nowUnix, msgIDDomain) +
		"MIME-Version: 1.0\r\n" +
		"Auto-Submitted: auto-generated\r\n" +
		"Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n" +
		"--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + plain + "\r\n\r\n" +
		"--" + boundary + "\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + htmlBody + "\r\n\r\n" +
		"--" + boundary + "--\r\n"
	return []byte(raw)
}

func reasonHTML(reason string) string {
	r := strings.TrimSpace(reason)
	if r == "" {
		return ""
	}
	return "<p><strong>Reason:</strong> " + html.EscapeString(r) + "</p>"
}

func emitGrantHooks(hooks EventHooks, eventType, action string, g directory.ExpiringGrant) {
	data := map[string]any{
		"grant_id":       g.ID,
		"owner_username": g.OwnerUsername,
		"grant_type":     g.GrantType,
		"target":         g.Target,
		"expires_at":     g.ExpiresAt,
		"reason":         g.Reason,
	}
	if hooks.Audit != nil {
		hooks.Audit(action, directory.AuditOutcomeSuccess, g.OwnerUsername, data)
	}
	if hooks.Webhook != nil {
		hooks.Webhook(eventType, g.DomainID, "system", data)
	}
}
