package mta

import (
	"fmt"
	"mime"
	"strings"
	"time"

	"hermex/internal/directory"
)

// notifyQuarantine builds and locally delivers the quarantine notice to every
// distinct address in affected+adminEmails (the recipients for inbound mail, the
// sender for outbound, plus the resolved domain/org admins), one copy each. It
// uses Deliver, the local path scanning never hooks, so the notice is never
// itself scanned (no loop). Delivery is best-effort: a failed notice must not
// fail the scan path, but it is reported through report, so an operator can see
// that a user or an admin was never told their mail was quarantined. Without
// that the log shows a clean quarantine and nothing else.
func notifyQuarantine(accounts directory.Accounts, rec directory.QuarantineRecord, affected, adminEmails []string, hostname string, when time.Time, report func(rcpt string, unresolved []string, err error)) {
	seen := map[string]bool{}
	var to []string
	for _, a := range append(append([]string{}, affected...), adminEmails...) {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		to = append(to, a)
	}
	for _, rcpt := range to {
		notice := buildQuarantineNotice(rec, rcpt, hostname, when)
		unresolved, err := Deliver(accounts, "", []string{rcpt}, notice, when)
		if (err != nil || len(unresolved) > 0) && report != nil {
			report(rcpt, unresolved, err)
		}
	}
}

// buildQuarantineNotice composes the text-only Turkish notice for one recipient.
// It carries only the quarantine metadata (sender, subject, virus, file); the
// infected bytes are never attached or quoted, so the notice cannot re-trip the
// scanner. It is marked auto-generated (RFC 3834) to stop auto-replies.
func buildQuarantineNotice(rec directory.QuarantineRecord, to, hostname string, when time.Time) []byte {
	if hostname == "" {
		hostname = "localhost"
	}
	var b []byte
	b = appendReplyField(b, "From", "hermEX Antivirus <postmaster@"+hostname+">")
	b = appendReplyField(b, "To", to)
	subj := "Karantina bildirimi: virüs tespit edildi"
	if strings.HasPrefix(rec.VirusName, "Archive.") {
		subj = "Karantina bildirimi: arşiv politikası ihlali"
	}
	b = appendReplyField(b, "Subject", mime.QEncoding.Encode("utf-8", subj))
	b = appendReplyField(b, "Date", when.UTC().Format(dateLayout))
	b = appendReplyField(b, "Message-ID", "<"+newToken()+"@"+hostname+">")
	b = appendReplyField(b, "Auto-Submitted", "auto-generated")
	b = appendReplyField(b, "MIME-Version", "1.0")
	b = appendReplyField(b, "Content-Type", "text/plain; charset=utf-8")
	b = append(b, "\r\n"...)
	return append(b, quarantineNoticeText(rec)...)
}

// quarantineNoticeText is the Turkish notice body. Untrusted fields (sender,
// subject, file) are flattened to a single line so they cannot disrupt the body.
func quarantineNoticeText(rec directory.QuarantineRecord) string {
	subject := oneLine(rec.Subject)
	if subject == "" {
		subject = "(konusuz)"
	}
	virus := oneLine(rec.VirusName)
	kindLabel := "virüsü"
	if strings.HasPrefix(virus, "Archive.") {
		kindLabel = "arşiv politikası ihlali"
	}
	cause := virus + " " + kindLabel
	if f := oneLine(rec.InfectedFile); f != "" {
		cause = "'" + f + "' dosyasındaki " + virus + " " + kindLabel
	}
	lead := fmt.Sprintf("%s adresinden gelen '%s' konulu mail, %s sebebiyle teslim edilmeyip karantinaya alındı.\r\n\r\n",
		oneLine(rec.MailFrom), subject, cause)
	if rec.Direction == "outbound" {
		lead = fmt.Sprintf("Gönderdiğiniz '%s' konulu mail, %s sebebiyle gönderilmeyip karantinaya alındı.\r\n\r\n", subject, cause)
	}
	return lead + "Lütfen yöneticinize danışınız.\r\n"
}
