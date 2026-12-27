package directory

import (
	"database/sql"
	"errors"
	"time"
)

// SizeLimits is the operator-editable per-protocol request caps. Every field is a
// byte size except FreeBusyMaxTargets, which is a count. It is stored as a single
// row; each protocol daemon polls it and applies its own field without a restart.
// It grows a field per protocol as each daemon is wired.
type SizeLimits struct {
	IMAPLiteralBytes       int64
	EWSRequestBytes        int64
	ActiveSyncRequestBytes int64
	DAVICalBytes           int64
	DAVVCardBytes          int64
	WebmailRequestBytes    int64
	MapiRequestBytes       int64
	// FreeBusyMaxTargets bounds how many mailboxes one availability request may fan
	// out to. Each target costs a store open and a full calendar scan, so this is a
	// cap on work per request rather than on bytes accepted.
	FreeBusyMaxTargets int64
	// WebmailPreviewMaxBytes bounds the attachment webmail previews inline on its
	// own when a message opens. A larger one waits for a click, because the preview
	// downloads the whole file before the reader has asked for it.
	WebmailPreviewMaxBytes int64
	// The command-line caps bound ONE line of a connection-oriented protocol: a
	// command and, on the same reader, a SASL continuation. A client reaches these
	// readers before it authenticates, so without a cap one that never sends a line
	// terminator grows the daemon's memory without limit. The IMAP figure is the
	// generous one, because a long UID set or SEARCH key is legitimate.
	IMAPCommandLineBytes int64
	POP3CommandLineBytes int64
	SMTPCommandLineBytes int64
	// EWSSubscriptionTimeoutMinutes is how long an EWS notification subscription
	// may stay UNUSED before the server drops it. It is a duration in minutes, not
	// a size. [MS-OXWSNTIF] lets a pull subscription carry its own Timeout, but
	// gives a streaming subscription none, so this is the server's policy for the
	// streaming case: a client gap longer than it loses the subscription, and the
	// client cannot tell without subscribing again.
	EWSSubscriptionTimeoutMinutes int64
	// TLSReportBytes bounds the body of an RFC 8460 HTTPS report POST as it
	// arrives, gzipped or not. Anyone may post to that endpoint.
	TLSReportBytes int64
	// MapiUploadMessageBytes bounds one message a MAPI client uploads through ICS.
	// The client sends it in as many chunks as it chooses and the server holds the
	// whole stream until the message is committed, so the per-request cap above
	// does not bound it.
	MapiUploadMessageBytes int64
	// DAVMaxAttachmentBytes and DAVMaxAttachmentsPerResource bound RFC 8607
	// CalDAV managed attachments per binary upload and per calendar object.
	DAVMaxAttachmentBytes        int64
	DAVMaxAttachmentsPerResource int64
	// IMAPLiteralPlus switches IMAP non-synchronizing literals from RFC 7888
	// LITERAL- (default, 4096-byte cap) to LITERAL+ (full literal limit).
	IMAPLiteralPlus bool
	// IMAPMessageLimit caps messages processed per IMAP command (RFC 9738).
	// 0 disables advertising and enforcing MESSAGELIMIT.
	IMAPMessageLimit int64
}

// DefaultTLSReportBytes is the MTA's built-in TLS report body cap, in force until
// an operator saves one.
const DefaultTLSReportBytes = 8 << 20

// GetSizeLimits returns the stored size limits and whether a row has been saved. When
// none has, found is false and each caller keeps its server's built-in default.
func (d *SQLDirectory) GetSizeLimits() (SizeLimits, bool, error) {
	var s SizeLimits
	err := d.db.QueryRow(
		`SELECT imap_literal_bytes, ews_request_bytes, activesync_request_bytes, dav_ical_bytes, dav_vcard_bytes,
		        webmail_request_bytes, mapi_request_bytes, freebusy_max_targets, webmail_preview_max_bytes,
		        imap_command_line_bytes, pop3_command_line_bytes, smtp_command_line_bytes,
		        ews_subscription_timeout_minutes, tlsrpt_report_bytes, mapi_upload_message_bytes,
		        dav_max_attachment_bytes, dav_max_attachments_per_resource, imap_literal_plus, imap_message_limit
		   FROM size_limits WHERE id = 1`).
		Scan(&s.IMAPLiteralBytes, &s.EWSRequestBytes, &s.ActiveSyncRequestBytes, &s.DAVICalBytes, &s.DAVVCardBytes,
			&s.WebmailRequestBytes, &s.MapiRequestBytes, &s.FreeBusyMaxTargets, &s.WebmailPreviewMaxBytes,
			&s.IMAPCommandLineBytes, &s.POP3CommandLineBytes, &s.SMTPCommandLineBytes,
			&s.EWSSubscriptionTimeoutMinutes, &s.TLSReportBytes, &s.MapiUploadMessageBytes,
			&s.DAVMaxAttachmentBytes, &s.DAVMaxAttachmentsPerResource, &s.IMAPLiteralPlus, &s.IMAPMessageLimit)
	if errors.Is(err, sql.ErrNoRows) {
		return SizeLimits{}, false, nil
	}
	if err != nil {
		return SizeLimits{}, false, err
	}
	return s, true, nil
}

// SetSizeLimits persists the size limits, upserting the single row so each protocol
// daemon's poll observes the change and applies it without a restart.
func (d *SQLDirectory) SetSizeLimits(s SizeLimits) error {
	for _, v := range []int64{s.IMAPLiteralBytes, s.EWSRequestBytes, s.ActiveSyncRequestBytes, s.DAVICalBytes,
		s.DAVVCardBytes, s.WebmailRequestBytes, s.MapiRequestBytes, s.FreeBusyMaxTargets, s.WebmailPreviewMaxBytes,
		s.IMAPCommandLineBytes, s.POP3CommandLineBytes, s.SMTPCommandLineBytes, s.EWSSubscriptionTimeoutMinutes,
		s.TLSReportBytes, s.MapiUploadMessageBytes, s.DAVMaxAttachmentBytes, s.DAVMaxAttachmentsPerResource,
		s.IMAPMessageLimit} {
		if v < 0 {
			return errors.New("directory: a size limit cannot be negative; 0 keeps the protocol default")
		}
	}
	_, err := d.db.Exec(
		`INSERT INTO size_limits
		   (id, imap_literal_bytes, ews_request_bytes, activesync_request_bytes, dav_ical_bytes, dav_vcard_bytes,
		    webmail_request_bytes, mapi_request_bytes, freebusy_max_targets, webmail_preview_max_bytes,
		    imap_command_line_bytes, pop3_command_line_bytes, smtp_command_line_bytes,
		    ews_subscription_timeout_minutes, tlsrpt_report_bytes, mapi_upload_message_bytes,
		    dav_max_attachment_bytes, dav_max_attachments_per_resource, imap_literal_plus, imap_message_limit, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE imap_literal_bytes = VALUES(imap_literal_bytes),
		   ews_request_bytes = VALUES(ews_request_bytes),
		   activesync_request_bytes = VALUES(activesync_request_bytes),
		   dav_ical_bytes = VALUES(dav_ical_bytes), dav_vcard_bytes = VALUES(dav_vcard_bytes),
		   webmail_request_bytes = VALUES(webmail_request_bytes),
		   mapi_request_bytes = VALUES(mapi_request_bytes),
		   freebusy_max_targets = VALUES(freebusy_max_targets),
		   webmail_preview_max_bytes = VALUES(webmail_preview_max_bytes),
		   imap_command_line_bytes = VALUES(imap_command_line_bytes),
		   pop3_command_line_bytes = VALUES(pop3_command_line_bytes),
		   smtp_command_line_bytes = VALUES(smtp_command_line_bytes),
		   ews_subscription_timeout_minutes = VALUES(ews_subscription_timeout_minutes),
		   tlsrpt_report_bytes = VALUES(tlsrpt_report_bytes),
		   mapi_upload_message_bytes = VALUES(mapi_upload_message_bytes),
		   dav_max_attachment_bytes = VALUES(dav_max_attachment_bytes),
		   dav_max_attachments_per_resource = VALUES(dav_max_attachments_per_resource),
		   imap_literal_plus = VALUES(imap_literal_plus),
		   imap_message_limit = VALUES(imap_message_limit),
		   updated_at = VALUES(updated_at)`,
		s.IMAPLiteralBytes, s.EWSRequestBytes, s.ActiveSyncRequestBytes, s.DAVICalBytes, s.DAVVCardBytes,
		s.WebmailRequestBytes, s.MapiRequestBytes, s.FreeBusyMaxTargets, s.WebmailPreviewMaxBytes,
		s.IMAPCommandLineBytes, s.POP3CommandLineBytes, s.SMTPCommandLineBytes,
		s.EWSSubscriptionTimeoutMinutes, s.TLSReportBytes, s.MapiUploadMessageBytes,
		s.DAVMaxAttachmentBytes, s.DAVMaxAttachmentsPerResource, s.IMAPLiteralPlus, s.IMAPMessageLimit,
		time.Now().UnixMilli())
	return err
}
