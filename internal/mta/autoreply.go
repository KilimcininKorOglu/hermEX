package mta

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"log"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/subaddress"
	"hermex/internal/systpl"
)

// dateLayout is the RFC 5322 date form synthesized for the auto-reply.
const dateLayout = "Mon, 02 Jan 2006 15:04:05 -0700"

// maybeAutoReply sends a single out-of-office auto-reply to the sender of a
// just-delivered message, when the recipient mailbox has out-of-office active
// and the message is genuine person-to-person mail (see autoReplySuppressed).
//
// It is best-effort, exactly like the inbox-rule pass: any error or panic is
// logged and swallowed so it can never fail the delivery that triggered it (a
// failed delivery makes the sender retry and double-deliver). The reply carries
// "Auto-Submitted: auto-replied", which makes the recipient of the reply
// suppress their own auto-reply, that is what prevents an infinite loop
// between two mailboxes that both have out-of-office enabled.
//
// The loop break reads that header off the raw bytes handed to deliver, not the
// stored copy: oxcmail.Export does not re-emit Auto-Submitted, so any future
// feature that re-delivers a stored message (a forward/redirect rule action,
// say) must re-add the header itself, or the loop protection weakens.
func maybeAutoReply(accounts directory.Accounts, st *objectstore.Store, selfAddr, envelopeSender string, raw []byte, received time.Time) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mta: out-of-office pass panicked for <%s>, skipped: %v", selfAddr, r)
			logPassFailure("out-of-office", selfAddr, nil, r)
		}
	}()
	if err := sendAutoReply(accounts, st, selfAddr, envelopeSender, raw, received); err != nil {
		log.Printf("mta: out-of-office pass failed for <%s>, skipped: %v", selfAddr, err)
		logPassFailure("out-of-office", selfAddr, nil, err)
	}
}

// sendAutoReply implements the out-of-office decision and send. It returns an
// error only for storage faults the caller logs; a decision not to reply
// (out-of-office off or outside its window, a suppressed sender, an external
// sender with external replies disabled, an unparseable incoming message) is a
// nil return, not an error.
func sendAutoReply(accounts directory.Accounts, st *objectstore.Store, selfAddr, envelopeSender string, raw []byte, received time.Time) error {
	cfg, err := st.GetOOFSettings()
	if err != nil {
		return err
	}
	if !cfg.OOFActive(received.Unix()) {
		return nil
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil // an unparseable incoming message is not replied to
	}
	// Reply to the return address (the envelope sender), not the From header
	// (RFC 3834 §4): the From may be spoofed or a list, the return path is who
	// the mail actually came from.
	to := bareAddress(envelopeSender)
	if to == "" {
		return nil
	}
	// Internal means the sender is a local mailbox in the SAME domain as the OOF
	// owner: a sender resolving to another domain is a different tenant and must
	// get the external (or no) reply, never the internal body, so one domain's OOF
	// state does not leak across the tenant boundary.
	path, resolved := accounts.Resolve(to)
	internal := resolved && path != "" && sameDomain(to, selfAddr)

	senderKnown, err := senderIsKnown(st, cfg, to, internal)
	if err != nil {
		return err
	}
	subject, body, send := autoReplyDecision(msg.Header, envelopeSender, selfAddr, cfg, internal, senderKnown)
	if !send {
		return nil
	}
	// A mailbox that turned out of office on from EWS or ActiveSync has no stored
	// subject, because neither protocol carries one. The reply then says what it
	// is and which message it answers, which is what Outlook shows for the same
	// mailbox on an Exchange server.
	subject = composeAutoReplySubject(subject, msg.Header.Get("Subject"))
	reply, err := buildAutoReplyForAccount(accounts, selfAddr, to, subject, body, msg.Header.Get("Message-ID"), received)
	if err != nil {
		return err
	}
	return sendOnceToSender(accounts, st, selfAddr, to, reply, received)
}

func buildAutoReplyForAccount(accounts directory.Accounts, selfAddr, to, subject, body, inReplyTo string, received time.Time) ([]byte, error) {
	if tplDir, ok := accounts.(systpl.TemplateDirectory); ok {
		rendered, useTpl, err := systpl.RenderOOF(tplDir, selfAddr, to, subject, body, received)
		if err != nil {
			log.Printf("mta: oof template render failed for <%s>, falling back to plain text: %v", selfAddr, err)
		} else if useTpl {
			return systpl.BuildMultipartEmail(selfAddr, to, rendered.Subject, rendered.Text, rendered.HTML, "auto-replied", inReplyTo, received)
		}
	}
	return buildAutoReply(selfAddr, to, subject, body, inReplyTo, received)
}

// sendOnceToSender sends the out-of-office reply unless the sender was already
// answered in this out-of-office period (RFC 3834 section 2). The claim comes
// after every test that decides against a reply, so a suppressed message does not
// use up the sender's reply, and before the send, so two deliveries racing from
// one sender send one reply between them.
func sendOnceToSender(accounts directory.Accounts, st *objectstore.Store, selfAddr, to string, reply []byte, received time.Time) error {
	if first, err := st.ClaimAutoReply(objectstore.AutoReplyListOOF, to); err != nil || !first {
		return err
	}
	// A local recipient receives the reply in their inbox; its Auto-Submitted
	// header makes their own out-of-office suppress, so the exchange ends after one
	// message. A recipient without a mailbox here leaves through the relay when its
	// domain is foreign or split with another mail system.
	unresolved, err := Deliver(accounts, selfAddr, []string{to}, reply, received)
	if err != nil {
		return err
	}
	return relayAutomated(accounts, selfAddr, unresolved, reply)
}

// relayAutomated hands a server-generated message to the relay for each recipient
// without a mailbox here that may leave this server: a foreign domain, or an
// address of a split domain that another mail system serves. It goes through
// OnRuleSend, which enqueues from the owning mailbox under the outbound abuse cap.
// A recipient that may not leave is dropped, as a local user-unknown always was.
func relayAutomated(accounts directory.Accounts, owner string, unresolved []string, raw []byte) error {
	if OnRuleSend == nil {
		return nil
	}
	var out []string
	for _, rcpt := range unresolved {
		ok, err := isRelayable(accounts, rcpt)
		if err != nil {
			return err
		}
		if ok {
			out = append(out, rcpt)
		}
	}
	if len(out) > 0 {
		OnRuleSend(owner, out, raw)
	}
	return nil
}

// senderIsKnown answers whether the sender is in the mailbox's contacts, which
// the "known senders only" external audience turns on. It is resolved only when it
// can change the outcome, an external sender under that audience, so ordinary
// delivery pays nothing.
func senderIsKnown(st *objectstore.Store, cfg objectstore.OOFSettings, to string, internal bool) (bool, error) {
	if internal || !cfg.ExternalEnabled || cfg.ExternalAudience != objectstore.OOFExternalKnown {
		return false, nil
	}
	return st.ContactHasAddress(to)
}

// autoReplyDecision is the pure out-of-office decision for a mailbox whose
// out-of-office is already known to be active. It returns the reply subject and
// body and whether to send. send is false for a suppressed sender (see
// autoReplySuppressed); for an external sender (no local mailbox) when external
// replies are not enabled; and for an external sender outside the configured
// audience, when ExternalAudience is OOFExternalKnown, only a sender already in
// the mailbox's contacts (senderKnown) is replied to. Internal senders always get
// the internal reply. Keeping the decision pure, senderKnown is resolved by the
// caller, makes every branch, including the external ones the delivery path
// cannot exercise without an outbound relay, unit-testable.
func autoReplyDecision(hdr mail.Header, envelopeSender, selfAddr string, cfg objectstore.OOFSettings, internal, senderKnown bool) (subject, body string, send bool) {
	if autoReplySuppressed(hdr, envelopeSender, selfAddr) {
		return "", "", false
	}
	if internal {
		return cfg.InternalSubject, cfg.InternalReply, true
	}
	if !cfg.ExternalEnabled {
		return "", "", false
	}
	if cfg.ExternalAudience == objectstore.OOFExternalKnown && !senderKnown {
		return "", "", false
	}
	return cfg.ExternalSubject, cfg.ExternalReply, true
}

// autoReplySuppressed reports whether an out-of-office auto-reply MUST NOT be
// sent in response to an incoming message, following RFC 3834 and common
// mailing-list conventions. It returns true (suppress) when any of these hold,
// so an ordinary person-to-person message, which carries none of them, is
// replied to:
//   - the envelope sender is empty or the null return-path "<>" (a bounce);
//   - the sender is this mailbox itself, or a role/no-reply mailbox
//     (postmaster, mailer-daemon, no-reply, ...);
//   - Auto-Submitted is present with a keyword other than "no" (automated mail,
//     including our own auto-replies, this is what breaks the reply loop);
//   - Precedence is bulk, list, or junk;
//   - the message is mailing-list traffic (List-Id / List-Unsubscribe / List-Post).
//
// The Auto-Submitted and Precedence tests suppress only when the header is
// present: an absent header marks an ordinary message that must be replied to
// (RFC 3834 §5). Treating absence as automated would silently suppress every
// reply.
func autoReplySuppressed(hdr mail.Header, envelopeSender, selfAddr string) bool {
	sender := bareAddress(envelopeSender)
	if sender == "" {
		return true // null return-path / bounce: never auto-reply
	}
	if isSameMailbox(sender, bareAddress(selfAddr)) {
		return true // do not reply to ourselves
	}
	if isRoleMailbox(sender) {
		return true
	}
	if v := strings.TrimSpace(hdr.Get("Auto-Submitted")); v != "" && !strings.EqualFold(autoSubmittedKeyword(v), "no") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(hdr.Get("Precedence"))) {
	case "bulk", "list", "junk":
		return true
	}
	if hdr.Get("List-Id") != "" || hdr.Get("List-Unsubscribe") != "" || hdr.Get("List-Post") != "" {
		return true
	}
	return false
}

// autoSubmittedKeyword returns the leading keyword of an Auto-Submitted field
// value, dropping any ";"-separated parameters and "(comment)" so
// "auto-generated (rejected)" and "no; ..." each compare by keyword alone
// (RFC 3834 §5).
func autoSubmittedKeyword(v string) string {
	if i := strings.IndexAny(v, " ;("); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// bareAddress lowercases and reduces an address to its addr-spec, dropping any
// display name and angle brackets (best effort). The empty string and the null
// return-path "<>" both reduce to "".
func bareAddress(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "<>" {
		return ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return strings.ToLower(a.Address)
	}
	return strings.ToLower(strings.Trim(s, "<>"))
}

// sameDomain reports whether two addresses share a domain (case-insensitive). It
// gates the internal-vs-external auto-reply decision so one tenant's out-of-office
// body never reaches a sender in another domain. A missing domain on either side
// is treated as no match. The domain follows the last '@' (directory.AddressDomain).
func sameDomain(a, b string) bool {
	da := directory.AddressDomain(a)
	return da != "" && da == directory.AddressDomain(b)
}

// isSameMailbox reports whether two addresses resolve to the same base mailbox.
func isSameMailbox(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	subA := subaddress.Parse(a)
	subB := subaddress.Parse(b)
	baseA := a
	if subA.OK {
		baseA = subA.Base
	}
	baseB := b
	if subB.OK {
		baseB = subB.Base
	}
	return strings.EqualFold(baseA, baseB)
}

// isRoleMailbox reports whether an address' local part is a role or no-reply
// mailbox that must never receive an auto-reply: such mailboxes are unattended,
// and replying to them risks a loop with another automaton.
func isRoleMailbox(addr string) bool {
	target := addr
	sub := subaddress.Parse(addr)
	if sub.OK {
		target = sub.Base
	}
	local := target
	if i := strings.LastIndexByte(local, '@'); i >= 0 {
		local = local[:i] // the domain follows the last '@'
	}
	switch strings.ToLower(local) {
	case "postmaster", "mailer-daemon", "no-reply", "noreply", "do-not-reply", "donotreply":
		return true
	}
	return false
}

// buildAutoReply assembles a minimal RFC 5322 plain-text auto-reply. It is
// hand-built rather than routed through oxcmail.Export because Export emits a
// fixed header set with no way to carry Auto-Submitted, the one header that
// breaks the reply loop.
// maxOriginalSubject bounds how much of the incoming subject the reply repeats.
// The value is attacker-controlled and unbounded on the wire, and a header line
// that long serves nobody.
const maxOriginalSubject = 200

// composeAutoReplySubject returns the subject the auto-reply is sent under. A
// mailbox that stored its own subject keeps it verbatim. One that did not, which
// is every mailbox configured over EWS or ActiveSync, gets the operator's prefix
// followed by the subject of the message being answered, so the sender can tell
// which of their messages the reply is for.
//
// The incoming subject is decoded, stripped of every control character and
// bounded. It is attacker-controlled: buildAutoReply's Q-encoding already
// refuses to emit a raw CR or LF, so this is the second of two guards, not the
// only one.
func composeAutoReplySubject(stored, original string) string {
	if strings.TrimSpace(stored) != "" {
		return stored
	}
	prefix := currentAutoReplyPrefix()
	decoded, err := new(mime.WordDecoder).DecodeHeader(original)
	if err != nil {
		decoded = original
	}
	decoded = strings.TrimSpace(stripControl(decoded))
	if decoded == "" {
		return prefix
	}
	if len(decoded) > maxOriginalSubject {
		decoded = strings.ToValidUTF8(decoded[:maxOriginalSubject], "")
	}
	return prefix + ": " + decoded
}

// stripControl removes every C0 control character and DEL, so nothing in the
// incoming subject can start a new header line or a new field.
func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func buildAutoReply(from, to, subject, body, inReplyTo string, when time.Time) ([]byte, error) {
	if strings.TrimSpace(subject) == "" {
		subject = DefaultAutoReplyPrefix
	}
	var hdr []byte
	hdr = appendReplyField(hdr, "From", from)
	hdr = appendReplyField(hdr, "To", to)
	hdr = appendReplyField(hdr, "Subject", mime.QEncoding.Encode("utf-8", subject))
	hdr = appendReplyField(hdr, "Date", when.UTC().Format(dateLayout))
	hdr = appendReplyField(hdr, "Message-ID", "<"+newToken()+"@"+domainOf(from)+">")
	if inReplyTo != "" {
		hdr = appendReplyField(hdr, "In-Reply-To", inReplyTo)
		hdr = appendReplyField(hdr, "References", inReplyTo)
	}
	// The loop-break header. RFC 3834 §5: an auto-reply is marked auto-replied so
	// downstream responders (including ours) do not reply to it.
	hdr = appendReplyField(hdr, "Auto-Submitted", "auto-replied")
	hdr = appendReplyField(hdr, "MIME-Version", "1.0")
	hdr = appendReplyField(hdr, "Content-Type", "text/plain; charset=utf-8")
	hdr = appendReplyField(hdr, "Content-Transfer-Encoding", "quoted-printable")
	hdr = append(hdr, "\r\n"...)

	var qpBuf bytes.Buffer
	qp := quotedprintable.NewWriter(&qpBuf)
	if _, err := qp.Write([]byte(body)); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return append(hdr, qpBuf.Bytes()...), nil
}

// appendReplyField appends one "Name: value" header line terminated with CRLF.
func appendReplyField(dst []byte, name, value string) []byte {
	dst = append(dst, name...)
	dst = append(dst, ": "...)
	dst = append(dst, value...)
	return append(dst, "\r\n"...)
}

// domainOf returns the domain part of an address for the synthesized
// Message-ID, falling back to "localhost" when the address has no domain.
func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 && i < len(addr)-1 {
		return addr[i+1:]
	}
	return "localhost"
}

// newToken returns a random hex token for the auto-reply Message-ID.
func newToken() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(buf[:])
}
