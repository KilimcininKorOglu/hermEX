package mta

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	hmime "hermex/internal/mime"
	"hermex/internal/objectstore"
)

// TestBounceMessage proves the non-delivery report is a valid RFC 3464
// multipart/report addressed back to the sender, marked auto-generated so it
// cannot loop, from a mailer-daemon origin, with a human-readable part naming the
// failed recipient and reason and a machine-readable message/delivery-status part
// carrying the structured failure a client parses.
func TestBounceMessage(t *testing.T) {
	raw, err := Bounce("mail.hermex.test", "alice@local", "bob@remote", "550 mailbox does not exist", time.Unix(1_700_000_000, 0))
	mustNoErr(t, "build the bounce", err)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	mustNoErr(t, "parse the bounce", err)

	wantEq(t, "the To", msg.Header.Get("To"), "alice@local")
	wantEq(t, "the Auto-Submitted loop break (RFC 3834)", msg.Header.Get("Auto-Submitted"), "auto-generated")
	wantContains(t, "the From", msg.Header.Get("From"), "mailer-daemon@local")
	// The mailer-daemon origin must be a role mailbox the auto-reply pass skips,
	// or delivering the bounce could provoke a reply loop.
	if !isRoleMailbox("mailer-daemon@local") {
		t.Error("the bounce origin is not recognized as a role mailbox")
	}

	// It is a multipart/report; report-type=delivery-status (RFC 3464).
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mustNoErr(t, "parse the Content-Type", err)
	if mediaType != "multipart/report" {
		t.Fatalf("media type = %q, want multipart/report", mediaType)
	}
	wantEq(t, "the report type", params["report-type"], "delivery-status")

	// A human-readable text/plain part and a machine-readable
	// message/delivery-status part; a client parses the latter for the failure.
	parts := reportParts(t, msg.Body, params["boundary"])
	wantContains(t, "the human-readable part", parts["text/plain"], "bob@remote")
	wantContains(t, "the human-readable part", parts["text/plain"], "550 mailbox does not exist")
	for _, want := range []string{
		"Reporting-MTA: dns;mail.hermex.test",
		"Final-Recipient: rfc822;bob@remote",
		"Action: failed",
		"Status: 5.0.0",
		"Diagnostic-Code: smtp; 550 mailbox does not exist",
	} {
		wantContains(t, "the delivery-status part", parts["message/delivery-status"], want)
	}

	// Hostile CRLF in reason is flattened, and empty reportingMTA defaults to localhost.
	injRaw, err := Bounce("", "alice@local", "bob@remote", "550 bad\r\nAction: delivered", time.Unix(1_700_000_000, 0))
	mustNoErr(t, "build bounce with injected reason", err)
	injMsg, err := mail.ReadMessage(bytes.NewReader(injRaw))
	mustNoErr(t, "parse bounce with injected reason", err)
	injType, injParams, err := mime.ParseMediaType(injMsg.Header.Get("Content-Type"))
	mustNoErr(t, "parse injected Content-Type", err)
	wantEq(t, "injected media type", injType, "multipart/report")
	injParts := reportParts(t, injMsg.Body, injParams["boundary"])
	ds := injParts["message/delivery-status"]
	wantContains(t, "default Reporting-MTA", ds, "Reporting-MTA: dns;localhost")
	wantContains(t, "flattened Diagnostic-Code", ds, "Diagnostic-Code: smtp; 550 bad Action: delivered")
	for line := range strings.SplitSeq(ds, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Action: delivered") {
			t.Errorf("reason injected an Action field of its own:\n%s", ds)
		}
	}
}

// reportParts reads a multipart/report body into its parts, keyed by media type.
func reportParts(t *testing.T, body io.Reader, boundary string) map[string]string {
	t.Helper()
	parts := map[string]string{}
	mr := multipart.NewReader(body, boundary)
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return parts
		}
		mustNoErr(t, "read the next report part", err)
		b, err := io.ReadAll(p)
		mustNoErr(t, "read the report part body", err)
		ct, _, err := mime.ParseMediaType(p.Header.Get("Content-Type"))
		mustNoErr(t, "parse part Content-Type", err)
		parts[ct] = string(b)
	}
}

// TestBounceDeliversToSenderInbox proves the bounce, filed through the local
// delivery path, lands in the sender's mailbox, the path the relay uses so a
// failed external send is reported to the user, not lost silently.
func TestBounceDeliversToSenderInbox(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	accounts := directory.StaticAccounts{"alice@local": {MailboxPath: mbox}}

	raw, err := Bounce("mail.hermex.test", "alice@local", "bob@remote", "host unreachable", time.Now())
	if err != nil {
		t.Fatalf("bounce does not build: %v", err)
	}
	unresolved, err := Deliver(accounts, "", []string{"alice@local"}, raw, time.Now())
	if err != nil {
		t.Fatalf("deliver bounce: %v", err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("the bounce sender did not resolve locally: %v", unresolved)
	}

	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	inbox := int64(mapi.PrivateFIDInbox)
	msgs, err := st.ListMessages(inbox)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("sender inbox has %d messages, want the bounce", len(msgs))
	}
	got, err := st.GetMessageRaw(inbox, msgs[0].UID)
	if err != nil {
		t.Fatal(err)
	}
	env, err := hmime.ParseEnvelope(got)
	if err != nil {
		t.Fatalf("parse delivered bounce: %v", err)
	}
	if env.Subject != "Undelivered Mail Returned to Sender" {
		t.Errorf("delivered bounce subject = %q", env.Subject)
	}
}

func TestSuccessDelayAndRequireTLSReports(t *testing.T) {
	when := time.Unix(1_700_000_000, 0).UTC()
	reqRaw, err := BounceRequireTLS("mail.hermex.test", "alice@local", "bob@remote", "remote lacks REQUIRETLS", when)
	mustNoErr(t, "build requiretls bounce", err)
	assertReportFields(t, reqRaw, "failed", "5.7.30", "", "")

	succRaw, err := SuccessDSN("mail.hermex.test", "alice@local", "bob@remote", "delivered via TLS", "env-1", "rfc822;bob@remote", when)
	mustNoErr(t, "build success dsn", err)
	assertReportFields(t, succRaw, "delivered", "2.1.5", "env-1", "rfc822;bob@remote")

	delRaw, err := DelayDSN("mail.hermex.test", "alice@local", "bob@remote", "451 temporary error", "env-2", "rfc822;bob@remote", when)
	mustNoErr(t, "build delay dsn", err)
	assertReportFields(t, delRaw, "delayed", "4.0.0", "env-2", "rfc822;bob@remote")
}

func assertReportFields(t *testing.T, raw []byte, action, status, envid, orcpt string) {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	mustNoErr(t, "parse DSN report", err)
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mustNoErr(t, "parse DSN Content-Type", err)
	wantEq(t, "media type", mediaType, "multipart/report")
	parts := reportParts(t, msg.Body, params["boundary"])
	ds := parts["message/delivery-status"]
	wantContains(t, "Action", ds, "Action: "+action)
	wantContains(t, "Status", ds, "Status: "+status)
	if envid != "" {
		wantContains(t, "Original-Envelope-Id", ds, "Original-Envelope-Id: "+envid)
	}
	if orcpt != "" {
		wantContains(t, "Original-Recipient", ds, "Original-Recipient: "+orcpt)
	}
}
