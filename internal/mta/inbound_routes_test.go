package mta

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/smtp"
)

type fakeInboundRouteAccounts struct {
	directory.StaticAccounts
	routes     map[string][]directory.InboundRoute
	deliveries []directory.InboundRouteDelivery
	atts       []directory.InboundRouteAttachment
	signingKey []byte
}

func (f *fakeInboundRouteAccounts) DomainScope(domain string) (int64, int64, bool, error) {
	if domain == "acme.test" {
		return 1, 1, true, nil
	}
	return 0, 0, false, nil
}

func (f *fakeInboundRouteAccounts) ListActiveInboundRoutesForDomain(domain string) ([]directory.InboundRoute, error) {
	return f.routes[strings.ToLower(domain)], nil
}

func (f *fakeInboundRouteAccounts) EnqueueInboundRouteDelivery(deliv directory.InboundRouteDelivery) (int64, string, error) {
	f.deliveries = append(f.deliveries, deliv)
	return int64(len(f.deliveries)), deliv.DeliveryUID, nil
}

func (f *fakeInboundRouteAccounts) StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error {
	f.atts = append(f.atts, att)
	return nil
}

func (f *fakeInboundRouteAccounts) InboundAttachmentSigningKey() ([]byte, bool) {
	return f.signingKey, len(f.signingKey) > 0
}

type inboundSpamScorer struct {
	score int
	spam  bool
}

func (s inboundSpamScorer) Score(_ antispam.Input) antispam.Verdict {
	return antispam.Verdict{Score: s.score, Spam: s.spam}
}

func TestInboundRouteConsumeVirtualAndCopySMTP(t *testing.T) {
	root := t.TempDir()
	aliceBox := filepath.Join(root, "alice")
	accs := &fakeInboundRouteAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceBox},
		},
		routes: map[string][]directory.InboundRoute{
			"acme.test": {
				{
					ID: 1, DomainID: 1, DomainName: "acme.test", Name: "Tickets",
					RecipientPattern: "support+ticket@acme.test", DeliveryMode: directory.InboundDeliveryModeConsume,
					SkipSpam: true, Template: directory.InboundTemplateGeneric, AttachmentMode: directory.InboundAttachMetadataOnly,
					Enabled: true, MaxAttempts: 5,
				},
				{
					ID: 2, DomainID: 1, DomainName: "acme.test", Name: "Alice Copy",
					RecipientPattern: "alice@acme.test", DeliveryMode: directory.InboundDeliveryModeCopy,
					SkipSpam: true, Template: directory.InboundTemplateGeneric, AttachmentMode: directory.InboundAttachMetadataOnly,
					Enabled: true, MaxAttempts: 5,
				},
			},
		},
	}
	sess := &session{accounts: accs, from: "customer@remote.test"}
	if err := sess.Rcpt("support+ticket@acme.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("virtual consume Rcpt rejected: %v", err)
	}
	if err := sess.Rcpt("alice@acme.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("copy Rcpt rejected: %v", err)
	}
	raw := "From: customer@remote.test\r\nTo: support+ticket@acme.test\r\nSubject: Ticket #1\r\n\r\nHelp me\r\n"
	if err := sess.Data(strings.NewReader(raw)); err != nil {
		t.Fatalf("Data: %v", err)
	}
	if len(accs.deliveries) != 2 {
		t.Fatalf("enqueued deliveries = %d, want 2 (virtual consume + alice copy)", len(accs.deliveries))
	}
	if n := inboxCount(t, aliceBox); n != 1 {
		t.Fatalf("alice inbox = %d, want 1", n)
	}
}

func TestInboundRouteSkipSpamAndSubmissionConsume(t *testing.T) {
	root := t.TempDir()
	aliceBox := filepath.Join(root, "alice")
	accs := &fakeInboundRouteAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceBox},
		},
		routes: map[string][]directory.InboundRoute{
			"acme.test": {
				{
					ID: 3, DomainID: 1, DomainName: "acme.test", Name: "Invoices",
					RecipientPattern: "invoices@acme.test", DeliveryMode: directory.InboundDeliveryModeConsume,
					SkipSpam: true, Template: directory.InboundTemplateERPInvoice, AttachmentMode: directory.InboundAttachMetadataOnly,
					Enabled: true, MaxAttempts: 5,
				},
			},
		},
	}
	spamSess := &session{accounts: accs, from: "spam@remote.test", scorer: inboundSpamScorer{score: 99, spam: true}}
	if err := spamSess.Rcpt("invoices@acme.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt invoices: %v", err)
	}
	if err := spamSess.Data(strings.NewReader("From: spam@remote.test\r\nSubject: Spam\r\n\r\nBuy now\r\n")); err != nil {
		t.Fatalf("Data spam: %v", err)
	}
	if len(accs.deliveries) != 0 {
		t.Fatalf("expected spam skipped, got %d deliveries", len(accs.deliveries))
	}
	unres, err := DeliverAndRelay(accs, nil, "alice@acme.test", []string{"invoices@acme.test"}, []byte("From: alice@acme.test\r\nTo: invoices@acme.test\r\nSubject: INV-9\r\n\r\nAttached"), time.Now())
	if err != nil || len(unres) != 0 {
		t.Fatalf("DeliverAndRelay consume = (%v, %v)", unres, err)
	}
	if len(accs.deliveries) != 1 || accs.deliveries[0].Recipient != "invoices@acme.test" {
		t.Fatalf("expected 1 submission delivery, got %+v", accs.deliveries)
	}
}
