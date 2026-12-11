package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeMTAWebhookDir struct {
	directory.StaticAccounts
	domains map[string]int64
	events  []directory.WebhookEvent
}

func (f *fakeMTAWebhookDir) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	id, ok := f.domains[domain]
	return id, 0, ok, nil
}

func (f *fakeMTAWebhookDir) EmitWebhookEvent(ev directory.WebhookEvent) {
	f.events = append(f.events, ev)
}

func mustSetupMTAWebhookDir(t *testing.T) (string, *fakeMTAWebhookDir) {
	t.Helper()
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	dir := &fakeMTAWebhookDir{
		StaticAccounts: directory.StaticAccounts{"alice@wh.test": {MailboxPath: mbox}},
		domains:        map[string]int64{"wh.test": 42},
	}
	return mbox, dir
}

func assertSpamHeldOnJunkDelivery(t *testing.T, dir *fakeMTAWebhookDir, mbox string, raw []byte) {
	t.Helper()
	dir.events = nil
	if err := fileDelivery(dir, "spam@ext.test", "alice@wh.test", mbox, raw, raw, time.Unix(1700000100, 0), int64(mapi.PrivateFIDJunk)); err != nil {
		t.Fatal(err)
	}
	if len(dir.events) != 2 || dir.events[1].EventType != directory.WebhookEventQuarantineSpamHeld {
		t.Fatalf("expected inbound + spam held webhooks on Junk filing, got %+v", dir.events)
	}
}

func TestMTAInboundDeliveryAndSpamWebhookEvents(t *testing.T) {
	mbox, dir := mustSetupMTAWebhookDir(t)
	raw := []byte("From: bob@ext.test\r\nTo: alice@wh.test\r\nSubject: Invoice 99\r\nMessage-ID: <m99@ext.test>\r\n\r\nhi\r\n")
	unres, err := Deliver(dir, "bob@ext.test", []string{"alice@wh.test"}, raw, time.Unix(1700000000, 0))
	if err != nil || len(unres) != 0 {
		t.Fatalf("Deliver = (%v, %v)", unres, err)
	}
	if len(dir.events) != 1 || dir.events[0].EventType != directory.WebhookEventMailDeliveredInbound || dir.events[0].DomainID != 42 {
		t.Fatalf("unexpected inbound webhook events: %+v", dir.events)
	}
	assertSpamHeldOnJunkDelivery(t, dir, mbox, raw)
}
