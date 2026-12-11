package directory

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func seedWebhookTestDomain(t *testing.T, d *SQLDirectory, name string) int64 {
	t.Helper()
	domID, err := d.CreateDomain(name, t.TempDir())
	if err != nil || domID <= 0 {
		t.Fatalf("CreateDomain(%q) = %d, %v", name, domID, err)
	}
	return domID
}

func mustWebhook(t *testing.T, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
}

func setupWebhookTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	d, rawDB := setupObsDir(t)
	if rawDB == nil {
		t.Fatal("nil raw db")
	}
	return d
}

func TestWebhookSubscriptionCRUDAndSecretRotation(t *testing.T) {
	d := setupWebhookTestDir(t)
	domID := seedWebhookTestDomain(t, d, "hookdom.test")

	subID, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "Dom Hook", ScopeType: WebhookScopeDomain, DomainID: domID,
		URL: "https://hooks.example.com/wh", Secret: "whsec_dGVzdHNlY3JldDE=",
		Events: []string{"mail.*", "dlp.violation"}, CustomHeaders: "X-Env: prod",
		Enabled: true, IncludeSubject: true, MaxAttempts: 3,
	})
	mustWebhook(t, err, "CreateWebhookSubscription")
	got, ok, err := d.GetWebhookSubscription(subID)
	mustWebhook(t, err, "GetWebhookSubscription")
	if !ok || got.Secret != "whsec_dGVzdHNlY3JldDE=" || got.DomainName != "hookdom.test" {
		t.Fatalf("GetWebhookSubscription = %+v, ok=%t", got, ok)
	}
	assertWebhookUpdateAndRotate(t, d, subID, domID)
}

func assertWebhookUpdateAndRotate(t *testing.T, d *SQLDirectory, subID, domID int64) {
	t.Helper()
	updated, err := d.UpdateWebhookSubscription(WebhookSubscription{
		ID: subID, Name: "Dom Hook V2", ScopeType: WebhookScopeDomain, DomainID: domID,
		URL: "https://hooks.example.com/v2", Events: []string{"*"}, Enabled: true,
	})
	mustWebhook(t, err, "UpdateWebhookSubscription")
	if !updated {
		t.Fatal("UpdateWebhookSubscription returned false")
	}
	got2, ok2, err := d.GetWebhookSubscription(subID)
	mustWebhook(t, err, "GetWebhookSubscription after update")
	if !ok2 || got2.Secret != "whsec_dGVzdHNlY3JldDE=" || got2.CustomHeaders != "X-Env: prod" {
		t.Fatalf("empty secrets not preserved on update: %+v ok=%t", got2, ok2)
	}
	rotExp := time.Now().Add(24 * time.Hour).Unix()
	rotOK, rErr := d.RotateWebhookSecret(subID, "whsec_dGVzdHNlY3JldDI=", rotExp)
	mustWebhook(t, rErr, "RotateWebhookSecret")
	if !rotOK {
		t.Fatal("RotateWebhookSecret returned false")
	}
	rotGot, ok3, err := d.GetWebhookSubscription(subID)
	mustWebhook(t, err, "GetWebhookSubscription after rotate")
	if !ok3 || rotGot.Secret != "whsec_dGVzdHNlY3JldDI=" || rotGot.PrevSecret != "whsec_dGVzdHNlY3JldDE=" || !rotGot.PrevSecretActive {
		t.Fatalf("rotated secret state wrong: %+v", rotGot)
	}
}

func TestWebhookEnqueueScopePatternAndIncludeSubject(t *testing.T) {
	d := setupWebhookTestDir(t)
	domA := seedWebhookTestDomain(t, d, "alpha-wh.test")
	domB := seedWebhookTestDomain(t, d, "beta-wh.test")

	subNoSubj, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "Global No Subj", ScopeType: WebhookScopeGlobal, URL: "https://hooks.example.com/g",
		Secret: "whsec_a2V5MQ==", Events: []string{"dlp.*"}, Enabled: true, IncludeSubject: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	subDomA, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "DomA Subj", ScopeType: WebhookScopeDomain, DomainID: domA, URL: "https://hooks.example.com/a",
		Secret: "whsec_a2V5Mg==", Events: []string{"dlp.violation"}, Enabled: true, IncludeSubject: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "DomB Only", ScopeType: WebhookScopeDomain, DomainID: domB, URL: "https://hooks.example.com/b",
		Secret: "whsec_a2V5Mw==", Events: []string{"*"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	n, err := d.EnqueueWebhookEvent(WebhookEvent{
		EventType: WebhookEventDLPViolation, DomainID: domA, DomainName: "alpha-wh.test",
		Actor: "alice@alpha-wh.test", Subject: "Secret Payroll", Data: map[string]any{"action": "quarantine"},
	})
	if err != nil || n != 2 {
		t.Fatalf("EnqueueWebhookEvent = (%d, %v), want 2", n, err)
	}
	deliveries, err := d.ListDueWebhookDeliveries(time.Now().Unix()+10, 20)
	if err != nil || len(deliveries) != 2 {
		t.Fatalf("ListDueWebhookDeliveries = (%d, %v), want 2", len(deliveries), err)
	}
	assertSubjectPolicyPerDelivery(t, deliveries, subNoSubj, subDomA)
}

func assertSubjectPolicyPerDelivery(t *testing.T, deliveries []WebhookDelivery, subNoSubj, subDomA int64) {
	t.Helper()
	for idx := range deliveries {
		deliv := deliveries[idx]
		var env map[string]any
		if err := json.Unmarshal([]byte(deliv.PayloadJSON), &env); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		dataMap, ok := env["data"].(map[string]any)
		if !ok {
			t.Fatalf("missing data map in payload: %v", env)
		}
		if deliv.SubscriptionID == subNoSubj && dataMap["subject"] != nil {
			t.Fatalf("subscription %d with IncludeSubject=false leaked subject: %s", subNoSubj, deliv.PayloadJSON)
		}
		if deliv.SubscriptionID == subDomA && !strings.EqualFold(dataMap["subject"].(string), "Secret Payroll") {
			t.Fatalf("subscription %d with IncludeSubject=true missing subject: %s", subDomA, deliv.PayloadJSON)
		}
	}
}

func TestWebhookRetryDeadLetterAutoPauseAndReplay(t *testing.T) {
	d := setupWebhookTestDir(t)
	subID, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "DLQ Test", ScopeType: WebhookScopeGlobal, URL: "https://hooks.example.com/dlq",
		Secret: "whsec_ZGxx", Events: []string{"*"}, Enabled: true, MaxAttempts: 2,
	})
	mustWebhook(t, err, "CreateWebhookSubscription")
	_, enqErr := d.EnqueueWebhookEvent(WebhookEvent{
		EventType: WebhookEventMailBounced, Actor: "postmaster@t.test", Data: map[string]any{"recipient": "bad@ext.test"},
	})
	mustWebhook(t, enqErr, "EnqueueWebhookEvent")
	due, err := d.ListDueWebhookDeliveries(time.Now().Unix()+5, 10)
	mustWebhook(t, err, "ListDueWebhookDeliveries")
	if len(due) != 1 {
		t.Fatalf("due = %d, want 1", len(due))
	}
	now := time.Now().Unix()
	mustWebhook(t, d.MarkWebhookDeliveryRetry(due[0].ID, subID, 1, 503, now+30, "upstream 503", "busy", now), "MarkRetry")
	mustWebhook(t, d.MarkWebhookDeliveryDeadLetter(due[0].ID, subID, 2, 500, "still failing", "err", 2, "", now+35), "MarkDeadLetter")
	assertDeadLetterReplayFlow(t, d, subID, now)
}

func assertDeadLetterReplayFlow(t *testing.T, d *SQLDirectory, subID, now int64) {
	t.Helper()
	sub, found, err := d.GetWebhookSubscription(subID)
	mustWebhook(t, err, "GetWebhookSubscription")
	if !found || !sub.Paused || sub.ConsecutiveFailures != 2 {
		t.Fatalf("expected subscription auto-paused at threshold 2: %+v ok=%t", sub, found)
	}
	replayed, err := d.ReplaySubscriptionDeadLetters(subID, now+40)
	mustWebhook(t, err, "ReplaySubscriptionDeadLetters")
	if replayed != 1 {
		t.Fatalf("replayed = %d, want 1", replayed)
	}
	resumed, err := d.SetWebhookPaused(subID, false, "")
	mustWebhook(t, err, "SetWebhookPaused")
	if !resumed {
		t.Fatal("SetWebhookPaused returned false")
	}
	dueAfter, err := d.ListDueWebhookDeliveries(now+45, 10)
	mustWebhook(t, err, "ListDueWebhookDeliveries after replay")
	if len(dueAfter) != 1 {
		t.Fatalf("dueAfter = %d, want 1", len(dueAfter))
	}
}

func TestDirectoryMutationsEmitWebhookEvents(t *testing.T) {
	d := setupWebhookTestDir(t)
	_, err := d.CreateWebhookSubscription(WebhookSubscription{
		Name: "All Events", ScopeType: WebhookScopeGlobal, URL: "https://hooks.example.com/all",
		Secret: "whsec_YWxs", Events: []string{"*"}, Enabled: true,
	})
	mustWebhook(t, err, "CreateWebhookSubscription")

	domID := seedWebhookTestDomain(t, d, "emit.test")
	_, uErr := d.CreateUser("alice@emit.test", "StrongPass!123", t.TempDir())
	mustWebhook(t, uErr, "CreateUser")
	_, pwErr := d.SetPassword("alice@emit.test", "StrongPass!456")
	mustWebhook(t, pwErr, "SetPassword")
	_, incErr := d.RecordDLPIncident(DLPIncident{
		RuleID: 1, RuleName: "CC", ScopeType: RuleScopeDomain, ScopeID: domID,
		DomainID: domID, Direction: RuleDirOutbound, Action: DLPActionBlock,
		Sender: "alice@emit.test", Recipients: []string{"ext@other.test"}, Subject: "Tax", TotalMatches: 1,
	})
	mustWebhook(t, incErr, "RecordDLPIncident")
	qID, qErr := d.QuarantineMessage(QuarantineEntry{
		Direction: "inbound", MailFrom: "bad@ext.test", Recipients: []string{"alice@emit.test"},
		Subject: "EICAR", VirusName: "Eicar-Test", DomainID: domID, CreatedAt: time.Now().Unix(),
	})
	mustWebhook(t, qErr, "QuarantineMessage")
	_, relErr := d.DecideAVQuarantine(qID, AVStatusHeld, AVStatusReleased, "admin@emit.test", "ok", time.Now().Unix())
	mustWebhook(t, relErr, "DecideAVQuarantine")
	mustWebhook(t, d.RecordSpamVerdict(SpamVerdict{Time: time.Now().Unix(), MailFrom: "spam@ext.test", Score: 12, Spam: true, Reasons: "RBL"}), "RecordSpamVerdict")
	_, delErr := d.DeleteUser("alice@emit.test", false)
	mustWebhook(t, delErr, "DeleteUser")

	delivs, err := d.ListWebhookDeliveries(WebhookDeliveryFilter{All: true, Limit: 50})
	mustWebhook(t, err, "ListWebhookDeliveries")
	seen := map[string]bool{}
	for idx := range delivs {
		seen[delivs[idx].EventType] = true
	}
	assertSeenEvents(t, seen, []string{
		WebhookEventDirectoryDomainCreated,
		WebhookEventDirectoryUserCreated,
		WebhookEventDirectoryUserPasswordChange,
		WebhookEventDLPViolation,
		WebhookEventQuarantineAVHeld,
		WebhookEventQuarantineAVReleased,
		WebhookEventQuarantineSpamHeld,
		WebhookEventDirectoryUserDeleted,
	})
}

func assertSeenEvents(t *testing.T, seen map[string]bool, want []string) {
	t.Helper()
	for idx := range want {
		if !seen[want[idx]] {
			t.Errorf("missing expected emitted webhook event %q (got=%v)", want[idx], seen)
		}
	}
}
