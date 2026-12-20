package directory

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

func TestInboundRouteLifecycleAndOutbox(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	d.SetKeySecret([]byte("inbound-test-key-secret-32-bytes"))
	domID, err := d.CreateDomain("route.test", filepath.Join(t.TempDir(), "dom"))
	mustNoErr(t, "CreateDomain", err)
	assertInboundRouteValidation(t, d, domID)
	routeID := createAndVerifyInboundRoute(t, d, domID)
	assertInboundRouteOutboxAndDLQ(t, d, domID, routeID)
	assertInboundRouteAttachments(t, d, routeID)
}

func assertInboundRouteValidation(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	badCases := []InboundRoute{
		{DomainID: 0, Name: "NoDom", RecipientPattern: "a@route.test", TargetURL: "https://ex.test", Secret: "s"},
		{DomainID: domID, Name: "BadMode", RecipientPattern: "a@route.test", DeliveryMode: "drop", TargetURL: "https://ex.test", Secret: "s"},
		{DomainID: domID, Name: "BadTpl", RecipientPattern: "a@route.test", Template: "slack", TargetURL: "https://ex.test", Secret: "s"},
		{DomainID: domID, Name: "BadAtt", RecipientPattern: "a@route.test", AttachmentMode: "ftp", TargetURL: "https://ex.test", Secret: "s"},
		{DomainID: domID, Name: "NoSec", RecipientPattern: "a@route.test", TargetURL: "https://ex.test"},
	}
	for i := range badCases {
		if _, err := d.CreateInboundRoute(badCases[i]); err == nil {
			t.Fatalf("case %d (%s): expected validation error", i, badCases[i].Name)
		}
	}
	if _, ok := d.InboundAttachmentSigningKey(); !ok {
		t.Fatal("expected signing key when key_secret is set")
	}
}

func createAndVerifyInboundRoute(t *testing.T, d *SQLDirectory, domID int64) int64 {
	t.Helper()
	id, err := d.CreateInboundRoute(InboundRoute{
		DomainID: domID, Name: "Support Jira", RecipientPattern: "support+ticket@route.test",
		DeliveryMode: InboundDeliveryModeConsume, SkipSpam: true, Priority: 10,
		TargetURL: "https://jira.example.com/rest/api/3/issue", Template: InboundTemplateJiraIssue,
		TemplateConfig: `{"project_key":"SUP"}`, AttachmentMode: InboundAttachSignedURL,
		Secret: "whsec_primary", AuthHeader: "Authorization: Bearer tok1",
		CustomHeaders: "X-Team: support", Enabled: true,
	})
	mustNoErr(t, "CreateInboundRoute", err)
	got, found, err := d.GetInboundRoute(id)
	mustNoErr(t, "GetInboundRoute", err)
	wantEq(t, "route found", found, true)
	wantEq(t, "domain resolved", got.DomainName, "route.test")
	wantEq(t, "auth header decrypted", got.AuthHeader, "Authorization: Bearer tok1")
	wantEq(t, "template config", got.TemplateConfig, `{"project_key":"SUP"}`)

	got.Name = "Support Jira v2"
	got.Secret = ""
	got.AuthHeader = ""
	ok, err := d.UpdateInboundRoute(got)
	mustNoErr(t, "UpdateInboundRoute", err)
	wantEq(t, "update ok", ok, true)
	after, found, err := d.GetInboundRoute(id)
	mustNoErr(t, "GetInboundRoute after update", err)
	wantEq(t, "found after update", found, true)
	wantEq(t, "preserved secret", after.Secret, "whsec_primary")
	wantEq(t, "preserved auth", after.AuthHeader, "Authorization: Bearer tok1")

	exp := time.Now().Add(time.Hour).Unix()
	ok, err = d.RotateInboundRouteSecret(id, "whsec_next", exp)
	mustNoErr(t, "RotateInboundRouteSecret", err)
	wantEq(t, "rotate ok", ok, true)
	rot, found, err := d.GetInboundRoute(id)
	mustNoErr(t, "GetInboundRoute rotated", err)
	wantEq(t, "rot found", found, true)
	wantEq(t, "rot secret", rot.Secret, "whsec_next")
	wantEq(t, "rot prev", rot.PrevSecret, "whsec_primary")
	wantEq(t, "rot active", rot.PrevSecretActive, true)
	return id
}

func assertInboundRouteOutboxAndDLQ(t *testing.T, d *SQLDirectory, domID, routeID int64) {
	t.Helper()
	now := time.Now().Unix()
	active, err := d.ListActiveInboundRoutesForDomain("route.test")
	mustNoErr(t, "ListActiveInboundRoutesForDomain", err)
	wantEq(t, "active count", len(active), 1)

	delivID, uid, err := d.EnqueueInboundRouteDelivery(InboundRouteDelivery{
		RouteID: routeID, DomainID: domID, DomainName: "route.test",
		Recipient: "support+ticket@route.test", EnvelopeFrom: "user@remote.test",
		Subject: "Need help", Template: InboundTemplateJiraIssue,
		DeliveryMode: InboundDeliveryModeConsume, PayloadJSON: `{"ok":true}`,
		MaxAttempts: 3, OccurredAt: now,
	})
	mustNoErr(t, "EnqueueInboundRouteDelivery", err)
	if uid == "" {
		t.Fatal("expected generated delivery uid")
	}
	due, err := d.ListDueInboundRouteDeliveries(now+1, 10)
	mustNoErr(t, "ListDueInboundRouteDeliveries", err)
	wantEq(t, "due len", len(due), 1)

	err = d.MarkInboundRouteDeliveryDeadLetter(delivID, routeID, 1, 410, "gone", "bye", DefaultInboundAutoPause, "HTTP 410 Gone", now)
	mustNoErr(t, "MarkInboundRouteDeliveryDeadLetter", err)
	pausedRoute, found, err := d.GetInboundRoute(routeID)
	mustNoErr(t, "GetInboundRoute paused", err)
	wantEq(t, "paused found", found, true)
	wantEq(t, "auto paused", pausedRoute.Paused, true)

	replayed, err := d.ReplayInboundRouteDeadLetters(routeID, now)
	mustNoErr(t, "ReplayInboundRouteDeadLetters", err)
	wantEq(t, "replayed count", replayed, int64(1))
	ok, err := d.SetInboundRoutePaused(routeID, false, "")
	mustNoErr(t, "SetInboundRoutePaused false", err)
	wantEq(t, "resume ok", ok, true)
	due, err = d.ListDueInboundRouteDeliveries(now+1, 10)
	mustNoErr(t, "ListDue after replay", err)
	wantEq(t, "due after replay", len(due), 1)

	err = d.MarkInboundRouteDeliverySuccess(delivID, routeID, 201, `{"id":"SUP-1"}`, now)
	mustNoErr(t, "MarkInboundRouteDeliverySuccess", err)
	pruned, err := d.PruneInboundRouteDeliveriesBefore(now + 10)
	mustNoErr(t, "PruneInboundRouteDeliveriesBefore", err)
	wantEq(t, "pruned count", pruned, int64(1))
}

func assertInboundRouteAttachments(t *testing.T, d *SQLDirectory, routeID int64) {
	t.Helper()
	now := time.Now().Unix()
	payload := []byte("PDF-BINARY-CONTENT")
	err := d.StoreInboundRouteAttachment(InboundRouteAttachment{
		UID: "iatt_1", RouteID: routeID, DeliveryUID: "inb_1",
		Filename: "invoice.pdf", ContentType: "application/pdf",
		SizeBytes: int64(len(payload)), SHA256Hex: "deadbeef",
		Data: payload, ExpiresAt: now - 5, CreatedAt: now - 10,
	})
	mustNoErr(t, "StoreInboundRouteAttachment", err)
	got, found, err := d.GetInboundRouteAttachment("iatt_1")
	mustNoErr(t, "GetInboundRouteAttachment", err)
	wantEq(t, "att found", found, true)
	if !bytes.Equal(got.Data, payload) {
		t.Fatalf("decrypted attachment = %q, want %q", got.Data, payload)
	}
	removed, err := d.PruneExpiredInboundRouteAttachments(now)
	mustNoErr(t, "PruneExpiredInboundRouteAttachments", err)
	wantEq(t, "expired attachments removed", removed, int64(1))
	_, found, err = d.GetInboundRouteAttachment("iatt_1")
	mustNoErr(t, "GetInboundRouteAttachment after prune", err)
	wantEq(t, "att pruned", found, false)
	delOK, err := d.DeleteInboundRoute(routeID)
	mustNoErr(t, "DeleteInboundRoute", err)
	wantEq(t, "delete route ok", delOK, true)
}
