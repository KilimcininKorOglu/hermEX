package directory

import (
	"strings"
	"testing"
)

func TestMobilePushConfigInheritanceAndSecretWrap(t *testing.T) {
	d, db := freshDirectory(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	root := t.TempDir()
	domID, _, _ := seedDomainOnDisk(t, d, root, "push.test")

	gCfg := DefaultMobilePushConfig(MobilePushScopeGlobal, 0)
	gCfg.Enabled = true
	gCfg.APNSEnabled = true
	gCfg.APNSTeamID = "TEAM123456"
	gCfg.APNSKeyID = "KEY1234567"
	gCfg.APNSTopic = "com.example.mail"
	gCfg.APNSPrivateKeyPEM = "-----BEGIN " + "PRIVATE KEY-----\nDUMMY_UNIT_TEST_VALUE\n-----END " + "PRIVATE KEY-----"
	gCfg.FCMEnabled = true
	gCfg.FCMProjectID = "hermex-proj"
	gCfg.FCMServiceAccount = `{"client_email":"a@b.iam","private_key":"k"}`
	gCfg.UnifiedPushEnabled = true
	saved, err := d.UpsertMobilePushConfig(gCfg)
	mustNoErr(t, "upsert global mobile push config", err)
	wantEq(t, "global enabled", saved.Enabled, true)
	wantEq(t, "global payload default", saved.PayloadMode, MobilePushPayloadWakeup)

	var rawStored string
	mustNoErr(t, "read wrapped apns key", db.QueryRow(
		`SELECT apns_private_key_pem FROM mobile_push_configs WHERE scope_type = 'global'`,
	).Scan(&rawStored))
	if !strings.HasPrefix(rawStored, wrapPrefix) {
		t.Fatalf("expected wrapped key prefix, got %q", rawStored)
	}

	// Updating without resending secrets must keep the stored secrets intact.
	gCfg.APNSPrivateKeyPEM = ""
	gCfg.FCMServiceAccount = ""
	gCfg.CoalesceSeconds = 8
	updated, err := d.UpsertMobilePushConfig(gCfg)
	mustNoErr(t, "update global without secrets", err)
	wantEq(t, "coalesce updated", updated.CoalesceSeconds, 8)
	wantEq(t, "apns secret kept", updated.HasAPNSPrivateKey, true)
	wantEq(t, "fcm secret kept", updated.HasFCMServiceAcct, true)

	redacted := updated.Redacted()
	wantEq(t, "redacted apns key empty", redacted.APNSPrivateKeyPEM, "")
	wantEq(t, "redacted fcm sa empty", redacted.FCMServiceAccount, "")

	eff, err := d.ResolveEffectiveMobilePushConfig(domID)
	mustNoErr(t, "resolve inherited config", err)
	wantEq(t, "inherited coalesce", eff.CoalesceSeconds, 8)

	domCfg := DefaultMobilePushConfig(MobilePushScopeDomain, domID)
	domCfg.Enabled = true
	domCfg.PayloadMode = MobilePushPayloadPreview
	domCfg.APNSEnabled = true
	domCfg.APNSTopic = "com.custom.mail"
	domCfg.UnifiedPushEnabled = true
	_, err = d.UpsertMobilePushConfig(domCfg)
	mustNoErr(t, "upsert domain override", err)
	eff2, err := d.ResolveEffectiveMobilePushConfig(domID)
	mustNoErr(t, "resolve domain override", err)
	wantEq(t, "domain override mode", eff2.PayloadMode, MobilePushPayloadPreview)
	wantEq(t, "domain override topic", eff2.APNSTopic, "com.custom.mail")

	deleted, err := d.DeleteMobilePushConfig(domID)
	mustNoErr(t, "delete domain override", err)
	wantEq(t, "domain override deleted", deleted, true)
	eff3, err := d.ResolveEffectiveMobilePushConfig(domID)
	mustNoErr(t, "resolve fallback after delete", err)
	wantEq(t, "fallback mode", eff3.PayloadMode, MobilePushPayloadWakeup)
}

func TestMobilePushDevicesCoalescingPrivacyAndDeadToken(t *testing.T) {
	d, _ := freshDirectory(t)
	root := t.TempDir()
	domID, _, _ := seedDomainOnDisk(t, d, root, "dev.test")
	seedUser(t, d, root, "alice@dev.test", "pw-alice-123")
	seedUser(t, d, root, "bob@dev.test", "pw-bob-12345")

	cfg := DefaultMobilePushConfig(MobilePushScopeGlobal, 0)
	cfg.Enabled = true
	cfg.PayloadMode = MobilePushPayloadWakeup
	cfg.MaxDevicesPerUser = 2
	cfg.CoalesceSeconds = 5
	cfg.APNSEnabled = true
	cfg.UnifiedPushEnabled = true
	_, err := d.UpsertMobilePushConfig(cfg)
	mustNoErr(t, "save config", err)

	dev1, err := d.UpsertMobilePushDevice(MobilePushDevice{
		DomainID:    domID,
		Username:    "alice@dev.test",
		Provider:    MobilePushProviderUnifiedPush,
		Protocol:    MobilePushProtocolWebmail,
		DeviceName:  "Alice Phone",
		DeviceToken: "https://ntfy.example.com/alice-1",
	})
	mustNoErr(t, "register dev1", err)
	_, err = d.UpsertMobilePushDevice(MobilePushDevice{
		DomainID:    domID,
		Username:    "alice@dev.test",
		Provider:    MobilePushProviderAPNs,
		Protocol:    MobilePushProtocolIMAPXApple,
		DeviceName:  "Alice iPhone",
		DeviceToken: "0123456789abcdef0123456789abcdef",
		AccountID:   "acc-1",
	})
	mustNoErr(t, "register dev2", err)

	_, limErr := d.UpsertMobilePushDevice(MobilePushDevice{
		DomainID:    domID,
		Username:    "alice@dev.test",
		Provider:    MobilePushProviderUnifiedPush,
		DeviceToken: "https://ntfy.example.com/alice-3",
	})
	if limErr == nil {
		t.Fatal("expected max_devices_per_user error")
	}

	// IDOR guard: bob must not be able to delete alice's device.
	deletedBob, err := d.DeleteUserMobilePushDevice("bob@dev.test", dev1.ID)
	mustNoErr(t, "bob delete attempt", err)
	wantEq(t, "bob delete denied", deletedBob, false)

	// Two notifications for the same mailbox coalesce into one pending row with zero PII.
	n1, err := d.EnqueueMobilePushNotification("alice@dev.test", "INBOX", "secret@sender.test", "Confidential", 1, 1000)
	mustNoErr(t, "enqueue 1", err)
	wantEq(t, "enqueued count 1", n1, 2)
	n2, err := d.EnqueueMobilePushNotification("alice@dev.test", "INBOX", "other@sender.test", "More secret", 2, 1001)
	mustNoErr(t, "enqueue 2", err)
	wantEq(t, "enqueued count 2", n2, 2)

	due, err := d.ListDueMobilePushDeliveries(1006, 10)
	mustNoErr(t, "list due", err)
	wantEq(t, "coalesced rows", len(due), 2)
	for i := range due {
		wantEq(t, "coalesced count", due[i].CoalescedCount, 2)
		wantEq(t, "unread count", due[i].UnreadCount, 2)
		wantEq(t, "wakeup sender blank", due[i].PreviewSender, "")
		wantEq(t, "wakeup subject blank", due[i].PreviewSubject, "")
	}

	mustNoErr(t, "mark dead token", d.MarkMobilePushDeadToken(due[0].ID, due[0].DeviceID, 1, 410, "gone", "Gone", 1010))
	after, found, err := d.GetMobilePushDevice(due[0].DeviceID)
	mustNoErr(t, "reload device", err)
	wantEq(t, "device found", found, true)
	wantEq(t, "device inactive", after.Active, false)
	wantEq(t, "device status invalid", after.Status, MobilePushDeviceInvalid)

	pruned, err := d.PruneInvalidMobilePushDevices(domID)
	mustNoErr(t, "prune invalid", err)
	wantEq(t, "pruned invalid count", pruned, int64(1))
}
