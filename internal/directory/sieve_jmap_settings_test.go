package directory

import (
	"slices"
	"testing"
)

func TestSieveAndJMAPSettingsRoundTripAndValidation(t *testing.T) {
	d := freshSQL(t)

	ss, found, err := d.GetSieveSettings()
	mustNoErr(t, "initial GetSieveSettings", err)
	wantEq(t, "initial sieve found", found, false)
	wantEq(t, "initial sieve rule mode", ss.RuleMode, "")

	for _, bad := range []SieveSettings{
		{RuleMode: "bogus", MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: 10, MaxRedirects: 2},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: -1, MaxScripts: 5, MaxActions: 10, MaxRedirects: 2},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: -1, MaxActions: 10, MaxRedirects: 2},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: -1, MaxRedirects: 2},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: 10, MaxRedirects: -1},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: 10, MaxRedirects: 2, MinVacationSeconds: -1},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: 10, MaxRedirects: 2, MaxVacationSeconds: 3600},
		{RuleMode: SieveRuleModeSieveFirst, MaxScriptBytes: 1024, MaxScripts: 5, MaxActions: 10, MaxRedirects: 2, MinVacationSeconds: 90000, MaxVacationSeconds: 86400},
	} {
		if err := d.SetSieveSettings(bad); err == nil {
			t.Errorf("SetSieveSettings accepted invalid %+v", bad)
		}
	}

	wantSieve := SieveSettings{
		RuleMode:               SieveRuleModeRulesFirst,
		MaxScriptBytes:         131072,
		MaxScripts:             15,
		MaxActions:             24,
		MaxRedirects:           3,
		MinVacationSeconds:     30,
		MaxVacationSeconds:     604800,
		DefaultIMAPSieveScript: "imapsieve-spam",
		ENotifyMaxPerMessage:   DefaultENotifyMaxPerMessage,
	}
	mustNoErr(t, "SetSieveSettings", d.SetSieveSettings(wantSieve))
	gotSieve, found, err := d.GetSieveSettings()
	mustNoErr(t, "GetSieveSettings after save", err)
	wantEq(t, "saved sieve found", found, true)
	wantEq(t, "saved sieve settings", gotSieve, wantSieve)

	for _, bad := range []JMAPSettings{
		{MaxRequestBytes: -1},
		{MaxUploadBytes: -1},
		{MaxConcurrentRequests: -1},
		{MaxCallsInRequest: -1},
		{MaxObjectsInGet: -1},
		{MaxObjectsInSet: -1},
		{MaxSizeBlobSet: -1},
		{MaxPushSubscriptions: -1},
	} {
		if err := d.SetJMAPSettings(bad); err == nil {
			t.Errorf("SetJMAPSettings accepted negative %+v", bad)
		}
	}

	wantJMAP := JMAPSettings{
		MaxRequestBytes:       4 << 20,
		MaxUploadBytes:        25 << 20,
		MaxConcurrentRequests: 6,
		MaxCallsInRequest:     12,
		MaxObjectsInGet:       250,
		MaxObjectsInSet:       100,
		PushEnabled:           true,
		WebSocketEnabled:      true,
		MaxSizeBlobSet:        32 << 20,
		MaxPushSubscriptions:  8,
	}
	mustNoErr(t, "SetJMAPSettings", d.SetJMAPSettings(wantJMAP))
	gotJMAP, found, err := d.GetJMAPSettings()
	mustNoErr(t, "GetJMAPSettings after save", err)
	wantEq(t, "saved jmap found", found, true)
	wantEq(t, "saved jmap settings", gotJMAP, wantJMAP)
}

func TestEffectiveSieveRuleModeDomainOverrideAndInherit(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	domID := mustCreateDomain(t, d, root, "rules.test")

	mode, err := d.EffectiveSieveRuleMode("rules.test")
	mustNoErr(t, "EffectiveSieveRuleMode baseline", err)
	wantEq(t, "baseline mode before global save", mode, DefaultSieveRuleMode)

	mustNoErr(t, "set global sieve_only", d.SetSieveSettings(SieveSettings{
		RuleMode:       SieveRuleModeSieveOnly,
		MaxScriptBytes: DefaultSieveMaxScriptBytes,
		MaxScripts:     DefaultSieveMaxScripts,
		MaxActions:     DefaultSieveMaxActions,
		MaxRedirects:   DefaultSieveMaxRedirects,
	}))
	mode, err = d.EffectiveSieveRuleMode("rules.test")
	mustNoErr(t, "EffectiveSieveRuleMode inherited", err)
	wantEq(t, "domain inherits global sieve_only", mode, SieveRuleModeSieveOnly)

	ok, err := d.UpdateDomain(domID, DomainUpdate{SieveRuleMode: "invalid_mode"})
	if err == nil || ok {
		t.Errorf("UpdateDomain accepted invalid SieveRuleMode (ok=%v err=%v)", ok, err)
	}

	ok, err = d.UpdateDomain(domID, DomainUpdate{SieveRuleMode: SieveRuleModeRulesFirst})
	mustNoErr(t, "UpdateDomain rules_first", err)
	wantEq(t, "UpdateDomain found", ok, true)

	dd := mustGetDomain(t, d, domID)
	wantEq(t, "DomainDetail.SieveRuleMode", dd.SieveRuleMode, SieveRuleModeRulesFirst)

	mode, err = d.EffectiveSieveRuleMode("rules.test")
	mustNoErr(t, "EffectiveSieveRuleMode overridden", err)
	wantEq(t, "domain override rules_first", mode, SieveRuleModeRulesFirst)

	unknownMode, err := d.EffectiveSieveRuleMode("unknown.test")
	mustNoErr(t, "EffectiveSieveRuleMode unknown domain", err)
	wantEq(t, "unknown domain falls back to global mode", unknownMode, SieveRuleModeSieveOnly)
}

func TestJMAPPushSubscriptionLifecycleAndIsolation(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	mustCreateDomain(t, d, root, "push.test")
	mustCreateUser(t, d, root, "alice@push.test", "StrongPass123!")
	mustCreateUser(t, d, root, "bob@push.test", "StrongPass123!")

	sub := JMAPPushSubscription{
		ID:               "sub-1",
		Username:         "alice@push.test",
		DeviceClientID:   "dev-iphone",
		URL:              "https://push.example.com/hook",
		KeysP256dh:       "p256dh-key",
		KeysAuth:         "auth-key",
		VerificationCode: "verify-xyz",
		Verified:         false,
		ExpiresAt:        2000000000,
		Types:            []string{"Email", "SieveScript"},
		CreatedAt:        1700000000,
	}
	mustNoErr(t, "CreateJMAPPushSubscription", d.CreateJMAPPushSubscription(sub))

	_, bobSees, err := d.GetJMAPPushSubscription("bob@push.test", "sub-1")
	mustNoErr(t, "cross-user GetJMAPPushSubscription", err)
	wantEq(t, "bob cannot read alice subscription", bobSees, false)

	delBob, err := d.DeleteJMAPPushSubscription("bob@push.test", "sub-1")
	mustNoErr(t, "cross-user DeleteJMAPPushSubscription", err)
	wantEq(t, "bob cannot delete alice subscription", delBob, false)

	verifiedBad, err := d.VerifyJMAPPushSubscription("alice@push.test", "sub-1", "wrong-code")
	mustNoErr(t, "VerifyJMAPPushSubscription wrong code", err)
	wantEq(t, "wrong code does not verify", verifiedBad, false)

	verifiedOK, err := d.VerifyJMAPPushSubscription("alice@push.test", "sub-1", "verify-xyz")
	mustNoErr(t, "VerifyJMAPPushSubscription right code", err)
	wantEq(t, "right code verifies", verifiedOK, true)

	got, ok, err := d.GetJMAPPushSubscription("alice@push.test", "sub-1")
	mustNoErr(t, "GetJMAPPushSubscription", err)
	wantEq(t, "alice subscription found", ok, true)
	wantEq(t, "verified flag", got.Verified, true)
	if !slices.Equal(got.Types, []string{"Email", "SieveScript"}) {
		t.Errorf("got Types = %v", got.Types)
	}

	updated, err := d.UpdateJMAPPushSubscription("alice@push.test", "sub-1", 2100000000, []string{"Mailbox"})
	mustNoErr(t, "UpdateJMAPPushSubscription", err)
	wantEq(t, "updated flag", updated, true)

	list, err := d.ListJMAPPushSubscriptions("alice@push.test")
	mustNoErr(t, "ListJMAPPushSubscriptions", err)
	wantEq(t, "list len", len(list), 1)
	wantEq(t, "updated expires", list[0].ExpiresAt, int64(2100000000))

	active, err := d.ListActiveJMAPPushSubscriptions(1800000000)
	mustNoErr(t, "ListActiveJMAPPushSubscriptions", err)
	wantEq(t, "active count", len(active), 1)
	wantEq(t, "active id", active[0].ID, "sub-1")

	byNode, err := d.ListActiveJMAPPushSubscriptionsByHomeserver(0, 1800000000)
	mustNoErr(t, "ListActiveJMAPPushSubscriptionsByHomeserver", err)
	wantEq(t, "homeserver count", len(byNode), 1)

	removed, err := d.DeleteExpiredJMAPPushSubscriptions(2200000000)
	mustNoErr(t, "DeleteExpiredJMAPPushSubscriptions", err)
	wantEq(t, "expired rows removed", removed, int64(1))

	mustNoErr(t, "CreateJMAPPushSubscription sub-2", d.CreateJMAPPushSubscription(JMAPPushSubscription{
		ID: "sub-2", Username: "alice@push.test", DeviceClientID: "d2", URL: "https://push.example.com/2",
	}))
	deletedUser, err := d.DeleteUser("alice@push.test", false)
	mustNoErr(t, "DeleteUser", err)
	wantEq(t, "DeleteUser", deletedUser, true)

	afterDelete, err := d.ListJMAPPushSubscriptions("alice@push.test")
	mustNoErr(t, "ListJMAPPushSubscriptions after DeleteUser", err)
	wantEq(t, "subscriptions removed on DeleteUser", len(afterDelete), 0)
}
