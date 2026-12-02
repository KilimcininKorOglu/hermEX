package directory

import "testing"

func TestModerationQueueLifecycleAndAtomicDecision(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("ModOrg", "")
	mustNoErr(t, "create org", err)
	dom1 := mustCreateDomain(t, d, root, "mod1.test")
	dom2 := mustCreateDomain(t, d, root, "mod2.test")
	if ok, aErr := d.AssignDomainToOrg(dom1, orgID); aErr != nil || !ok {
		t.Fatalf("assign dom1: ok=%v err=%v", ok, aErr)
	}

	settings, found, err := d.GetModerationSettings()
	mustNoErr(t, "get default moderation settings", err)
	wantEq(t, "default settings found", found, false)
	wantEq(t, "default expire hours", settings.DefaultExpireHours, 48)

	mustNoErr(t, "set moderation settings", d.SetModerationSettings(ModerationSettings{DefaultExpireHours: 24}))
	settings, found, err = d.GetModerationSettings()
	mustNoErr(t, "get updated moderation settings", err)
	wantEq(t, "updated settings found", found, true)
	wantEq(t, "updated expire hours", settings.DefaultExpireHours, 24)
	if badErr := d.SetModerationSettings(ModerationSettings{DefaultExpireHours: maxRuleExpireHour + 1}); badErr == nil {
		t.Error("expected error for excessive default_expire_hours")
	}

	id1, err := d.EnqueueModeration(ModerationEntry{
		RuleID: 1, RuleName: "Hold Finance", ScopeType: RuleScopeDomain, ScopeID: dom1,
		DomainID: dom1, OrgID: orgID, Direction: RuleDirOutbound,
		AuthUser: "alice@mod1.test", MailFrom: "alice@mod1.test",
		Recipients: []string{"ext@partner.test", "ceo@mod1.test"},
		Subject:    "Wire transfer", Moderators: []string{"mod@mod1.test"},
		AddHeaders: []HeaderOp{{Name: "X-Rule", Value: "Held"}},
		Disclaimers: []AppliedDisclaimer{{
			RuleID:   9,
			RuleName: "Finance Footer",
			Op: DisclaimerOp{
				Location:       DisclaimerAppend,
				HTML:           "<p>Confidential</p>",
				FallbackAction: DisclaimerFallbackWrap,
			},
		}},
		CreatedAt: 1000, ExpiresAt: 2000,
	})
	mustNoErr(t, "enqueue 1", err)

	id2, err := d.EnqueueModeration(ModerationEntry{
		RuleID: 2, RuleName: "Global Hold", ScopeType: RuleScopeGlobal, ScopeID: 0,
		DomainID: dom2, OrgID: 0, Direction: RuleDirInbound,
		MailFrom: "outside@far.test", Recipients: []string{"bob@mod2.test"},
		Subject: "Contract", CreatedAt: 1100, ExpiresAt: 5000,
	})
	mustNoErr(t, "enqueue 2", err)

	rec, ok, err := d.GetModeration(id1)
	mustNoErr(t, "get moderation 1", err)
	wantEq(t, "rec found", ok, true)
	wantEq(t, "rec status", rec.Status, ModStatusPending)
	wantEq(t, "rec rcpt len", len(rec.Recipients), 2)
	wantEq(t, "rec headers len", len(rec.AddHeaders), 1)
	wantEq(t, "rec disclaimers len", len(rec.Disclaimers), 1)
	wantEq(t, "rec disclaimer fallback", rec.Disclaimers[0].Op.FallbackAction, DisclaimerFallbackWrap)

	allRows, err := d.ListModeration(ModStatusPending, true, nil, nil, 50)
	mustNoErr(t, "list all pending", err)
	wantEq(t, "all pending count", len(allRows), 2)

	dom1Rows, err := d.ListModeration(ModStatusPending, false, nil, []int64{dom1}, 50)
	mustNoErr(t, "list dom1 pending", err)
	wantEq(t, "dom1 pending count", len(dom1Rows), 1)
	wantEq(t, "dom1 id", dom1Rows[0].ID, id1)

	orgRows, err := d.ListModeration(ModStatusPending, false, []int64{orgID}, nil, 50)
	mustNoErr(t, "list org pending", err)
	wantEq(t, "org pending count", len(orgRows), 1)

	// Atomic decision: first succeeds, second loses the race.
	won, err := d.DecideModeration(id1, ModStatusPending, ModStatusApproved, "admin@mod1.test", "ok", 1500)
	mustNoErr(t, "first approve", err)
	wantEq(t, "first approve won", won, true)

	wonAgain, err := d.DecideModeration(id1, ModStatusPending, ModStatusRejected, "admin2@mod1.test", "late", 1600)
	mustNoErr(t, "second reject race", err)
	wantEq(t, "second reject lost", wonAgain, false)

	// Expiration query only returns still-pending expired records.
	exp, err := d.ListExpiredModeration(6000, 50)
	mustNoErr(t, "list expired", err)
	if len(exp) != 1 || exp[0].ID != id2 {
		t.Fatalf("expired = %+v, want only id2=%d", exp, id2)
	}
}
