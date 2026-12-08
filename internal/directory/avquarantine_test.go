package directory

import (
	"strconv"
	"testing"
)

// TestQuarantineCRUD proves a quarantined message round-trips (recipients
// reassembled), an unknown id is a clean miss, and the domain-scoped list only
// returns records a given admin scope may see.
func TestQuarantineCRUD(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom := mustCreateDomain(t, d, root, "acme.test")
	other := mustCreateDomain(t, d, root, "other.test")

	id, err := d.QuarantineMessage(QuarantineEntry{
		Direction:    "inbound",
		MailFrom:     "evil@spam.example",
		Recipients:   []string{"victim@acme.test", "cc@acme.test"},
		Subject:      "invoice",
		VirusName:    "Eicar-Test-Signature",
		InfectedFile: "invoice.exe",
		DomainID:     dom,
		CreatedAt:    1000,
		SizeBytes:    2048,
		ExpiresAt:    5000,
	})
	mustNoErr(t, "quarantine message", err)
	wantNonZeroID(t, "quarantine id", id)

	rec, ok, err := d.GetQuarantine(id)
	mustNoErr(t, "get quarantine record", err)
	wantEq(t, "record found", ok, true)
	wantEq(t, "virus name", rec.VirusName, "Eicar-Test-Signature")
	wantEq(t, "mail from", rec.MailFrom, "evil@spam.example")
	wantEq(t, "infected file", rec.InfectedFile, "invoice.exe")
	wantEq(t, "domain id", rec.DomainID, dom)
	wantEq(t, "status", rec.Status, AVStatusHeld)
	wantEq(t, "size bytes", rec.SizeBytes, int64(2048))
	wantEq(t, "expires at", rec.ExpiresAt, int64(5000))
	if len(rec.Recipients) != 2 {
		t.Fatalf("recipients = %v, want 2 reassembled", rec.Recipients)
	}
	wantEq(t, "first recipient", rec.Recipients[0], "victim@acme.test")

	missing, found, err := d.GetQuarantine(id + 999)
	mustNoErr(t, "get an unknown record", err)
	wantEq(t, "GetQuarantine(unknown) found", found, false)
	wantEq(t, "GetQuarantine(unknown) id", missing.ID, int64(0))

	// Scoping: system (all) sees it, the owning domain sees it, another domain
	// and an empty scope see nothing.
	wantEq(t, "records a system admin sees", len(mustListQuarantine(t, d, nil, true)), 1)
	wantEq(t, "records the owning domain sees", len(mustListQuarantine(t, d, []int64{dom}, false)), 1)
	wantEq(t, "records another domain sees", len(mustListQuarantine(t, d, []int64{other}, false)), 0)
	wantEq(t, "records an empty scope sees", len(mustListQuarantine(t, d, nil, false)), 0)

	mustNoErr(t, "delete quarantine record", d.DeleteQuarantine(id))
	goneRec, stillThere, err := d.GetQuarantine(id)
	mustNoErr(t, "get the deleted record", err)
	wantEq(t, "record present after delete", stillThere, false)
	wantEq(t, "deleted record id", goneRec.ID, int64(0))
}

func TestAVQuarantineSettingsAndPolicy(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	mustCreateDomain(t, d, root, "acme.test")

	for _, bad := range []AVQuarantineSettings{
		{RetainDays: 0, UserAVPolicy: AVUserPolicyRequestRelease},
		{RetainDays: 366, UserAVPolicy: AVUserPolicyRequestRelease},
		{RetainDays: 30, UserAVPolicy: "bogus"},
		{RetainDays: 30, UserAVPolicy: AVUserPolicyRequestRelease, PhishingReportingMailbox: "notanemail"},
	} {
		if err := d.SetAVQuarantineSettings(bad); err == nil {
			t.Fatalf("expected error for invalid settings %+v", bad)
		}
	}

	mustNoErr(t, "save av quarantine settings", d.SetAVQuarantineSettings(AVQuarantineSettings{
		RetainDays:               14,
		UserAVPolicy:             AVUserPolicyAdminOnly,
		PhishingReportingMailbox: "SecOps@acme.test",
		PhishingARFEnabled:       false,
	}))
	cfg, err := d.GetAVQuarantineSettings()
	mustNoErr(t, "get av quarantine settings", err)
	wantEq(t, "retain_days", cfg.RetainDays, 14)
	wantEq(t, "user_av_policy", cfg.UserAVPolicy, AVUserPolicyAdminOnly)
	wantEq(t, "reporting mailbox", cfg.PhishingReportingMailbox, "secops@acme.test")
	wantEq(t, "arf enabled", cfg.PhishingARFEnabled, false)

	eff, err := d.EffectiveDomainAVUserPolicy("acme.test")
	mustNoErr(t, "effective policy inherit", err)
	wantEq(t, "effective inherits admin_only", eff, AVUserPolicyAdminOnly)
	mustNoErr(t, "set domain override", d.SetDomainAVUserPolicy("acme.test", AVUserPolicyRequestRelease))
	eff, err = d.EffectiveDomainAVUserPolicy("acme.test")
	mustNoErr(t, "effective policy override", err)
	wantEq(t, "effective uses domain override", eff, AVUserPolicyRequestRelease)
}

func TestAVQuarantineRequestsDecideAndPrune(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom := mustCreateDomain(t, d, root, "acme.test")

	id1, err := d.QuarantineMessage(QuarantineEntry{
		Direction: "inbound", MailFrom: "attacker@bad.test", Recipients: []string{"bob@acme.test"},
		Subject: "sub1", VirusName: "Eicar", DomainID: dom, CreatedAt: 100, SizeBytes: 10, ExpiresAt: 200,
	})
	mustNoErr(t, "insert id1", err)
	id2, err := d.QuarantineMessage(QuarantineEntry{
		Direction: "outbound", MailFrom: "bob@acme.test", Recipients: []string{"ext@other.test"},
		Subject: "sub2", VirusName: "Eicar2", DomainID: dom, CreatedAt: 100, SizeBytes: 12, ExpiresAt: 9000,
	})
	mustNoErr(t, "insert id2", err)
	mustNoErr(t, "save payload id1", d.SaveQuarantinePayload(id1, []byte("raw1"), 100))

	// User scoping: bob@acme.test sees both, mybob@acme.test sees neither.
	bobItems, err := d.ListUserAVQuarantine("bob@acme.test", 50)
	mustNoErr(t, "list bob av items", err)
	wantEq(t, "bob item count", len(bobItems), 2)
	myBobItems, err := d.ListUserAVQuarantine("mybob@acme.test", 50)
	mustNoErr(t, "list mybob av items", err)
	wantEq(t, "mybob substring isolation", len(myBobItems), 0)

	// Request release & deny & atomic release.
	won, err := d.RequestAVQuarantineRelease(id1, "bob@acme.test", "needed", 150)
	mustNoErr(t, "request release", err)
	wantEq(t, "request won", won, true)
	wonAgain, err := d.RequestAVQuarantineRelease(id1, "bob@acme.test", "dup", 151)
	mustNoErr(t, "duplicate request", err)
	wantEq(t, "duplicate request refused", wonAgain, false)

	reqs, err := d.ListQuarantineFiltered(AVQuarantineFilter{All: true, RequestsOnly: true})
	mustNoErr(t, "list pending requests", err)
	wantEq(t, "pending request count", len(reqs), 1)
	wantEq(t, "pending request id", reqs[0].ID, id1)

	denied, err := d.DenyAVQuarantineReleaseRequest(id1, "admin@acme.test", "confirmed malware", 160)
	mustNoErr(t, "deny request", err)
	wantEq(t, "deny won", denied, true)

	relWon, err := d.DecideAVQuarantine(id2, AVStatusHeld, AVStatusReleased, "admin@acme.test", "fp", 170)
	mustNoErr(t, "release id2", err)
	wantEq(t, "release won", relWon, true)
	relTwice, err := d.DecideAVQuarantine(id2, AVStatusHeld, AVStatusReleased, "admin@acme.test", "fp2", 171)
	mustNoErr(t, "release id2 again", err)
	wantEq(t, "double release prevented", relTwice, false)

	pruned, err := d.PruneExpiredAVQuarantine(500)
	mustNoErr(t, "prune expired at 500", err)
	wantEq(t, "pruned count", pruned, int64(1))
	gone1, stillID1, err := d.GetQuarantine(id1)
	mustNoErr(t, "check id1 gone", err)
	wantEq(t, "id1 removed after prune", stillID1, false)
	wantEq(t, "id1 empty", gone1.ID, int64(0))
	payloadBytes, hasPayload, err := d.GetQuarantinePayload(id1)
	mustNoErr(t, "check id1 payload cascaded", err)
	wantEq(t, "id1 payload cascaded", hasPayload, false)
	wantEq(t, "id1 payload empty", len(payloadBytes), 0)
	kept2, stillID2, err := d.GetQuarantine(id2)
	mustNoErr(t, "check id2 still present", err)
	wantEq(t, "id2 kept before expires_at", stillID2, true)
	wantEq(t, "id2 id kept", kept2.ID, id2)
}

// mustListQuarantine lists the quarantine records one admin scope may see.
func mustListQuarantine(t *testing.T, d *SQLDirectory, domains []int64, all bool) []QuarantineRecord {
	t.Helper()
	recs, err := d.ListQuarantine(domains, all, 0)
	mustNoErr(t, "list quarantine records", err)
	return recs
}

// TestDomainOrgAdminEmails proves the notification resolver returns a domain's
// domain admins plus its organization's org admins, and excludes non-admins.
func TestDomainOrgAdminEmails(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom := mustCreateDomain(t, d, root, "acme.test")
	org, err := d.CreateOrg("acme-org", "")
	mustNoErr(t, "create org", err)
	ok, err := d.AssignDomainToOrg(dom, org)
	mustNoErr(t, "assign the domain to the org", err)
	wantEq(t, "domain assigned to org", ok, true)

	dadmin := mustCreateUser(t, d, root, "dadmin@acme.test", "password1")
	oadmin := mustCreateUser(t, d, root, "oadmin@acme.test", "password1")
	rbacDAdmin := mustCreateUser(t, d, root, "rbacdadmin@acme.test", "password1")
	seedUser(t, d, root, "plain@acme.test", "password1") // no admin role

	mustNoErr(t, "grant domain admin", d.GrantAdminRole(dadmin, AdminDomain, dom))
	mustNoErr(t, "grant org admin", d.GrantAdminRole(oadmin, AdminOrg, org))
	_, err = d.CreateRole("Acme Dom Admin", "", []Permission{{Name: PermDomainAdmin, Params: strconv.FormatInt(dom, 10)}}, []int64{rbacDAdmin})
	mustNoErr(t, "create rbac domain admin role", err)

	// Admins of another tenant: a domain admin of another domain and an org admin
	// of another organization must not learn of acme.test's quarantine.
	otherDom := mustCreateDomain(t, d, root, "other.test")
	otherOrg, err := d.CreateOrg("other-org", "")
	mustNoErr(t, "create the other org", err)
	ok, err = d.AssignDomainToOrg(otherDom, otherOrg)
	mustNoErr(t, "assign the other domain to the other org", err)
	wantEq(t, "other domain assigned to org", ok, true)
	odadmin := mustCreateUser(t, d, root, "dadmin@other.test", "password1")
	ooadmin := mustCreateUser(t, d, root, "oadmin@other.test", "password1")
	mustNoErr(t, "grant the other domain admin", d.GrantAdminRole(odadmin, AdminDomain, otherDom))
	mustNoErr(t, "grant the other org admin", d.GrantAdminRole(ooadmin, AdminOrg, otherOrg))

	emails, err := d.DomainOrgAdminEmails(dom)
	mustNoErr(t, "resolve the notification addresses", err)
	got := map[string]bool{}
	for _, e := range emails {
		got[e] = true
	}
	for addr, want := range map[string]bool{
		"dadmin@acme.test":     true,
		"oadmin@acme.test":     true,
		"rbacdadmin@acme.test": true,
		"plain@acme.test":      false,
		"dadmin@other.test":    false,
		"oadmin@other.test":    false,
	} {
		wantEq(t, addr+" is notified", got[addr], want)
	}
}
