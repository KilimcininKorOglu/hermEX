package directory

import (
	"strings"
	"testing"
	"time"
)

func setupPhishSimTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	dir := setupWebhookTestDir(t)
	cleanPhishSimTables(t, dir)
	t.Cleanup(func() { cleanPhishSimTables(t, dir) })
	return dir
}

func cleanPhishSimTables(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	stmts := []string{
		`DELETE FROM phishing_sim_events`,
		`DELETE FROM phishing_sim_targets`,
		`DELETE FROM phishing_sim_campaigns`,
		`DELETE FROM phishing_sim_templates WHERE is_builtin = 0`,
	}
	for i := range stmts {
		if _, err := dir.db.Exec(stmts[i]); err != nil {
			t.Fatalf("clean phishing sim table (%s): %v", stmts[i], err)
		}
	}
}

func TestPhishingSimTemplatesCRUDAndBuiltinImmutable(t *testing.T) {
	dir := setupPhishSimTestDir(t)
	list, err := dir.ListPhishingSimTemplates()
	if err != nil {
		t.Fatalf("ListPhishingSimTemplates: %v", err)
	}
	if len(list) < 4 {
		t.Fatalf("seeded templates = %d, want >= 4", len(list))
	}
	if !list[0].IsBuiltin {
		t.Fatalf("expected first seeded template to be builtin")
	}
	if _, _, err := dir.UpdatePhishingSimTemplate(list[0]); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("builtin update error = %v, want built-in refusal", err)
	}
	if _, err := dir.DeletePhishingSimTemplate(list[0].ID); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("builtin delete error = %v, want built-in refusal", err)
	}
	created := assertCustomSimTemplateLifecycle(t, dir)
	if created.ID <= 0 {
		t.Fatalf("expected positive template id")
	}
}

func assertCustomSimTemplateLifecycle(t *testing.T, dir *SQLDirectory) PhishingSimTemplate {
	t.Helper()
	domID, err := dir.CreateDomain("phishsim.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := dir.CreatePhishingSimTemplate(PhishingSimTemplate{
		Name: "Custom TR", Mode: PhishingSimModeCredentialHarvest, Lang: "tr",
		SenderName: "IT", SenderEmail: "it@sim.example", Subject: "Test",
		HTMLBody: `<a href="{{LINK}}">Open</a>`, TextBody: `{{LINK}}`,
		TrainingTitle: "Eğitim", TrainingBody: "Açıklama",
		RedFlags: []string{"Flag 1"}, ScopeType: PhishingSimScopeDomain, ScopeID: domID, CreatedBy: "sys",
	})
	if err != nil {
		t.Fatalf("CreatePhishingSimTemplate: %v", err)
	}
	tpl.Subject = "Updated Test"
	upd, found, uErr := dir.UpdatePhishingSimTemplate(tpl)
	if uErr != nil || !found || upd.Subject != "Updated Test" {
		t.Fatalf("UpdatePhishingSimTemplate: found=%v err=%v subj=%q", found, uErr, upd.Subject)
	}
	deleted, dErr := dir.DeletePhishingSimTemplate(tpl.ID)
	if dErr != nil || !deleted {
		t.Fatalf("DeletePhishingSimTemplate: deleted=%v err=%v", deleted, dErr)
	}
	return tpl
}

func TestPhishingSimCampaignMetricsAndCorrelation(t *testing.T) {
	dir := setupPhishSimTestDir(t)
	domID, err := dir.CreateDomain("simcamp.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	uid, err := dir.CreateUser("alice@simcamp.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	users, err := dir.ListActiveDomainUsersForSim(domID)
	if err != nil || len(users) != 1 || users[0] != "alice@simcamp.test" {
		t.Fatalf("ListActiveDomainUsersForSim = %v, err=%v", users, err)
	}
	camp, err := dir.CreatePhishingSimCampaign(PhishingSimCampaign{
		Name: "Q4 Sim", TemplateID: 3, ScopeType: PhishingSimScopeDomain, ScopeID: domID,
		TargetType: PhishingSimTargetUsers, TargetUsers: []string{"alice@simcamp.test"},
		Lang: "en", CreatedBy: "sys",
	})
	if err != nil {
		t.Fatalf("CreatePhishingSimCampaign: %v", err)
	}
	tok := strings.Repeat("a", 64)
	inserted, err := dir.InsertPhishingSimTargets(camp.ID, []PhishingSimTarget{
		{RecipientEmail: "alice@simcamp.test", UserID: uid, Token: tok},
	})
	if err != nil || len(inserted) != 1 {
		t.Fatalf("InsertPhishingSimTargets: len=%d err=%v", len(inserted), err)
	}
	assertSimTargetEventsAndReport(t, dir, camp.ID, inserted[0].ID, tok)
}

func assertSimTargetEventsAndReport(t *testing.T, dir *SQLDirectory, campID, targetID int64, tok string) {
	t.Helper()
	now := time.Now().UTC().Unix()
	if err := dir.MarkPhishingSimTargetDelivery(targetID, "<sim-1@simcamp.test>", true, "", now); err != nil {
		t.Fatal(err)
	}
	assertSimClickSubmitAndReport(t, dir, campID, targetID, tok, now)
	assertSimMetricsAndRedactedTargets(t, dir, campID)
}

func assertSimClickSubmitAndReport(t *testing.T, dir *SQLDirectory, campID, targetID int64, tok string, now int64) {
	t.Helper()
	if ok, err := dir.RecordPhishingSimEvent(targetID, PhishingSimEventClicked, "1.2.3.4", "UA", "click", now); err != nil || !ok {
		t.Fatalf("record click: ok=%v err=%v", ok, err)
	}
	if ok, err := dir.RecordPhishingSimEvent(targetID, PhishingSimEventSubmitted, "1.2.3.4", "UA", "submit", now); err != nil || !ok {
		t.Fatalf("record submit: ok=%v err=%v", ok, err)
	}
	// Wrong recipient must not match token correlation.
	if _, matched, err := dir.CorrelatePhishingSimReport(tok, "", "mallory@simcamp.test", now); err != nil || matched {
		t.Fatalf("wrong recipient matched token: matched=%v err=%v", matched, err)
	}
	match, matched, err := dir.CorrelatePhishingSimReport("", "<sim-1@simcamp.test>", "alice@simcamp.test", now)
	if err != nil || !matched || match.CampaignID != campID {
		t.Fatalf("message-id correlation failed: matched=%v err=%v camp=%d", matched, err, match.CampaignID)
	}
}

func assertSimMetricsAndRedactedTargets(t *testing.T, dir *SQLDirectory, campID int64) {
	t.Helper()
	m, found, err := dir.GetPhishingSimMetrics(campID)
	if err != nil || !found {
		t.Fatalf("GetPhishingSimMetrics: found=%v err=%v", found, err)
	}
	want := m.DeliveredCount == 1 && m.ClickedCount == 1 && m.SubmittedCount == 1 && m.ReportedCount == 1 && m.ClickRatePct == 100
	if !want {
		t.Fatalf("unexpected metrics: %+v", m)
	}
	assertSimRedactedTargets(t, dir, campID)
}

func assertSimRedactedTargets(t *testing.T, dir *SQLDirectory, campID int64) {
	t.Helper()
	targets, err := dir.ListPhishingSimTargets(campID, 10)
	if err != nil || len(targets) != 1 || targets[0].Token != "" {
		t.Fatalf("ListPhishingSimTargets must omit raw token: err=%v targets=%+v", err, targets)
	}
}

func TestPhishingSimValidationRejectsHostileInput(t *testing.T) {
	badTpl := NormalizePhishingSimTemplate(PhishingSimTemplate{
		Name: "Bad", Mode: "invalid", Lang: "en", SenderEmail: "not-an-email",
		Subject: "S", HTMLBody: "x", TrainingTitle: "T", TrainingBody: "B", ScopeType: "global",
	})
	if err := ValidatePhishingSimTemplate(badTpl); err == nil {
		t.Fatalf("expected invalid template to fail")
	}
	badCamp := NormalizePhishingSimCampaign(PhishingSimCampaign{
		Name: "BadURL", TemplateID: 1, ScopeType: "domain", ScopeID: 1,
		TargetType: "domain", BaseURL: "javascript:alert(1)", Lang: "en",
	})
	if err := ValidatePhishingSimCampaign(badCamp); err == nil {
		t.Fatalf("expected javascript: base_url to fail")
	}
	globalCamp := NormalizePhishingSimCampaign(PhishingSimCampaign{
		Name: "GlobalCamp", TemplateID: 1, ScopeType: "global", ScopeID: 0, TargetType: "domain", Lang: "en",
	})
	if err := ValidatePhishingSimCampaign(globalCamp); err == nil {
		t.Fatalf("expected global campaign scope to fail")
	}
}
