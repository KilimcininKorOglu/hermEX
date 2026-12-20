package mailflow

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func openMailFlowTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_mailflow_sim"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if err := boot.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	return db
}

func resetMailFlowDB(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec("SET FOREIGN_KEY_CHECKS = 0"); err != nil {
		t.Fatal(err)
	}
	tables := []string{
		"egress_pool_assignments", "egress_ips", "egress_ip_pools",
		"domain_aliases", "dlp_rules", "journal_rules", "transport_rules",
		"antibec_vips", "antibec_policies", "spam_trap_hits", "spam_trap_blocked_ips", "spam_traps", "spam_trap_settings", "recipient_routing_hits", "recipient_routing_rules", "sender_access", "aliases", "mlists",
		"user_properties", "users", "domains", "orgs",
	}
	for i := range tables {
		if _, err := db.Exec("DELETE FROM `" + tables[i] + "`"); err != nil {
			t.Logf("skip cleanup %s: %v", tables[i], err)
		}
	}
	if _, err := db.Exec("SET FOREIGN_KEY_CHECKS = 1"); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareMessageRejectsHostileInputs(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cases := []struct {
		name string
		req  SimulateRequest
	}{
		{"missing recipients", SimulateRequest{From: "a@b.test", Subject: "hi"}},
		{"too many recipients", SimulateRequest{From: "a@b.test", Recipients: make26Addrs()}},
		{"oversized raw", SimulateRequest{From: "a@b.test", Recipients: []string{"b@c.test"}, Raw: strings.Repeat("x", MaxRawBytes+1)}},
		{"bad direction", SimulateRequest{From: "a@b.test", Recipients: []string{"b@c.test"}, Direction: "sideways"}},
		{"bad spf override", SimulateRequest{From: "a@b.test", Recipients: []string{"b@c.test"}, SimulatedSPF: "magic"}},
		{"bad dmarc policy", SimulateRequest{From: "a@b.test", Recipients: []string{"b@c.test"}, SimulatedPolicy: "drop"}},
	}
	for i := range cases {
		if _, err := PrepareMessage(cases[i].req, now); err == nil {
			t.Errorf("%s: expected error, got nil", cases[i].name)
		}
	}
}

func make26Addrs() []string {
	out := make([]string, MaxRecipients+1)
	for i := range out {
		out[i] = "u" + string(rune('a'+(i%26))) + "@example.test"
	}
	return out
}

func TestSimulateFullPipelineReadOnly(t *testing.T) {
	db := openMailFlowTestDB(t)
	d := directory.NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	resetMailFlowDB(t, db)
	aliceDir := seedMailFlowWorld(t, d)

	deps := Deps{
		Dir:         d,
		Hostname:    "mail.flow.test",
		LoadSARules: func() (*antispam.SARuleSet, string, error) { return antispam.EmbeddedRules(), "embedded", nil },
		OpenStore:   objectstore.OpenExisting,
		Now:         func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	assertInboundFlow(t, deps, aliceDir)
	assertOutboundEgressFlow(t, deps)
	assertDMARCRejectAndSpoof(t, deps)
}

func seedMailFlowWorld(t *testing.T, d *directory.SQLDirectory) string {
	t.Helper()
	domID, err := d.CreateDomain("flow.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateDomainAlias("mirror.flow.test", domID, true, false, false, false); err != nil {
		t.Fatal(err)
	}
	aliceDir := t.TempDir()
	if _, err := d.CreateUser("alice@flow.test", "StrongPass123!", aliceDir); err != nil {
		t.Fatal(err)
	}
	seedAliceStore(t, aliceDir)
	seedFlowPolicies(t, d, domID)
	return aliceDir
}

func seedAliceStore(t *testing.T, aliceDir string) {
	t.Helper()
	st, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddRule(objectstore.Rule{
		FolderID: int64(mapi.PrivateFIDInbox), Name: "Flag Invoice", Sequence: 1,
		State: mapi.RuleStateEnabled, Condition: objectstore.RuleSubjectContains("invoice"),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMoveAction(int64(mapi.PrivateFIDJunk))}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func seedFlowPolicies(t *testing.T, d *directory.SQLDirectory, domID int64) {
	t.Helper()
	if err := d.SetDomainCatchAll("flow.test", "alice@flow.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateJournalRule(directory.JournalRule{
		Name: "Archive All", ScopeType: "domain", ScopeID: domID,
		JournalScope: "all", JournalEmail: "journal@flow.test", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	poolID, err := d.CreateEgressIPPool(directory.EgressIPPool{Name: "primary-pool", IsDefault: true, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddEgressIP(directory.EgressIP{PoolID: poolID, IP: "198.51.100.10", HeloName: "mta1.flow.test", Weight: 100, Enabled: true, WarmupEnabled: true, WarmupProfile: "standard", WarmupErrorThresholdPct: 10}); err != nil {
		t.Fatal(err)
	}
}

func assertInboundFlow(t *testing.T, deps Deps, aliceDir string) {
	t.Helper()
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From:       "vendor@external.example",
		Recipients: []string{"alice@mirror.flow.test", "nobody@flow.test"},
		Subject:    "Quarterly Invoice",
		Body:       "Please review the invoice.",
	})
	if err != nil {
		t.Fatalf("Simulate inbound: %v", err)
	}
	if !res.DryRun || res.Direction != "inbound" {
		t.Fatalf("unexpected header: dry_run=%v dir=%s", res.DryRun, res.Direction)
	}
	if len(res.Outcomes) != 2 || res.Outcomes[0].AliasFrom != "mirror.flow.test" {
		t.Fatalf("expected alias outcome: %+v", res.Outcomes)
	}
	if res.Outcomes[1].RouteKind != "catchall" {
		t.Fatalf("expected catchall outcome: %+v", res.Outcomes[1])
	}
	if !slices.Contains(res.JournalTargets, "journal@flow.test") {
		t.Fatalf("expected journal target: %+v", res.JournalTargets)
	}
	assertStoreInboxEmpty(t, aliceDir)
}

func assertStoreInboxEmpty(t *testing.T, aliceDir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("dry-run wrote %d message(s) into Inbox", len(msgs))
	}
}

func assertOutboundEgressFlow(t *testing.T, deps Deps) {
	t.Helper()
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From: "alice@flow.test", AuthUser: "alice@flow.test",
		Recipients: []string{"partner@outside.example"}, Subject: "Proposal", Body: "Hello",
	})
	if err != nil {
		t.Fatalf("Simulate outbound: %v", err)
	}
	if res.Direction != "outbound" || len(res.Egress) != 1 || res.Egress[0].PoolName != "primary-pool" {
		t.Fatalf("unexpected outbound egress: dir=%s egress=%+v", res.Direction, res.Egress)
	}
	foundCentralSig := false
	for i := range res.Steps {
		if res.Steps[i].Stage == "central_signature" {
			foundCentralSig = true
			break
		}
	}
	if !foundCentralSig {
		t.Fatalf("expected central_signature step in outbound simulation: %+v", res.Steps)
	}
}

func assertDMARCRejectAndSpoof(t *testing.T, deps Deps) {
	t.Helper()
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From: "spoof@flow.test", Recipients: []string{"alice@flow.test"},
		Subject: "Spoof", Body: "Urgent", SimulatedDMARC: "fail", SimulatedPolicy: "reject",
	})
	if err != nil {
		t.Fatalf("Simulate dmarc reject: %v", err)
	}
	if res.FinalAction != "reject" || !res.Antispam.DMARCReject {
		t.Fatalf("expected reject on simulated DMARC fail: %+v", res)
	}
	assertSpamTrapSimulatorStep(t, deps)
}

func assertSpamTrapSimulatorStep(t *testing.T, deps Deps) {
	t.Helper()
	dir, ok := deps.Dir.(*directory.SQLDirectory)
	if !ok {
		return
	}
	trap, err := dir.CreateSpamTrap(directory.SpamTrap{Address: "sim-trap@flow.test", TrapType: directory.SpamTrapTypePristine, SMTPAction: directory.SpamTrapActionSink, Enabled: true})
	if err != nil {
		t.Fatalf("CreateSpamTrap: %v", err)
	}
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From: "bot@outside.example", Recipients: []string{trap.Address}, Subject: "Trap", Body: "Trap test message",
	})
	if err != nil {
		t.Fatalf("Simulate trap: %v", err)
	}
	if res.FinalAction != "drop" {
		t.Fatalf("expected drop on pure sink trap, got %+v", res)
	}
	if _, err := dir.DeleteSpamTrap(trap.ID); err != nil {
		t.Fatalf("DeleteSpamTrap: %v", err)
	}
	assertRoutingMatrixSimulatorStep(t, deps)
}

func assertRoutingMatrixSimulatorStep(t *testing.T, deps Deps) {
	t.Helper()
	dir, ok := deps.Dir.(*directory.SQLDirectory)
	if !ok {
		return
	}
	domID, _, found, err := dir.DomainScope("flow.test")
	if err != nil || !found {
		t.Fatalf("DomainScope(flow.test): found=%t err=%v", found, err)
	}
	rule, err := dir.CreateRecipientRoutingRule(directory.RecipientRoutingRule{
		DomainID: domID, Name: "sim-wildcard", Priority: 15, Enabled: true,
		DomainMatchMode: directory.RoutingDomainModeWildcardSingle, DomainPattern: "*.flow.test",
		LocalMatchMode: directory.RoutingLocalModeRegex, LocalPattern: `^inv-([0-9]+)$`,
		TargetType: directory.RoutingTargetMailbox, TargetValue: "alice@flow.test",
		TargetFolder: "Invoices/$1", StopProcessing: true,
	})
	if err != nil {
		t.Fatalf("CreateRecipientRoutingRule: %v", err)
	}
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From: "vendor@outside.example", Recipients: []string{"inv-77@eu.flow.test"}, Subject: "Invoice", Body: "Invoice body",
	})
	if err != nil {
		t.Fatalf("Simulate routing matrix: %v", err)
	}
	if !simHasRoutingMatrixFolder(res, "Invoices/77") {
		t.Fatalf("expected routing matrix folder Invoices/77 in steps: %+v", res.Steps)
	}
	if _, err := dir.DeleteRecipientRoutingRule(rule.ID); err != nil {
		t.Fatalf("DeleteRecipientRoutingRule: %v", err)
	}
}

func simHasRoutingMatrixFolder(res SimulateResponse, wantFolder string) bool {
	for i := range res.Steps {
		if res.Steps[i].Stage != "routing" {
			continue
		}
		details := res.Steps[i].Details
		if details == nil {
			continue
		}
		routes, ok := details["routes"].([]map[string]any)
		if !ok {
			continue
		}
		for j := range routes {
			if routes[j]["kind"] == "routing_matrix" && routes[j]["target_folder"] == wantFolder {
				return true
			}
		}
	}
	return false
}

func TestSimulateModeratedMList(t *testing.T) {
	db := openMailFlowTestDB(t)
	d := directory.NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	resetMailFlowDB(t, db)
	seedMailFlowWorld(t, d)
	if _, err := d.CreateMList("modlist@flow.test", directory.MListTypeNormal, 0); err != nil {
		t.Fatalf("CreateMList: %v", err)
	}
	if ok, err := d.SetMembers("modlist@flow.test", []string{"alice@flow.test"}); err != nil || !ok {
		t.Fatalf("SetMembers: ok=%t err=%v", ok, err)
	}
	if ok, err := d.SetMListModeration("modlist@flow.test", true, []string{"owner@flow.test"}); err != nil || !ok {
		t.Fatalf("SetMListModeration: ok=%t err=%v", ok, err)
	}
	deps := Deps{
		Dir:         d,
		Hostname:    "mail.flow.test",
		LoadSARules: func() (*antispam.SARuleSet, string, error) { return antispam.EmbeddedRules(), "embedded", nil },
		OpenStore:   objectstore.OpenExisting,
		Now:         func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	res, err := Simulate(context.Background(), deps, SimulateRequest{
		From: "sender@outside.example", Recipients: []string{"modlist@flow.test"}, Subject: "Hello", Body: "Body",
	})
	if err != nil {
		t.Fatalf("Simulate moderated list: %v", err)
	}
	if !simHasModeratedRoute(res) {
		t.Fatalf("expected moderated=true on routing step: %+v", res.Steps)
	}
}

func simHasModeratedRoute(res SimulateResponse) bool {
	for i := range res.Steps {
		if res.Steps[i].Stage != "routing" || res.Steps[i].Details == nil {
			continue
		}
		routes, ok := res.Steps[i].Details["routes"].([]map[string]any)
		if !ok {
			continue
		}
		for j := range routes {
			if mod, mOk := routes[j]["moderated"].(bool); mOk && mod {
				return true
			}
		}
	}
	return false
}
