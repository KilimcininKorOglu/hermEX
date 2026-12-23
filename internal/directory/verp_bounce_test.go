package directory

import (
	"database/sql"
	"os"
	"slices"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

func openDirVERPTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB VERP test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_dir_verp"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("DROP DATABASE IF EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE `" + dbName + "`"); err != nil {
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

func seedVERPListFixture(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateDomain("verp.test", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("owner@verp.test", "secret123", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("sender@verp.test", "secret123", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateMList("news@verp.test", MListTypeNormal, mlistPrivAll); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.SetMListOwner("news@verp.test", "owner@verp.test"); err != nil || !ok {
		t.Fatalf("SetMListOwner = (%v, %v)", ok, err)
	}
	if ok, err := d.SetMembers("news@verp.test", []string{"good@ext.test", "bad@ext.test"}); err != nil || !ok {
		t.Fatalf("SetMembers = (%v, %v)", ok, err)
	}
}

func TestVERPAutoMuteExpandFilterAndRestore(t *testing.T) {
	// Source: user VERP requirement (3 hard bounces in 30d -> auto-mute, one-shot owner notice, ExpandMList skips muted while BrowseMListMembers retains roster, unmute/reset restore).
	db := openDirVERPTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	seedVERPListFixture(t, d)
	base := time.Unix(1_760_000_000, 0).UTC()
	recordThreeHardBounces(t, d, "news@verp.test", "bad@ext.test", base)
	assertMutedExpansionAndBrowse(t, d)
	assertUnmuteAndReset(t, d, base)
}

func recordThreeHardBounces(t *testing.T, d *SQLDirectory, listAddr, rcpt string, base time.Time) {
	t.Helper()
	assertSoftBounceIgnored(t, d, listAddr, rcpt, base)
	for i := 1; i <= 3; i++ {
		assertHardBounceStep(t, d, listAddr, rcpt, base, i)
	}
	assertDuplicateBounceSuppressed(t, d, listAddr, rcpt, base)
}

func assertSoftBounceIgnored(t *testing.T, d *SQLDirectory, listAddr, rcpt string, base time.Time) {
	t.Helper()
	soft, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMList, SourceAddr: listAddr, Recipient: rcpt,
		SMTPCode: 451, EnhancedStatus: "4.4.1", IsHard: false, Diagnostic: "temp", Now: base,
	})
	if err != nil || soft.Member.HardBounceCount != 0 || soft.Member.Muted {
		t.Fatalf("soft bounce = (%+v, %v), want count=0 muted=false", soft, err)
	}
}

func assertHardBounceStep(t *testing.T, d *SQLDirectory, listAddr, rcpt string, base time.Time, step int) {
	t.Helper()
	res, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMList, SourceAddr: listAddr, Recipient: rcpt,
		SMTPCode: 550, EnhancedStatus: "5.1.1", IsHard: true, Diagnostic: "user unknown",
		Now: base.Add(time.Duration(step) * time.Minute),
	})
	if err != nil {
		t.Fatalf("hard bounce %d: %v", step, err)
	}
	if step < 3 && (res.Member.Muted || res.NotifyOwner) {
		t.Fatalf("bounce %d muted/notified early: %+v", step, res)
	}
	if step == 3 && !isMutedOwnerAlert(res) {
		t.Fatalf("bounce 3 = %+v, want muted + notify owner@verp.test", res)
	}
}

func isMutedOwnerAlert(res VERPBounceResult) bool {
	return res.Member.Muted && res.NotifyOwner && res.OwnerAddr == "owner@verp.test" && res.ActionTaken == "muted"
}

func assertDuplicateBounceSuppressed(t *testing.T, d *SQLDirectory, listAddr, rcpt string, base time.Time) {
	t.Helper()
	fourth, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMList, SourceAddr: listAddr, Recipient: rcpt,
		SMTPCode: 550, EnhancedStatus: "5.1.1", IsHard: true, Diagnostic: "still gone",
		Now: base.Add(4 * time.Minute),
	})
	if err != nil || fourth.NotifyOwner {
		t.Fatalf("4th bounce notified owner again: (%+v, %v)", fourth, err)
	}
}

func assertMutedExpansionAndBrowse(t *testing.T, d *SQLDirectory) {
	t.Helper()
	expanded, res, err := d.ExpandMList("news@verp.test", "sender@verp.test")
	if err != nil || res != MListOK {
		t.Fatalf("ExpandMList = (%v, %v, %v)", expanded, res, err)
	}
	if slices.Contains(expanded, "bad@ext.test") || !slices.Contains(expanded, "good@ext.test") {
		t.Fatalf("ExpandMList = %v, want only good@ext.test", expanded)
	}
	browsed, found, err := d.BrowseMListMembers("news@verp.test")
	if err != nil || !found || !slices.Contains(browsed, "bad@ext.test") {
		t.Fatalf("BrowseMListMembers = (%v, %v, %v), want bad@ext.test retained", browsed, found, err)
	}
}

func assertUnmuteAndReset(t *testing.T, d *SQLDirectory, base time.Time) {
	t.Helper()
	assertUnmuteRestoresExpand(t, d, base)
	assertResetClearsWindow(t, d, base)
}

func assertUnmuteRestoresExpand(t *testing.T, d *SQLDirectory, base time.Time) {
	t.Helper()
	if ok, err := d.SetVERPMemberMuted(VERPSourceMList, "news@verp.test", "bad@ext.test", false, base.Add(5*time.Minute).Unix()); err != nil || !ok {
		t.Fatalf("unmute = (%v, %v)", ok, err)
	}
	expanded, res, err := d.ExpandMList("news@verp.test", "sender@verp.test")
	if err != nil || res != MListOK || !slices.Contains(expanded, "bad@ext.test") {
		t.Fatalf("ExpandMList after unmute = (%v, %v, %v)", expanded, res, err)
	}
}

func assertResetClearsWindow(t *testing.T, d *SQLDirectory, base time.Time) {
	t.Helper()
	if ok, err := d.ResetVERPMemberState(VERPSourceMList, "news@verp.test", "bad@ext.test", base.Add(6*time.Minute).Unix()); err != nil || !ok {
		t.Fatalf("reset = (%v, %v)", ok, err)
	}
	afterReset, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMList, SourceAddr: "news@verp.test", Recipient: "bad@ext.test",
		SMTPCode: 550, EnhancedStatus: "5.1.1", IsHard: true, Diagnostic: "new failure",
		Now: base.Add(7 * time.Minute),
	})
	if err != nil || afterReset.Member.HardBounceCount != 1 || afterReset.Member.Muted {
		t.Fatalf("post-reset bounce = (%+v, %v), want count=1 muted=false", afterReset, err)
	}
}

func TestVERPRemoveReportOnlyAndPrune(t *testing.T) {
	// Source: VERP action modes (remove, report_only) and envelope/event pruning.
	db := openDirVERPTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	seedVERPListFixture(t, d)
	base := time.Unix(1_760_000_000, 0).UTC()
	cfg := DefaultVERPBounceSettings()
	cfg.HardBounceThreshold = 1
	cfg.DefaultAction = VERPActionRemove
	if err := d.SetVERPBounceSettings(cfg); err != nil {
		t.Fatal(err)
	}
	res, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMList, SourceAddr: "news@verp.test", Recipient: "bad@ext.test",
		SMTPCode: 550, EnhancedStatus: "5.1.1", IsHard: true, Diagnostic: "gone", Now: base,
	})
	if err != nil || res.ActionTaken != "removed" || !res.Member.Removed {
		t.Fatalf("remove action = (%+v, %v)", res, err)
	}
	browsed, found, err := d.BrowseMListMembers("news@verp.test")
	if err != nil || !found || slices.Contains(browsed, "bad@ext.test") {
		t.Fatalf("BrowseMListMembers after remove = (%v, %v, %v)", browsed, found, err)
	}
	assertReportOnlyAndPrune(t, d, cfg, base)
}

func assertReportOnlyAndPrune(t *testing.T, d *SQLDirectory, cfg VERPBounceSettings, base time.Time) {
	t.Helper()
	assertReportOnlyAction(t, d, cfg, base)
	assertVERPPrune(t, d, base)
}

func assertReportOnlyAction(t *testing.T, d *SQLDirectory, cfg VERPBounceSettings, base time.Time) {
	t.Helper()
	cfg.DefaultAction = VERPActionReportOnly
	if err := d.SetVERPBounceSettings(cfg); err != nil {
		t.Fatal(err)
	}
	rep, err := d.RecordVERPBounce(VERPBounceInput{
		SourceType: VERPSourceMailMerge, SourceAddr: "sender@verp.test", Recipient: "rep@ext.test",
		SMTPCode: 550, EnhancedStatus: "5.1.1", IsHard: true, Diagnostic: "reject", Now: base,
	})
	if err != nil || rep.ActionTaken != "reported" || rep.Member.Muted || rep.OwnerAddr != "sender@verp.test" {
		t.Fatalf("report_only = (%+v, %v)", rep, err)
	}
}

func assertVERPPrune(t *testing.T, d *SQLDirectory, base time.Time) {
	t.Helper()
	env, err := d.CreateVERPEnvelope(VERPEnvelope{
		SourceType: VERPSourceMList, SourceAddr: "news@verp.test", Recipient: "good@ext.test",
		Domain: "verp.test", CreatedAt: base.Unix(), ExpiresAt: base.Add(time.Hour).Unix(),
	})
	if err != nil || env.ID <= 0 {
		t.Fatalf("CreateVERPEnvelope = (%+v, %v)", env, err)
	}
	pEnv, pEv, err := d.PruneVERPData(base.Add(2*time.Hour).Unix(), base.Add(2*time.Hour).Unix())
	if err != nil || pEnv < 1 || pEv < 1 {
		t.Fatalf("PruneVERPData = (%d, %d, %v), want >=1 each", pEnv, pEv, err)
	}
}
