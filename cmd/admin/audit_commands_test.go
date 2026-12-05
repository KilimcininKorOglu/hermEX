package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
)

func TestAuditCommandsRegistered(t *testing.T) {
	names := []string{"audit-list", "audit-export", "audit-verify", "set-audit-retention"}
	for idx := range names {
		cmd, ok := lookup(names[idx])
		if !ok || cmd.name != names[idx] {
			t.Fatalf("command %q not registered", names[idx])
		}
	}
}

func TestRedactCLIArgs(t *testing.T) {
	args1 := redactCLIArgs("create-user", []string{"create-user", "alice@ex.test", "MySecret123!", "--name=Alice"})
	if args1[2] != "[REDACTED]" || args1[3] != "--name=Alice" {
		t.Fatalf("create-user args redaction = %v", args1)
	}
	args2 := redactCLIArgs("set-global-gateway", []string{"set-global-gateway", "--host=mx", "--password=pw!", "--token=tok"})
	if args2[2] != "--password=[REDACTED]" || args2[3] != "--token=[REDACTED]" {
		t.Fatalf("flag redaction = %v", args2)
	}
}

func TestIsReadOnlyCLICmd(t *testing.T) {
	readOnly := []string{"audit-list", "audit-verify", "list-users", "show-domain"}
	for idx := range readOnly {
		if !isReadOnlyCLICmd(readOnly[idx]) {
			t.Fatalf("expected %q to be read-only", readOnly[idx])
		}
	}
	mutating := []string{"create-user", "audit-export", "set-password"}
	for idx := range mutating {
		if isReadOnlyCLICmd(mutating[idx]) {
			t.Fatalf("expected %q not to be read-only", mutating[idx])
		}
	}
}

func TestAuditCLIExportCSVFormulaSafety(t *testing.T) {
	items := []directory.AuditEvent{{
		ID: 7, OccurredAt: 1700000000, Source: directory.AuditSourceCLI, Category: "cli",
		Action: "cli.set_user", Outcome: "success", Actor: "=cmd|'/C calc'!A0", Target: "@evil", DetailsJSON: `{}`,
	}}
	raw, err := buildAuditExportPayload("csv", items, 1)
	if err != nil {
		t.Fatalf("buildAuditExportPayload csv: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "\r\n") {
		t.Fatalf("expected RFC 4180 CRLF line endings")
	}
	if !strings.Contains(text, "'=cmd|'/C calc'!A0") || !strings.Contains(text, "'@evil") {
		t.Fatalf("expected CWE-1236 prefixed cells, got %q", text)
	}
	if admin.CSVSafeCell("+SUM(1,2)") != "'+SUM(1,2)" {
		t.Fatal("CSVSafeCell failed to prefix +")
	}
}

func seedBackdatedCLIAudit(t *testing.T, env *cliTestEnv) int64 {
	t.Helper()
	oldTS := time.Now().AddDate(0, 0, -20).Unix()
	id, err := env.dir.RecordAuditEvent(directory.AuditEvent{
		OccurredAt: oldTS, Source: directory.AuditSourceCLI, Category: "cli",
		Action: "cli.old_event", Outcome: "success", Actor: "root", Target: "old@cli.test",
	})
	if err != nil || id <= 0 {
		t.Fatalf("seed backdated event: id=%d err=%v", id, err)
	}
	return id
}

func verifyExportAndRetentionCLI(t *testing.T, env *cliTestEnv) {
	t.Helper()
	outCSV := filepath.Join(t.TempDir(), "audit.csv")
	exportOut := env.capture(runAuditExport, "audit-export", "--format=csv", "--output="+outCSV)
	if !strings.Contains(exportOut, "exported") {
		t.Fatalf("unexpected export output: %s", exportOut)
	}
	csvBytes, rErr := os.ReadFile(outCSV)
	if rErr != nil || !strings.Contains(string(csvBytes), "cli.set_password") {
		t.Fatalf("csv read/content failed: err=%v len=%d", rErr, len(csvBytes))
	}
	retOut := env.capture(runSetAuditRetention, "set-audit-retention", "7")
	if !strings.Contains(retOut, "7 days") {
		t.Fatalf("unexpected set-audit-retention output: %s", retOut)
	}
}

func TestAuditCLILifecycleAndRetentionPrune(t *testing.T) {
	env := newCLITestEnv(t)
	oldID := seedBackdatedCLIAudit(t, env)
	recordCLIAudit(env.dir, "set-password", []string{"set-password", "alice@cli.test", "SuperSecret99!", "--no-force-change"})

	listOut := env.capture(runAuditList, "audit-list", "--source=cli", "--action=cli.set_password", "--json")
	if strings.Contains(listOut, "SuperSecret99!") || !strings.Contains(listOut, "[REDACTED]") {
		t.Fatalf("expected password redaction in CLI audit list output:\n%s", listOut)
	}
	verifyExportAndRetentionCLI(t, env)

	pruneAuditOnce(env.dir, time.Now())
	evOld, foundOld, gErr := env.dir.GetAuditEvent(oldID)
	if gErr != nil || foundOld || evOld.ID != 0 {
		t.Fatalf("expected old event %d pruned, found=%t err=%v ev=%+v", oldID, foundOld, gErr, evOld)
	}
	verifyOut := env.capture(runAuditVerify, "audit-verify")
	if !strings.Contains(verifyOut, `"valid": true`) {
		t.Fatalf("expected valid hash chain after CLI retention prune, got:\n%s", verifyOut)
	}
}
