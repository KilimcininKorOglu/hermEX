package main

import (
	"os"
	"path/filepath"
	"testing"

	"hermex/internal/ruleconv"
)

func TestRuleConvCommandsRegistered(t *testing.T) {
	for _, name := range []string{"convert-rules-to-sieve", "convert-sieve-to-rules"} {
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseRulesToSieveCLIArgs(t *testing.T) {
	opts, err := parseRulesToSieveCLIArgs([]string{
		"--script-name=work",
		"--dry-run",
		"--activate",
		"--include-disabled",
		"--strict",
		"--json",
	})
	if err != nil {
		t.Fatalf("parseRulesToSieveCLIArgs: %v", err)
	}
	if opts.Req.ScriptName != "work" || !opts.Req.DryRun || !opts.Req.Activate || !opts.Req.IncludeDisabled || !opts.Req.Strict || !opts.JSON {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if _, err := parseRulesToSieveCLIArgs([]string{"--bogus"}); err == nil {
		t.Fatal("expected unknown option to fail")
	}
}

func TestParseSieveToRulesCLIArgs(t *testing.T) {
	scriptPath := filepath.Join(t.TempDir(), "rules.sieve")
	scriptBody := `if header :contains "Subject" "Alert" { discard; }`
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0600); err != nil {
		t.Fatal(err)
	}
	opts, err := parseSieveToRulesCLIArgs([]string{
		"--script-file=" + scriptPath,
		"--script-name=main",
		"--mode=append",
		"--dry-run",
		"--strict",
		"--create-missing-folders",
		"--no-sync-webmail",
		"--prefix=Migrated ",
		"--json",
	})
	if err != nil {
		t.Fatalf("parseSieveToRulesCLIArgs: %v", err)
	}
	want := ruleconv.MailboxSieveToRulesReq{
		Script:               scriptBody,
		ScriptName:           "main",
		Mode:                 ruleconv.ApplyModeAppend,
		DryRun:               true,
		Strict:               true,
		CreateMissingFolders: true,
		SyncWebmailFilters:   false,
		RuleNamePrefix:       "Migrated ",
	}
	if opts.Req != want || !opts.JSON {
		t.Fatalf("parsed opts = %+v, want %+v JSON=true", opts, want)
	}
}

func TestParseSieveToRulesCLIArgsRejectsBadInput(t *testing.T) {
	if _, err := parseSieveToRulesCLIArgs([]string{"--mode=invalid"}); err == nil {
		t.Fatal("expected invalid --mode to fail")
	}
	if _, err := parseSieveToRulesCLIArgs([]string{"--unknown"}); err == nil {
		t.Fatal("expected unknown option to fail")
	}
}
