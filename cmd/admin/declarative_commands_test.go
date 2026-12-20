package main

import (
	"slices"
	"testing"
)

func TestDeclarativeCLIRegistrationAndExitCodes(t *testing.T) {
	assertDeclCommandsRegistered(t)
	assertDeclDiffFlagsAndExitCodes(t)
}

func assertDeclCommandsRegistered(t *testing.T) {
	t.Helper()
	want := []string{
		"config-export",
		"config-validate",
		"config-diff",
		"config-apply",
		"config-baseline-show",
		"config-baseline-set",
		"config-runs",
	}
	names := make([]string, 0, len(commands))
	for i := range commands {
		names = append(names, commands[i].name)
	}
	for i := range want {
		if !slices.Contains(names, want[i]) {
			t.Fatalf("missing CLI command %q", want[i])
		}
	}
}

func assertDeclDiffFlagsAndExitCodes(t *testing.T) {
	t.Helper()
	opts, err := parseDeclDiffFlags([]string{"--file=cfg.yaml", "--format=json", "--prune=true", "--detailed-exitcode"})
	if err != nil {
		t.Fatalf("parseDeclDiffFlags: %v", err)
	}
	if opts.file != "cfg.yaml" || opts.format != "json" || !opts.prune || !opts.detailedExitCode {
		t.Fatalf("unexpected diff opts: %+v", opts)
	}
	if _, err := parseDeclDiffFlags([]string{"--unknown=1"}); err == nil {
		t.Fatal("expected unknown flag error")
	}
	if declDiffExitCode(true, true) != 2 || declDiffExitCode(false, true) != 0 || declDiffExitCode(true, false) != 0 {
		t.Fatal("unexpected detailed exit codes")
	}
}
