package main

import (
	"testing"
)

func TestParseExecBriefCreateAndPreviewFlags(t *testing.T) {
	pol, jsonOut, err := parseExecBriefCreateFlags([]string{
		"--name=Weekly TR", "--scope=domain", "--scope-id=2",
		"--day=1", "--hour=7", "--minute=30", "--lang=tr", "--days=14",
		"--extra=ciso@example.com", "--json",
	})
	if err != nil || !jsonOut || pol.Name != "Weekly TR" || pol.ScopeID != 2 || pol.Lang != "tr" || pol.LookbackDays != 14 {
		t.Fatalf("unexpected parsed policy: pol=%+v json=%v err=%v", pol, jsonOut, err)
	}
	if _, _, bErr := parseExecBriefCreateFlags([]string{"--bogus=1"}); bErr == nil {
		t.Fatalf("expected error for unknown flag")
	}
	if _, _, sErr := parseExecBriefCreateFlags([]string{"--name=Bad", "--scope=global", "--scope-id=5"}); sErr == nil {
		t.Fatalf("expected error for global scope with non-zero id")
	}
	assertPreviewFlagParsing(t)
}

func assertPreviewFlagParsing(t *testing.T) {
	t.Helper()
	prev, pErr := parseExecBriefPreviewFlags([]string{"--scope=global", "--lang=tr", "--live-dns", "--pdf=/tmp/out.pdf"})
	if pErr != nil || !prev.liveDNS || prev.pdfOut != "/tmp/out.pdf" {
		t.Fatalf("unexpected preview flags: %+v err=%v", prev, pErr)
	}
	if _, pBad := parseExecBriefPreviewFlags([]string{"--lang=zz"}); pBad == nil {
		t.Fatalf("expected error for unsupported language")
	}
}
