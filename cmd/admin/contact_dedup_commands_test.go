package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestContactDedupCLIFlagsAndParsing(t *testing.T) {
	cur := directory.DefaultContactDedupSettings()
	next, err := applyContactDedupFlags([]string{
		"--enabled=off", "--allow-gal=on", "--allow-mail=off", "--allow-cross-folder=off",
		"--threshold=0.92", "--max-mail-scan=120", "--undo-days=15",
	}, cur)
	if err != nil {
		t.Fatalf("applyContactDedupFlags: %v", err)
	}
	want := directory.ContactDedupSettings{
		Enabled: false, AllowGALEnrichment: true, AllowMailEnrichment: false, AllowCrossFolder: false,
		NameSimilarityThreshold: 0.92, MaxMailScanMessages: 120, UndoRetentionDays: 15,
	}
	if next != want {
		t.Fatalf("parsed=%+v want=%+v", next, want)
	}
	assertInvalidContactDedupCLIFlags(t, cur)
	assertParseEnrichAndMergeCLIFlags(t)
}

func assertInvalidContactDedupCLIFlags(t *testing.T, cur directory.ContactDedupSettings) {
	t.Helper()
	if _, err := applyContactDedupFlags([]string{"--bogus=1"}, cur); err == nil {
		t.Fatal("expected unknown flag error")
	}
	if _, err := applyContactDedupFlags([]string{"--threshold=0.1"}, cur); err == nil {
		t.Fatal("expected invalid threshold error")
	}
}

func assertParseEnrichAndMergeCLIFlags(t *testing.T) {
	t.Helper()
	assertParseEnrichCLIFlags(t)
	assertParseMergeCLIFlags(t)
}

func assertParseEnrichCLIFlags(t *testing.T) {
	t.Helper()
	opt, apply, asJSON := parseEnrichCLIFlags([]string{"--apply", "--sources=gal", "--max-messages=55", "--json"})
	if !apply || !asJSON || !opt.AllowGAL || opt.AllowMail || opt.MaxMessages != 55 {
		t.Fatalf("unexpected enrich flags: opt=%+v apply=%t json=%t", opt, apply, asJSON)
	}
}

func assertParseMergeCLIFlags(t *testing.T) {
	t.Helper()
	pid, secs, all, minC, cross, dry := parseMergeCLIFlags([]string{"--primary=4", "--secondary=5,6", "--all", "--min-confidence=0.95", "--cross-folder=on", "--dry-run"})
	if pid != 4 || len(secs) != 2 || !all || minC != 0.95 || !cross || !dry {
		t.Fatalf("unexpected merge flags: pid=%d secs=%v all=%t minC=%v cross=%t dry=%t", pid, secs, all, minC, cross, dry)
	}
}
