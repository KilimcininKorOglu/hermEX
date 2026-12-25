package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestStatusPageCommandsRegistered(t *testing.T) {
	expected := []string{
		"status-page-settings", "set-status-page-settings",
		"show-public-status", "refresh-public-status",
		"list-status-incidents", "show-status-incident",
		"create-status-incident", "update-status-incident",
		"add-status-incident-update", "delete-status-incident",
	}
	for i := range expected {
		name := expected[i]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseStatusPageSettingsFlags(t *testing.T) {
	cur := directory.DefaultStatusPageSettings()
	got, err := parseStatusPageSettingsFlags([]string{
		"--enabled=false", "--title=Mail Status", "--desc=Ops feed",
		"--refresh-seconds=45", "--auto-incident=true", "--auto-threshold=4", "--history-days=60",
	}, cur)
	if err != nil {
		t.Fatalf("parseStatusPageSettingsFlags failed: %v", err)
	}
	want := directory.StatusPageSettings{
		Enabled: false, Title: "Mail Status", Description: "Ops feed",
		RefreshSeconds: 45, AutoIncidentEnabled: true, AutoIncidentThreshold: 4, IncidentHistoryDays: 60,
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := parseStatusPageSettingsFlags([]string{"--bogus=1"}, cur); err == nil {
		t.Error("expected unknown flag error")
	}
}

func TestParseStatusIncidentFlags(t *testing.T) {
	in, err := parseStatusIncidentFlags("DB Upgrade", []string{
		"--kind=maintenance", "--components=smtp,imap", "--message=Brief downtime",
		"--start=2026-12-26T01:00:00Z", "--end=2026-12-26T02:00:00Z",
	}, directory.StatusIncidentInput{})
	if err != nil {
		t.Fatalf("parseStatusIncidentFlags failed: %v", err)
	}
	if in.Kind != directory.StatusKindMaintenance || len(in.Components) != 2 || in.ScheduledEnd <= in.ScheduledStart {
		t.Fatalf("unexpected parsed incident: %+v", in)
	}
}
