package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestRoomKioskCommandsRegistered(t *testing.T) {
	want := []string{
		"room-kiosk-settings", "show-room-kiosk", "set-room-kiosk", "rotate-room-kiosk-token",
		"list-catering-items", "create-catering-item", "delete-catering-item",
		"list-room-requests", "set-room-request-status", "list-room-checkins",
	}
	present := map[string]bool{}
	for i := range commands {
		present[commands[i].name] = true
	}
	for _, name := range want {
		if !present[name] {
			t.Errorf("CLI command %q missing", name)
		}
	}
}

func TestApplyRoomKioskSettingsFlags(t *testing.T) {
	def := directory.DefaultRoomKioskSettings()
	got, err := applyRoomKioskSettingsFlags([]string{"--enabled=off", "--auto-release=25", "--notify-email=kitchen@hermex.test"}, def)
	if err != nil {
		t.Fatalf("applyRoomKioskSettingsFlags: %v", err)
	}
	if got.Enabled || got.DefaultAutoReleaseMin != 25 || got.CateringNotifyEmail != "kitchen@hermex.test" {
		t.Fatalf("unexpected settings: %+v", got)
	}
	if _, err := applyRoomKioskSettingsFlags([]string{"--auto-release=0"}, def); err == nil {
		t.Fatal("expected invalid auto-release=0 to fail")
	}
}
