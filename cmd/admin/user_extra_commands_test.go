package main

import (
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestUserExtraCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-user-folders", "list-folder-perms", "set-folder-perm", "remove-folder-perm",
		"list-delegates", "set-delegates", "set-delegate-access", "set-delegate-settings",
		"set-photo", "delete-photo",
		"set-sent-copy", "set-meeting-config",
		"show-user-contact", "set-user-contact",
		"list-fetchmail", "add-fetchmail", "delete-fetchmail",
		"show-user-openpgp", "clear-user-openpgp",
		"list-user-webauthn", "delete-user-webauthn", "clear-user-2fa",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestFolderRightsPresetName(t *testing.T) {
	if got := folderRightsPresetName(mapi.RightsEditor); got != "editor" {
		t.Errorf("folderRightsPresetName(RightsEditor) = %q, want editor", got)
	}
	if got := folderRightsPresetName(0x12345); got != "custom" {
		t.Errorf("folderRightsPresetName(0x12345) = %q, want custom", got)
	}
}

func TestParseSentCopyAndMeetingFlags(t *testing.T) {
	var sc objectstore.SentCopyConfig
	if err := parseSentCopyFlag("--send-as=on", &sc); err != nil || !sc.ForSendAs {
		t.Errorf("parseSentCopyFlag send-as failed: %v", err)
	}
	if err := parseSentCopyFlag("--exclusive=on", &sc); err != nil || !sc.Exclusive {
		t.Errorf("parseSentCopyFlag exclusive failed: %v", err)
	}

	var mc objectstore.MeetingConfig
	if err := parseMeetingFlag("--auto-accept=on", &mc); err != nil || !mc.AutoAccept {
		t.Errorf("parseMeetingFlag auto-accept failed: %v", err)
	}
	if err := parseMeetingFlag("--decline-conflict=on", &mc); err != nil || !mc.DeclineConflict {
		t.Errorf("parseMeetingFlag decline-conflict failed: %v", err)
	}
}

func TestParseContactFlags(t *testing.T) {
	updates := map[uint32]string{}
	if err := parseContactPropFlag("--title=Lead", updates); err != nil || updates[uint32(mapi.PrTitle)] != "Lead" {
		t.Errorf("parseContactPropFlag failed: %v, %v", err, updates)
	}
	if err := parseContactPropFlag("--office=Istanbul HQ", updates); err != nil || updates[uint32(mapi.PrOfficeLocation)] != "Istanbul HQ" {
		t.Errorf("parseContactPropFlag office failed: %v, %v", err, updates)
	}
	if err := parseContactPropFlag("--phonetic_display_name=Arisu", updates); err != nil || updates[uint32(mapi.PrAddressBookPhoneticDisplayName)] != "Arisu" {
		t.Errorf("parseContactPropFlag phonetic failed: %v, %v", err, updates)
	}
	if err := parseContactPropFlag("--invalid=x", updates); err == nil {
		t.Error("expected error for unknown contact field")
	}
}

func TestParseFetchmailFlags(t *testing.T) {
	e := directory.FetchmailEntry{}
	for idx, arg := range []string{"--server=imap.test", "--port=993", "--user=u", "--password=p", "--protocol=imap", "--fetchall", "--keep"} {
		if err := parseFetchmailFlag(arg, &e); err != nil {
			t.Fatalf("parseFetchmailFlag[%d](%q) failed: %v", idx, arg, err)
		}
	}
	if e.SrcServer != "imap.test" || e.SrcPort != 993 || !e.FetchAll || !e.Keep {
		t.Errorf("unexpected fetchmail entry: %+v", e)
	}
}
