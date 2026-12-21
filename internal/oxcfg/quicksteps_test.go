package oxcfg

import (
	"strings"
	"testing"
)

func TestQuickStepXMLRoundTripAndUnknownPreservation(t *testing.T) {
	inXML := `<?xml version="1.0" encoding="utf-8"?>
<CombinedAction Name="Escalate" Tooltip="Flag and forward" Icon="Forward" Ordinal="10" Shortcut="2" Version="147153" CustomAttr="keep-me">
  <ActionMoveToFolder Slug="archive"><Folder>01020304</Folder></ActionMoveToFolder>
  <ActionMarkAsRead />
  <ActionFlag Status="2" />
  <ActionCategorize><Category>VIP</Category><Category>Urgent</Category></ActionCategorize>
  <ActionForward><Recipient>lead@example.com</Recipient><Subject>Esc: review</Subject><Body>Please check</Body></ActionForward>
  <OutlookCustomNode Mode="strict"><Inner>abc</Inner></OutlookCustomNode>
</CombinedAction>`

	qs, err := DecodeQuickStepXML([]byte(inXML))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertDecodedQuickStep(t, qs)
	encoded, err := EncodeQuickStepXML(qs)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	out := string(encoded)
	for _, want := range []string{`CustomAttr="keep-me"`, `<OutlookCustomNode Mode="strict"><Inner>abc</Inner></OutlookCustomNode>`, `<ActionCategorize>`} {
		if !strings.Contains(out, want) {
			t.Fatalf("re-encoded XML dropped %s:\n%s", want, out)
		}
	}
}

func assertDecodedQuickStep(t *testing.T, qs QuickStep) {
	t.Helper()
	if qs.Name != "Escalate" || qs.Shortcut != 2 || len(qs.Actions) != 5 {
		t.Fatalf("unexpected decoded quick step: %+v", qs)
	}
	if qs.Actions[0].FolderEntryIDHex != "01020304" || qs.Actions[0].FolderSlug != "archive" {
		t.Fatalf("move action mismatch: %+v", qs.Actions[0])
	}
	if len(qs.Actions[3].Categories) != 2 || qs.Actions[3].Categories[0] != "VIP" {
		t.Fatalf("categorize mismatch: %+v", qs.Actions[3])
	}
	if qs.Actions[4].Type != QuickStepForward || qs.Actions[4].Subject != "Esc: review" {
		t.Fatalf("forward mismatch: %+v", qs.Actions[4])
	}
}

func TestQuickStepXMLRejectsInvalidInput(t *testing.T) {
	if _, err := DecodeQuickStepXML([]byte("")); err == nil {
		t.Fatal("expected error for empty XML")
	}
	if _, err := DecodeQuickStepXML([]byte("<WrongRoot/>")); err == nil {
		t.Fatal("expected error for non-CombinedAction root")
	}
	if _, err := EncodeQuickStepXML(QuickStep{Name: "   "}); err == nil {
		t.Fatal("expected error for blank quick step name")
	}
	if _, err := EncodeQuickStepXML(QuickStep{Name: "Bad", Actions: []QuickStepAction{{Type: "shell_exec"}}}); err == nil {
		t.Fatal("expected error for unsupported action type")
	}
}
