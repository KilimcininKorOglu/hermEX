package objectstore

import (
	"context"
	"encoding/xml"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func TestQuickStepsCRUDAndExecutionWithDraft(t *testing.T) {
	s, err := Open(t.TempDir())
	mustNoErr(t, "open", err)
	t.Cleanup(func() { mustClose(t, s) })

	assertQuickStepFolderAndRenID(t, s)
	resolveSlug := func(slug string) (int64, bool) {
		if slug == "archive" {
			return int64(mapi.PrivateFIDArchive), true
		}
		return 0, false
	}
	created := createTriageQuickStep(t, s, resolveSlug)
	rawMsg := []byte("From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Status\r\nMessage-ID: <m1@example.com>\r\n\r\nHello team\r\n")
	info := mustAppendMessage(t, s, int64(mapi.PrivateFIDInbox), rawMsg, time.Now(), 0)
	assertZAPIgnoresQuickSteps(t, s)
	assertQuickStepExecutionResult(t, s, created.ID, info.ID, resolveSlug)
	assertQuickStepUpdatePreservesAttrsAndDelete(t, s, created.ID, resolveSlug)
}

func assertQuickStepFolderAndRenID(t *testing.T, s *Store) {
	t.Helper()
	qsFID, err := s.EnsureQuickStepFolder()
	mustNoErr(t, "ensure folder", err)
	if qsFID < int64(mapi.PrivateFIDUnassignedStart) {
		t.Fatalf("quick step folder id %d must be dynamically allocated", qsFID)
	}
	ren, err := s.BuildAdditionalRenEntryIdsEx()
	mustNoErr(t, "build ren", err)
	blocks, err := oxcfg.DecodeAdditionalRenEntryIdsEx(ren)
	mustNoErr(t, "decode ren", err)
	eid, ok := oxcfg.FindAdditionalRenEntryID(blocks, oxcfg.RenPersistCombinedActions)
	if !ok {
		t.Fatal("RSF_PID_COMBINED_ACTIONS missing from PidTagAdditionalRenEntryIdsEx")
	}
	if parsedFID, pOK := s.ParseFolderLongTermEntryID(eid); !pOK || parsedFID != qsFID {
		t.Fatalf("ren entry id resolved to (%d, %v), want %d", parsedFID, pOK, qsFID)
	}
}

func createTriageQuickStep(t *testing.T, s *Store, resolveSlug func(string) (int64, bool)) oxcfg.QuickStep {
	t.Helper()
	created, err := s.CreateQuickStep(oxcfg.QuickStep{
		Name:    "Triage & Reply",
		Tooltip: "Mark read, flag, categorize, archive, draft reply",
		Ordinal: 1,
		Actions: []oxcfg.QuickStepAction{
			{Type: oxcfg.QuickStepMarkRead},
			{Type: oxcfg.QuickStepFlag, FlagStatus: FlagStatusFlagged},
			{Type: oxcfg.QuickStepCategorize, Categories: []string{"VIP"}},
			{Type: oxcfg.QuickStepReply, Body: "Thanks, received."},
			{Type: oxcfg.QuickStepMove, FolderSlug: "archive"},
		},
		OtherAttrs: []xml.Attr{{Name: xml.Name{Local: "OutlookFlag"}, Value: "preserved"}},
	}, resolveSlug)
	mustNoErr(t, "create quick step", err)
	return created
}

func assertZAPIgnoresQuickSteps(t *testing.T, s *Store) {
	t.Helper()
	zapRes, err := s.ExecuteZAP(context.Background(), ZAPScanOpts{Senders: []string{"sender@example.com"}, DryRun: true}, nil)
	mustNoErr(t, "zap", err)
	if zapRes.MessagesScanned != 1 {
		t.Fatalf("zap scanned %d messages, want only the 1 normal mail", zapRes.MessagesScanned)
	}
}

func assertQuickStepExecutionResult(t *testing.T, s *Store, stepID, msgID int64, resolveSlug func(string) (int64, bool)) {
	t.Helper()
	runRes, err := s.ExecuteQuickStep(stepID, []int64{msgID}, resolveSlug)
	mustNoErr(t, "execute quick step", err)
	if runRes.Processed != 1 || runRes.MovedTo != "archive" || runRes.DraftMessageID == 0 || runRes.DraftUID == 0 {
		t.Fatalf("unexpected run result: %+v", runRes)
	}
	draftMsg, err := s.OpenMessage(runRes.DraftMessageID)
	mustNoErr(t, "open draft", err)
	if subj := propOr(draftMsg.Props, mapi.PrSubject, ""); subj != "Re: Status" {
		t.Fatalf("draft subject = %q, want Re: Status", subj)
	}
	archIDs, err := s.ListMessageIDs(int64(mapi.PrivateFIDArchive))
	mustNoErr(t, "list archive", err)
	if len(archIDs) != 1 {
		t.Fatalf("archive message count = %d, want 1", len(archIDs))
	}
	cats, err := s.GetCategories(archIDs[0])
	mustNoErr(t, "get categories", err)
	if len(cats) != 1 || cats[0] != "VIP" {
		t.Fatalf("categories after quick step = %v, want [VIP]", cats)
	}
}

func assertQuickStepUpdatePreservesAttrsAndDelete(t *testing.T, s *Store, stepID int64, resolveSlug func(string) (int64, bool)) {
	t.Helper()
	updated, err := s.UpdateQuickStep(stepID, oxcfg.QuickStep{
		Name:    "Triage v2",
		Ordinal: 2,
		Actions: []oxcfg.QuickStepAction{{Type: oxcfg.QuickStepMarkRead}},
	}, resolveSlug)
	mustNoErr(t, "update quick step", err)
	list, err := s.ListQuickSteps()
	mustNoErr(t, "list quick steps", err)
	if len(list) != 1 || list[0].Name != updated.Name || len(list[0].OtherAttrs) != 1 || list[0].OtherAttrs[0].Value != "preserved" {
		t.Fatalf("unexpected list after update: %+v", list)
	}
	mustNoErr(t, "delete quick step", s.DeleteQuickStep(stepID))
	if empty, lErr := s.ListQuickSteps(); lErr != nil || len(empty) != 0 {
		t.Fatalf("list after delete = (%+v, %v), want empty", empty, lErr)
	}
}
