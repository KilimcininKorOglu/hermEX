package objectstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func TestUpdateDraftMessageInPlacePreservesUIDAndRefreshesIndex(t *testing.T) {
	s := openSeededStore(t)
	drafts := int64(mapi.PrivateFIDDraft)
	raw1 := []byte("From: alice@test.local\r\nTo: bob@test.local\r\nSubject: Draft v1\r\n\r\nInitial body alpha")
	info1 := mustAppendMessage(t, s, drafts, raw1, time.Unix(1700000000, 0), FlagDraft|FlagSeen)

	beforeCNs, err := s.FolderMessageChangeNumbers(drafts)
	mustNoErr(t, "before FolderMessageChangeNumbers", err)
	beforeCN := beforeCNs[info1.ID]

	updatedMsg := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrSubject, Value: "Draft v2 updated"},
			{Tag: mapi.PrSenderName, Value: "Alice"},
			{Tag: mapi.PrSenderSmtpAddress, Value: "alice@test.local"},
			{Tag: mapi.PrSentRepresentingName, Value: "Alice"},
			{Tag: mapi.PrSentRepresentingSmtpAddress, Value: "alice@test.local"},
			{Tag: mapi.PrBody, Value: "Edited body beta"},
			{Tag: mapi.PrImportance, Value: int32(2)},
		},
		Recipients: []mapi.PropertyValues{
			{
				{Tag: mapi.PrDisplayName, Value: "Charlie"},
				{Tag: mapi.PrSmtpAddress, Value: "charlie@test.local"},
				{Tag: mapi.PrRecipientType, Value: int32(mapi.RecipTo)},
			},
		},
		Attachments: []oxcmail.Attachment{
			{
				Props: mapi.PropertyValues{
					{Tag: mapi.PrAttachFilename, Value: "note.txt"},
					{Tag: mapi.PrAttachLongFilename, Value: "note.txt"},
					{Tag: mapi.PrAttachMimeTag, Value: "text/plain"},
					{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
					{Tag: mapi.PrAttachDataBin, Value: []byte("hello attach")},
				},
			},
		},
	}

	info2, err := s.UpdateDraftMessageInPlace(drafts, info1.UID, updatedMsg, FlagDraft|FlagSeen|FlagFlagged)
	mustNoErr(t, "UpdateDraftMessageInPlace", err)
	wantEq(t, "UID preserved", info2.UID, info1.UID)
	wantEq(t, "ID preserved", info2.ID, info1.ID)
	wantEq(t, "updated Subject", info2.Subject, "Draft v2 updated")
	wantEq(t, "updated HasAttachments", info2.HasAttachments, true)

	afterCNs, err := s.FolderMessageChangeNumbers(drafts)
	mustNoErr(t, "after FolderMessageChangeNumbers", err)
	if afterCNs[info1.ID] <= beforeCN {
		t.Fatalf("change_number did not advance: before=%d after=%d", beforeCN, afterCNs[info1.ID])
	}

	raw2, err := s.GetMessageRaw(drafts, info1.UID)
	mustNoErr(t, "GetMessageRaw after update", err)
	if len(raw2) == 0 {
		t.Fatal("GetMessageRaw returned empty")
	}

	page, err := s.SearchMessages(context.Background(), SearchQuery{
		FolderIDs: []int64{drafts},
		General:   []string{"beta"},
	})
	mustNoErr(t, "SearchMessages new body", err)
	wantEq(t, "search hit count for new text", len(page.Hits), 1)

	oldPage, err := s.SearchMessages(context.Background(), SearchQuery{
		FolderIDs: []int64{drafts},
		General:   []string{"alpha"},
	})
	mustNoErr(t, "SearchMessages stale body", err)
	wantEq(t, "search hit count for stale text", len(oldPage.Hits), 0)

	if gotInfo, err := s.UpdateDraftMessageInPlace(drafts, 99999, updatedMsg, FlagDraft); !errors.Is(err, ErrNotFound) || gotInfo.UID != 0 {
		t.Fatalf("missing UID returned uid=%d err=%v, want ErrNotFound", gotInfo.UID, err)
	}
}
