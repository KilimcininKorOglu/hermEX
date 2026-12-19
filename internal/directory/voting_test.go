package directory

import (
	"testing"
	"time"
)

func TestVotingButtonSettingsAndValidation(t *testing.T) {
	def := DefaultVotingButtonSettings()
	if err := ValidateVotingButtonSettings(def); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	badCases := []VotingButtonSettings{
		{MaxOptions: 1, MaxOptionLength: 40, MaxCommentLength: 100},
		{MaxOptions: 25, MaxOptionLength: 40, MaxCommentLength: 100},
		{MaxOptions: 5, MaxOptionLength: 2, MaxCommentLength: 100},
		{MaxOptions: 5, MaxOptionLength: 40, MaxCommentLength: -1},
	}
	for i := range badCases {
		if err := ValidateVotingButtonSettings(badCases[i]); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestVotingButtonsMySQLRoundTrip(t *testing.T) {
	dir, db := freshDirectory(t)
	defer cleanTables(t, db)
	s := VotingButtonSettings{
		Enabled: true, AllowCustomOptions: false, AllowExternalTNEF: true, AllowResponseComment: true,
		MaxOptions: 6, MaxOptionLength: 50, MaxCommentLength: 300,
	}
	if err := dir.SetVotingButtonSettings(s); err != nil {
		t.Fatalf("SetVotingButtonSettings: %v", err)
	}
	got, found, err := dir.GetVotingButtonSettings()
	if err != nil || !found || got.MaxOptions != 6 || !got.AllowExternalTNEF || got.AllowCustomOptions {
		t.Fatalf("GetVotingButtonSettings = (%+v, %v, %v)", got, found, err)
	}
	msg := seedVotingMessage(t, dir)
	verifyVotingResponsesMySQL(t, dir, msg.ID)
	verifyAdminListVotingMySQL(t, dir, msg.OrganizerEmail)
}

func seedVotingMessage(t *testing.T, dir *SQLDirectory) VotingMessage {
	t.Helper()
	msg, err := dir.UpsertVotingMessage(VotingMessage{
		InternetMessageID: "<vote-1@hermex.test>",
		ConversationID:    "0102030405060708090a0b0c0d0e0f10",
		OrganizerEmail:    "Alice@Hermex.Test",
		Subject:           "Release Go/No-Go",
		Options:           []VotingOptionSpec{{ID: 1, Label: "Approve", SendBehavior: VotingSendPrompt}, {ID: 2, Label: "Reject", SendBehavior: VotingSendPrompt}},
		SendBehavior:      VotingSendPrompt,
		SentMessageID:     42,
		Recipients:        []string{"Bob@Hermex.Test", "bob@hermex.test", "carol@hermex.test"},
	})
	if err != nil {
		t.Fatalf("UpsertVotingMessage: %v", err)
	}
	if len(msg.Recipients) != 2 || msg.OrganizerEmail != "alice@hermex.test" {
		t.Fatalf("normalized message unexpected: %+v", msg)
	}
	return msg
}

func verifyVotingResponsesMySQL(t *testing.T, dir *SQLDirectory, msgID string) {
	t.Helper()
	t1 := time.Now().UTC().Add(-time.Minute).Unix()
	t2 := time.Now().UTC().Unix()
	if err := dir.UpsertVotingResponse(VotingResponse{
		VotingMessageID: msgID, VoterEmail: "bob@hermex.test", OptionID: 2, OptionLabel: "Reject", Comment: "Wait", Source: "webmail", RespondedAt: t1,
	}); err != nil {
		t.Fatalf("first UpsertVotingResponse: %v", err)
	}
	if err := dir.UpsertVotingResponse(VotingResponse{
		VotingMessageID: msgID, VoterEmail: "BOB@hermex.test", OptionID: 1, OptionLabel: "Approve", Comment: "Ready", Source: "mapi", RespondedAt: t2,
	}); err != nil {
		t.Fatalf("second UpsertVotingResponse: %v", err)
	}
	resps, err := dir.ListVotingResponses(msgID)
	if err != nil || len(resps) != 1 || resps[0].OptionID != 1 || resps[0].Source != "mapi" {
		t.Fatalf("ListVotingResponses = (%+v, %v)", resps, err)
	}
}

func verifyAdminListVotingMySQL(t *testing.T, dir *SQLDirectory, org string) {
	t.Helper()
	list, err := dir.AdminListVotingMessages(org, 10)
	if err != nil || len(list) != 1 || list[0].ResponseCount != 1 {
		t.Fatalf("AdminListVotingMessages = (%+v, %v)", list, err)
	}
	byConv, found, err := dir.GetVotingMessageByConversation(org, "0102030405060708090a0b0c0d0e0f10")
	if err != nil || !found || byConv.InternetMessageID != "<vote-1@hermex.test>" {
		t.Fatalf("GetVotingMessageByConversation = (%+v, %v, %v)", byConv, found, err)
	}
}
