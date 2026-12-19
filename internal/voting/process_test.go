package voting

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeVotingStore struct {
	settings directory.VotingButtonSettings
	hasSet   bool
	messages map[string]directory.VotingMessage
	resps    map[string][]directory.VotingResponse
}

func newFakeVotingStore() *fakeVotingStore {
	return &fakeVotingStore{
		settings: directory.DefaultVotingButtonSettings(),
		hasSet:   true,
		messages: map[string]directory.VotingMessage{},
		resps:    map[string][]directory.VotingResponse{},
	}
}

func (f *fakeVotingStore) GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error) {
	return f.settings, f.hasSet, nil
}

func (f *fakeVotingStore) UpsertVotingMessage(m directory.VotingMessage) (directory.VotingMessage, error) {
	if m.ID == "" {
		m.ID = "vm_1"
	}
	f.messages[strings.ToLower(m.OrganizerEmail)+"|"+m.InternetMessageID] = m
	return m, nil
}

func (f *fakeVotingStore) GetVotingMessageByInternetID(organizer, internetMsgID string) (directory.VotingMessage, bool, error) {
	m, ok := f.messages[strings.ToLower(organizer)+"|"+strings.TrimSpace(internetMsgID)]
	return m, ok, nil
}

func (f *fakeVotingStore) GetVotingMessageByConversation(organizer, convID string) (directory.VotingMessage, bool, error) {
	for _, m := range f.messages {
		if strings.EqualFold(m.OrganizerEmail, organizer) && strings.EqualFold(m.ConversationID, convID) {
			return m, true, nil
		}
	}
	return directory.VotingMessage{}, false, nil
}

func (f *fakeVotingStore) UpsertVotingResponse(r directory.VotingResponse) error {
	list := f.resps[r.VotingMessageID]
	for i := range list {
		if strings.EqualFold(list[i].VoterEmail, r.VoterEmail) {
			list[i] = r
			f.resps[r.VotingMessageID] = list
			return nil
		}
	}
	f.resps[r.VotingMessageID] = append(list, r)
	return nil
}

func (f *fakeVotingStore) ListVotingResponses(id string) ([]directory.VotingResponse, error) {
	return f.resps[id], nil
}

func TestProcessInboundResponseAggregatesAndUpdatesSentItems(t *testing.T) {
	st := openVotingTestStore(t)
	sentID, recipID := seedSentVotingItem(t, st)
	vs := newFakeVotingStore()

	badRaw := []byte("From: bob@hermex.test\r\nTo: alice@hermex.test\r\nIn-Reply-To: <vote-org@hermex.test>\r\nSubject: Maybe: Plan\r\n\r\nNote")
	badID := appendVotingReply(t, st, badRaw, "Tampered")
	handled, err := ProcessInboundResponse(st, vs, "bob@hermex.test", "alice@hermex.test", badRaw, badID, time.Now().UTC())
	if err != nil || handled {
		t.Fatalf("expected tampered option ignored, got handled=%v err=%v", handled, err)
	}

	r1Raw := AddResponseHeader([]byte("From: bob@hermex.test\r\nTo: alice@hermex.test\r\nIn-Reply-To: <vote-org@hermex.test>\r\nSubject: Reddet: Plan\r\n\r\nBekleyelim\r\n> quoted"), "Reddet")
	r1ID := appendVotingReply(t, st, r1Raw, "")
	handled, err = ProcessInboundResponse(st, vs, "bob@hermex.test", "alice@hermex.test", r1Raw, r1ID, time.Unix(1700000000, 0).UTC())
	if err != nil || !handled {
		t.Fatalf("reply 1 handled=%v err=%v", handled, err)
	}

	r2Raw := []byte("From: bob@hermex.test\r\nTo: alice@hermex.test\r\nIn-Reply-To: <vote-org@hermex.test>\r\nSubject: Onayla: Plan\r\n\r\nTamam")
	r2ID := appendVotingReply(t, st, r2Raw, "Onayla")
	handled, err = ProcessInboundResponse(st, vs, "bob@hermex.test", "alice@hermex.test", r2Raw, r2ID, time.Unix(1700000100, 0).UTC())
	if err != nil || !handled {
		t.Fatalf("reply 2 handled=%v err=%v", handled, err)
	}

	verifyProcessedVoteResult(t, st, vs, sentID, recipID)
}

func openVotingTestStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "alice"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	return st
}

func appendVotingReply(t *testing.T, st *objectstore.Store, raw []byte, verbResp string) int64 {
	t.Helper()
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now().UTC(), 0)
	if err != nil {
		t.Fatalf("append reply: %v", err)
	}
	if verbResp != "" {
		if err := WriteVerbResponseProps(st, info.ID, verbResp); err != nil {
			t.Fatalf("write verb response: %v", err)
		}
	}
	return info.ID
}

func seedSentVotingItem(t *testing.T, st *objectstore.Store) (sentID, recipID int64) {
	t.Helper()
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-Id: <vote-org@hermex.test>\r\nSubject: Plan\r\n\r\nLutfen secin")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, time.Now().UTC(), objectstore.FlagSeen)
	if err != nil {
		t.Fatalf("append sent: %v", err)
	}
	opts := []Option{{ID: 1, Label: "Onayla", SendBehavior: SendBehaviorPrompt}, {ID: 2, Label: "Reddet", SendBehavior: SendBehaviorPrompt}}
	if err := WriteVerbStreamProps(st, info.ID, opts); err != nil {
		t.Fatalf("WriteVerbStreamProps: %v", err)
	}
	if err := st.SetMessageProperties(info.ID, mapi.PropertyValues{{Tag: mapi.PrInternetMessageID, Value: "<vote-org@hermex.test>"}}); err != nil {
		t.Fatalf("set internet message id: %v", err)
	}
	var rcpt mapi.PropertyValues
	rcpt.Set(mapi.PrRecipientType, int32(mapi.RecipTo))
	rcpt.Set(mapi.PrSmtpAddress, "bob@hermex.test")
	rcpt.Set(mapi.PrEmailAddress, "bob@hermex.test")
	rcpt.Set(mapi.PrAddrType, "SMTP")
	if err := st.ReplaceRecipients(info.ID, []mapi.PropertyValues{rcpt}); err != nil {
		t.Fatalf("replace recipients: %v", err)
	}
	list, err := st.ListRecipients(info.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListRecipients = (%+v, %v)", list, err)
	}
	return info.ID, list[0].ID
}

func verifyProcessedVoteResult(t *testing.T, st *objectstore.Store, vs *fakeVotingStore, sentID, recipID int64) {
	t.Helper()
	resps, err := vs.ListVotingResponses("vm_1")
	if err != nil || len(resps) != 1 || resps[0].OptionID != 1 || resps[0].OptionLabel != "Onayla" || resps[0].Comment != "Tamam" || resps[0].Source != "mapi" {
		t.Fatalf("aggregated responses = (%+v, %v)", resps, err)
	}
	row, err := st.GetRecipientProperties(recipID, mapi.PrRecipientTrackStatus, mapi.PrRecipientTrackStatusTime)
	if err != nil {
		t.Fatalf("GetRecipientProperties: %v", err)
	}
	track, ok := row.Get(mapi.PrRecipientTrackStatus)
	if !ok || track != int32(1) {
		t.Fatalf("PrRecipientTrackStatus = (%v, %v), want 1 (sent=%d)", track, ok, sentID)
	}
}
