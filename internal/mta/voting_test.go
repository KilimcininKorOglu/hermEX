package mta

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/voting"
)

type votingTestAccounts struct {
	paths    map[string]string
	settings directory.VotingButtonSettings
	messages map[string]directory.VotingMessage
	resps    map[string][]directory.VotingResponse
}

func (a *votingTestAccounts) Resolve(addr string) (string, bool) {
	p, ok := a.paths[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

func (a *votingTestAccounts) GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error) {
	return a.settings, true, nil
}

func (a *votingTestAccounts) UpsertVotingMessage(m directory.VotingMessage) (directory.VotingMessage, error) {
	if m.ID == "" {
		m.ID = "vm_mta_1"
	}
	a.messages[strings.ToLower(m.OrganizerEmail)+"|"+m.InternetMessageID] = m
	return m, nil
}

func (a *votingTestAccounts) GetVotingMessageByInternetID(org, mid string) (directory.VotingMessage, bool, error) {
	m, ok := a.messages[strings.ToLower(org)+"|"+strings.TrimSpace(mid)]
	return m, ok, nil
}

func (a *votingTestAccounts) GetVotingMessageByConversation(org, conv string) (directory.VotingMessage, bool, error) {
	for _, m := range a.messages {
		if strings.EqualFold(m.OrganizerEmail, org) && strings.EqualFold(m.ConversationID, conv) {
			return m, true, nil
		}
	}
	return directory.VotingMessage{}, false, nil
}

func (a *votingTestAccounts) UpsertVotingResponse(r directory.VotingResponse) error {
	a.resps[r.VotingMessageID] = []directory.VotingResponse{r}
	return nil
}

func (a *votingTestAccounts) ListVotingResponses(id string) ([]directory.VotingResponse, error) {
	return a.resps[id], nil
}

func TestSplitLocalExternalForVotingTNEF(t *testing.T) {
	acc := &votingTestAccounts{paths: map[string]string{"bob@hermex.test": "/tmp/bob"}}
	plain, rich := SplitLocalExternal(acc, []string{"bob@hermex.test", "ext@example.org"}, false)
	if len(plain) != 1 || plain[0] != "ext@example.org" || len(rich) != 1 || rich[0] != "bob@hermex.test" {
		t.Fatalf("SplitLocalExternal(false) = (plain=%v, rich=%v)", plain, rich)
	}
	plainAll, richAll := SplitLocalExternal(acc, []string{"bob@hermex.test", "ext@example.org"}, true)
	if len(plainAll) != 0 || len(richAll) != 2 {
		t.Fatalf("SplitLocalExternal(true) = (plain=%v, rich=%v)", plainAll, richAll)
	}
}

func TestVotingResponseAutoProcessedOnDelivery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	acc := &votingTestAccounts{
		paths:    map[string]string{"alice@hermex.test": dir},
		settings: directory.DefaultVotingButtonSettings(),
		messages: map[string]directory.VotingMessage{},
		resps:    map[string][]directory.VotingResponse{},
	}
	sentRaw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-Id: <vote-mta@hermex.test>\r\nSubject: Q4\r\n\r\nVote")
	sent, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), sentRaw, time.Now().UTC(), objectstore.FlagSeen)
	if err != nil {
		t.Fatalf("append sent: %v", err)
	}
	opts := []voting.Option{{ID: 1, Label: "Approve", SendBehavior: voting.SendBehaviorAuto}, {ID: 2, Label: "Reject", SendBehavior: voting.SendBehaviorAuto}}
	if err := voting.WriteVerbStreamProps(st, sent.ID, opts); err != nil {
		t.Fatalf("write verb stream: %v", err)
	}
	if err := st.SetMessageProperties(sent.ID, mapi.PropertyValues{{Tag: mapi.PrInternetMessageID, Value: "<vote-mta@hermex.test>"}}); err != nil {
		t.Fatalf("set mid: %v", err)
	}
	replyRaw := voting.AddResponseHeader([]byte("From: bob@hermex.test\r\nTo: alice@hermex.test\r\nIn-Reply-To: <vote-mta@hermex.test>\r\nSubject: Approve: Q4\r\n\r\nApproved"), "Approve")
	replyInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), replyRaw, time.Now().UTC(), 0)
	if err != nil {
		t.Fatalf("append reply: %v", err)
	}
	autoProcessVotingResponse(acc, st, "bob@hermex.test", "alice@hermex.test", replyRaw, time.Now().UTC(), replyInfo)
	resps, err := acc.ListVotingResponses("vm_mta_1")
	if err != nil || len(resps) != 1 || resps[0].OptionLabel != "Approve" {
		t.Fatalf("ListVotingResponses = (%+v, %v)", resps, err)
	}
}
