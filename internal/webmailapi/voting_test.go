package webmailapi

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/voting"
)

type webVotingAccounts struct {
	directory.StaticAccounts
	settings directory.VotingButtonSettings
	messages map[string]directory.VotingMessage
	resps    map[string][]directory.VotingResponse
}

func (a *webVotingAccounts) GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error) {
	return a.settings, true, nil
}

func (a *webVotingAccounts) UpsertVotingMessage(m directory.VotingMessage) (directory.VotingMessage, error) {
	if m.ID == "" {
		m.ID = "vm_web_1"
	}
	a.messages[strings.ToLower(m.OrganizerEmail)+"|"+m.InternetMessageID] = m
	return m, nil
}

func (a *webVotingAccounts) GetVotingMessageByInternetID(org, mid string) (directory.VotingMessage, bool, error) {
	m, ok := a.messages[strings.ToLower(org)+"|"+strings.TrimSpace(mid)]
	return m, ok, nil
}

func (a *webVotingAccounts) GetVotingMessageByConversation(org, conv string) (directory.VotingMessage, bool, error) {
	for _, m := range a.messages {
		if strings.EqualFold(m.OrganizerEmail, org) && strings.EqualFold(m.ConversationID, conv) {
			return m, true, nil
		}
	}
	return directory.VotingMessage{}, false, nil
}

func (a *webVotingAccounts) UpsertVotingResponse(r directory.VotingResponse) error {
	list := a.resps[r.VotingMessageID]
	for i := range list {
		if strings.EqualFold(list[i].VoterEmail, r.VoterEmail) {
			list[i] = r
			a.resps[r.VotingMessageID] = list
			return nil
		}
	}
	a.resps[r.VotingMessageID] = append(list, r)
	return nil
}

func (a *webVotingAccounts) ListVotingResponses(id string) ([]directory.VotingResponse, error) {
	return a.resps[id], nil
}

func TestVotingPolicySendVoteAndSummary(t *testing.T) {
	tmp := t.TempDir()
	aliceDir := filepath.Join(tmp, "alice")
	bobDir := filepath.Join(tmp, "bob")
	aliceStore, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	defer closeTestStore(t, aliceStore)
	bobStore, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	defer closeTestStore(t, bobStore)
	acc := &webVotingAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: aliceDir},
			"bob@hermex.test":   {MailboxPath: bobDir},
		},
		settings: directory.DefaultVotingButtonSettings(),
		messages: map[string]directory.VotingMessage{},
		resps:    map[string][]directory.VotingResponse{},
	}
	secret := []byte("unit-test-secret-0123456789abcdef")
	srv := NewServer(acc, acc, nil, "hermex.test", secret, "", false)

	checkVotingPolicyAndSend(t, srv, secret, aliceDir)
	bobMsgs, err := bobStore.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(bobMsgs) != 1 {
		t.Fatalf("bob inbox = (%+v, %v)", bobMsgs, err)
	}
	checkVoteSubmission(t, srv, secret, bobDir, messageID("inbox", bobMsgs[0].UID))
	checkOrganizerVotingSummary(t, srv, secret, aliceDir, aliceStore, acc)
}

func checkVotingPolicyAndSend(t *testing.T, srv *Server, secret []byte, aliceDir string) {
	t.Helper()
	polRec := mergeCookieReq(t, srv, secret, "alice@hermex.test", aliceDir, http.MethodGet, "/api/v1/voting/policy", nil)
	if polRec.Code != http.StatusOK || !strings.Contains(polRec.Body.String(), "approve_reject") {
		t.Fatalf("policy status=%d body=%s", polRec.Code, polRec.Body.String())
	}
	sendBody := `{"to":["bob@hermex.test"],"subject":"Launch","body":"Approve launch?","votingOptions":["Approve","Reject"],"votingSendBehavior":"prompt"}`
	sendRec := mergeCookieReq(t, srv, secret, "alice@hermex.test", aliceDir, http.MethodPost, "/api/v1/mail/send", []byte(sendBody))
	if sendRec.Code != http.StatusOK {
		t.Fatalf("send voting mail status=%d body=%s", sendRec.Code, sendRec.Body.String())
	}
}

func checkVoteSubmission(t *testing.T, srv *Server, secret []byte, bobDir, bobID string) {
	t.Helper()
	badRec := mergeCookieReq(t, srv, secret, "bob@hermex.test", bobDir, http.MethodPost, "/api/v1/mail/vote", []byte(`{"messageId":"`+bobID+`","optionLabel":"Hack"}`))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid vote status=%d body=%s", badRec.Code, badRec.Body.String())
	}
	votePayload, err := json.Marshal(map[string]any{"messageId": bobID, "optionId": 1, "comment": "Looks good"})
	if err != nil {
		t.Fatalf("marshal vote: %v", err)
	}
	voteRec := mergeCookieReq(t, srv, secret, "bob@hermex.test", bobDir, http.MethodPost, "/api/v1/mail/vote", votePayload)
	if voteRec.Code != http.StatusOK || !strings.Contains(voteRec.Body.String(), "Approve") {
		t.Fatalf("vote status=%d body=%s", voteRec.Code, voteRec.Body.String())
	}
}

func checkOrganizerVotingSummary(t *testing.T, srv *Server, secret []byte, aliceDir string, aliceStore *objectstore.Store, acc *webVotingAccounts) {
	t.Helper()
	aliceSent, err := aliceStore.ListMessages(int64(mapi.PrivateFIDSentItems))
	if err != nil || len(aliceSent) != 1 {
		t.Fatalf("alice sent = (%+v, %v)", aliceSent, err)
	}
	aliceInbox, err := aliceStore.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(aliceInbox) != 1 {
		t.Fatalf("alice inbox reply = (%+v, %v)", aliceInbox, err)
	}
	replyRaw, err := aliceStore.GetMessageRaw(int64(mapi.PrivateFIDInbox), aliceInbox[0].UID)
	if err != nil {
		t.Fatalf("read reply raw: %v", err)
	}
	if _, pErr := voting.ProcessInboundResponse(aliceStore, acc, "bob@hermex.test", "alice@hermex.test", replyRaw, aliceInbox[0].ID, time.Now().UTC()); pErr != nil {
		t.Fatalf("ProcessInboundResponse: %v", pErr)
	}
	sumRec := mergeCookieReq(t, srv, secret, "alice@hermex.test", aliceDir, http.MethodGet, "/api/v1/mail/voting-summary?id="+messageID("sent", aliceSent[0].UID), nil)
	if sumRec.Code != http.StatusOK || !strings.Contains(sumRec.Body.String(), `"respondedCount":1`) {
		t.Fatalf("summary status=%d body=%s", sumRec.Code, sumRec.Body.String())
	}
}

func closeTestStore(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}
