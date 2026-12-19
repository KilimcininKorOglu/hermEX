package ews

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/voting"
)

func TestEWSVotingStreamRoundTripAndPlainHeaders(t *testing.T) {
	st := openEWSTestStore(t)
	opts := []voting.Option{
		{ID: 1, Label: "Onayla", SendBehavior: voting.SendBehaviorPrompt},
		{ID: 2, Label: "Reddet", SendBehavior: voting.SendBehaviorPrompt},
	}
	ext, err := voting.BuildStreamProps(st, opts)
	if err != nil {
		t.Fatalf("BuildStreamProps: %v", err)
	}
	raw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nMessage-Id: <ews-vote@hermex.test>\r\nSubject: Vote\r\n\r\nBody")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, time.Now().UTC(), objectstore.FlagSeen)
	if err != nil {
		t.Fatalf("append sent: %v", err)
	}
	if _, err := storeExtended(st, info, ext); err != nil {
		t.Fatalf("storeExtended: %v", err)
	}
	msg, err := st.OpenMessage(info.ID)
	if err != nil {
		t.Fatalf("OpenMessage: %v", err)
	}
	if !oxcmail.HasRichMAPIProps(msg, st.ExportOptions()) {
		t.Fatal("expected HasRichMAPIProps true on EWS message")
	}
	meta := readVotingMeta(st, msg.Props, []string{"bob@hermex.test", "ext@example.org"})
	if len(meta.options) != 2 || meta.options[0].Label != "Onayla" {
		t.Fatalf("readVotingMeta = %+v", meta)
	}
	decorated := decorateVotingPlain(raw, meta)
	if !strings.Contains(string(decorated), voting.HeaderOptions+":") {
		t.Fatalf("expected X-Hermex-Voting-Options header: %s", decorated)
	}
}

func openEWSTestStore(t *testing.T) *objectstore.Store {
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
