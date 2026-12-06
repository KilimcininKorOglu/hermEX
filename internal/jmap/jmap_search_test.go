package jmap

import (
	"slices"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedJMAPLongBodyFolder(t *testing.T, mbox string) string {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	projects, err := st.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatal(err)
	}
	q4, err := st.CreateFolder(&projects, "Q4")
	if err != nil {
		t.Fatal(err)
	}
	longPrefix := strings.Repeat("padding text ", 25)
	raw := []byte("From: ceo@ext.test\r\nTo: alice@test.example\r\nSubject: Long Body Check\r\n\r\n" +
		longPrefix + "DeepBodyNeedleFoundHere.\r\n")
	if _, err := st.AppendMessage(q4, raw, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: other@ext.test\r\nSubject: Other Folder Item\r\n\r\nInboxOnlyNeedle.\r\n"),
		time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return MailboxID(q4)
}

func extractQueryIDs(t *testing.T, resp []any) []string {
	t.Helper()
	rawIDs, ok := resp[1].(map[string]any)["ids"].([]any)
	if !ok {
		t.Fatalf("Email/query missing ids: %v", resp[1])
	}
	out := make([]string, 0, len(rawIDs))
	for _, v := range rawIDs {
		if s, sOk := v.(string); sOk {
			out = append(out, s)
		}
	}
	return out
}

func TestJMAPEmailQueryLongBodyFoldersAndOperators(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	q4ID := seedJMAPLongBodyFolder(t, aliceMbox)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter":    map[string]any{"body": "DeepBodyNeedleFoundHere"},
		}, "qBody"},
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter": map[string]any{
				"operator": "AND",
				"conditions": []any{
					map[string]any{"inMailbox": q4ID},
					map[string]any{"subject": "Long Body Check"},
				},
			},
		}, "qAnd"},
		{"Email/query", map[string]any{
			"accountId": acctID,
			"filter": map[string]any{
				"operator": "OR",
				"conditions": []any{
					map[string]any{"body": "DeepBodyNeedleFoundHere"},
					map[string]any{"body": "InboxOnlyNeedle"},
				},
			},
		}, "qOr"},
	})

	bodyIDs := extractQueryIDs(t, res.MethodResponses[0])
	andIDs := extractQueryIDs(t, res.MethodResponses[1])
	orIDs := extractQueryIDs(t, res.MethodResponses[2])
	if len(bodyIDs) != 1 || !slices.Equal(bodyIDs, andIDs) {
		t.Fatalf("bodyIDs=%v andIDs=%v, want 1 identical nested folder hit", bodyIDs, andIDs)
	}
	if len(orIDs) != 2 {
		t.Fatalf("orIDs=%v, want 2 hits across nested and inbox folders", orIDs)
	}
}
