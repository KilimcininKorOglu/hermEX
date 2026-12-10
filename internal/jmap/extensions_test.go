package jmap

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxvcard"
)

func jsonUnmarshal(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst)
}

func TestJMAPMDNSendParseAndBlobManagement(t *testing.T) {
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	rawMsg := []byte("From: bob@test.example\r\nTo: alice@test.example\r\nSubject: Read Req\r\n" +
		"Message-ID: <req-mdn-1@test.example>\r\nDisposition-Notification-To: bob@test.example\r\n\r\nPlease acknowledge.\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), rawMsg, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	emailID := formatEmailID(int64(mapi.PrivateFIDInbox), info.UID)
	blobID := "e:" + formatInt(int64(mapi.PrivateFIDInbox)) + ":" + formatInt(int64(info.UID))

	// Upload + slice concat + get + lookup + MDN/send + duplicate mdnAlreadySent guard.
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Email/get", map[string]any{
			"accountId":  acctID,
			"ids":        []string{emailID},
			"properties": []string{"header:Disposition-Notification-To"},
		}, "e0"},
		{"Blob/upload", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"b1": map[string]any{
					"type": "text/plain",
					"data": []any{
						map[string]any{"data:asText": "Hello "},
						map[string]any{"data:asBase64": base64.StdEncoding.EncodeToString([]byte("Blob"))},
					},
				},
			},
		}, "bu0"},
		{"Blob/get", map[string]any{
			"accountId": acctID,
			"ids":       []string{"#b1"},
			"offset":    6,
			"length":    4,
		}, "bg0"},
		{"Blob/lookup", map[string]any{
			"accountId": acctID,
			"typeNames": []string{"Email"},
			"ids":       []string{blobID},
		}, "bl0"},
		{"MDN/send", map[string]any{
			"accountId": acctID,
			"send": map[string]any{
				"m1": map[string]any{
					"forEmailId":  emailID,
					"reportingUA": "hermex-jmap-test",
				},
			},
		}, "mdn0"},
		{"MDN/send", map[string]any{
			"accountId": acctID,
			"send": map[string]any{
				"m2": map[string]any{"forEmailId": emailID},
			},
		}, "mdn1"},
	})
	verifyMDNAndBlobResponses(t, res.MethodResponses, emailID, blobID)
	verifyBobMDNDeliveryAndParse(t, srv, bobMbox, AccountIDFor("bob@test.example"))
}

func verifyMDNAndBlobResponses(t *testing.T, mr [][]any, emailID, blobID string) {
	t.Helper()
	gotEmail := mr[0][1].(map[string]any)["list"].([]any)[0].(map[string]any)
	dnt, _ := gotEmail["header:Disposition-Notification-To"].(string)
	if !strings.Contains(dnt, "bob@test.example") {
		t.Fatalf("header:Disposition-Notification-To = %v", gotEmail["header:Disposition-Notification-To"])
	}
	blobGot := mr[2][1].(map[string]any)["list"].([]any)[0].(map[string]any)
	if blobGot["data:asText"] != "Blob" || blobGot["digest:sha-256"] == "" {
		t.Fatalf("Blob/get mismatch: %v", blobGot)
	}
	matched := mr[3][1].(map[string]any)["matchedIds"].(map[string]any)[blobID].(map[string]any)
	if matched["Email"].([]any)[0] != emailID {
		t.Fatalf("Blob/lookup = %v", matched)
	}
	if mr[4][1].(map[string]any)["sent"].(map[string]any)["m1"] == nil {
		t.Fatalf("MDN/send failed: %v", mr[4])
	}
	notSent := mr[5][1].(map[string]any)["notSent"].(map[string]any)
	if notSent["m2"].(map[string]any)["type"] != "mdnAlreadySent" {
		t.Fatalf("second MDN/send must return mdnAlreadySent, got %v", mr[5])
	}
}

func verifyBobMDNDeliveryAndParse(t *testing.T, srv *Server, bobMbox, bobAcct string) {
	t.Helper()
	st, err := objectstore.OpenExisting(bobMbox)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("bob Inbox msgs=%d err=%v, want 1 MDN", len(msgs), err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	mdnBlob := "e:" + formatInt(int64(mapi.PrivateFIDInbox)) + ":" + formatInt(int64(msgs[0].UID))
	parseRes := jmapCall(t, srv, "bob@test.example", "pw-bob", [][]any{
		{"MDN/parse", map[string]any{"accountId": bobAcct, "blobIds": []string{mdnBlob}}, "mp0"},
	})
	parsed := parseRes.MethodResponses[0][1].(map[string]any)["parsed"].(map[string]any)[mdnBlob].(map[string]any)
	if parsed["originalMessageId"] != "<req-mdn-1@test.example>" {
		t.Fatalf("MDN/parse mismatch: %v", parsed)
	}
}

func TestJMAPContactsAndCardDAVParity(t *testing.T) {
	dir, aliceMbox, _ := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"AddressBook/set", map[string]any{
			"accountId": acctID,
			"create":    map[string]any{"ab1": map[string]any{"name": "Team Contacts"}},
			"destroy":   []string{AddressBookID(int64(mapi.PrivateFIDContacts))},
		}, "abSet"},
		{"ContactCard/set", map[string]any{
			"accountId": acctID,
			"create": map[string]any{
				"c1": map[string]any{
					"addressBookIds": map[string]any{"#ab1": true},
					"name": map[string]any{
						"full": "Ada Lovelace",
						"components": []any{
							map[string]any{"kind": "given", "value": "Ada"},
							map[string]any{"kind": "surname", "value": "Lovelace"},
						},
					},
					"emails":        map[string]any{"e1": map[string]any{"address": "ada@analytical.org", "contexts": map[string]any{"work": true}}},
					"phones":        map[string]any{"p1": map[string]any{"number": "+905551112233", "features": map[string]any{"mobile": true}}},
					"organizations": map[string]any{"o1": map[string]any{"name": "Engine Lab"}},
				},
			},
		}, "ccSet"},
		{"ContactCard/query", map[string]any{
			"accountId": acctID,
			"filter":    map[string]any{"email": "ada@analytical.org"},
		}, "ccQ"},
		{"ContactCard/get", map[string]any{
			"accountId": acctID,
			"#ids":      map[string]any{"resultOf": "ccQ", "name": "ContactCard/query", "path": "/ids"},
		}, "ccGet"},
	})
	verifyContactsAndCardDAV(t, aliceMbox, res.MethodResponses)
}

func verifyContactsAndCardDAV(t *testing.T, aliceMbox string, mr [][]any) {
	t.Helper()
	notDestroyed := mr[0][1].(map[string]any)["notDestroyed"].(map[string]any)
	if notDestroyed[AddressBookID(int64(mapi.PrivateFIDContacts))] == nil {
		t.Fatalf("default Contacts folder must not be destructible: %v", mr[0])
	}
	gotCard := mr[3][1].(map[string]any)["list"].([]any)[0].(map[string]any)
	if gotCard["name"].(map[string]any)["full"] != "Ada Lovelace" {
		t.Fatalf("ContactCard/get mismatch: %v", gotCard)
	}
	fid, msgID, ok := parseCollectionObjID("cc", gotCard["id"].(string))
	if !ok {
		t.Fatalf("bad cc id: %v", gotCard["id"])
	}
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreLogged(nil, st)
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		t.Fatalf("OpenMessage %d (fid %d): %v", msgID, fid, err)
	}
	vcf, err := oxvcard.Export(msg, oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if err != nil || !strings.Contains(string(vcf), "Ada Lovelace") || !strings.Contains(string(vcf), "ada@analytical.org") {
		t.Fatalf("CardDAV parity vCard export mismatch (err=%v): %s", err, vcf)
	}
}

func TestJMAPCalendarsRecurrenceExpansionSchedulingAndNotifications(t *testing.T) {
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Calendar/set", map[string]any{
			"accountId": acctID,
			"create":    map[string]any{"cal1": map[string]any{"name": "Project Cal", "color": "#2563eb"}},
		}, "cSet"},
		{"CalendarEvent/set", map[string]any{
			"accountId":              acctID,
			"sendSchedulingMessages": true,
			"create": map[string]any{
				"ev1": map[string]any{
					"calendarIds": map[string]any{"#cal1": true},
					"uid":         "series-uid-1",
					"title":       "Weekly Sync",
					"start":       "2026-06-01T10:00:00",
					"timeZone":    "Etc/UTC",
					"duration":    "PT1H",
					"recurrenceRules": []any{
						map[string]any{"@type": "RecurrenceRule", "frequency": "weekly", "count": 3},
					},
					"participants": map[string]any{
						"p1": map[string]any{"@type": "Participant", "email": "alice@test.example", "roles": map[string]any{"owner": true}},
						"p2": map[string]any{"@type": "Participant", "email": "bob@test.example", "roles": map[string]any{"attendee": true}},
					},
				},
			},
		}, "evSet"},
		{"CalendarEvent/query", map[string]any{
			"accountId":         acctID,
			"expandRecurrences": true,
			"filter": map[string]any{
				"after":  "2026-06-01T00:00:00Z",
				"before": "2026-06-30T00:00:00Z",
			},
		}, "evQ"},
		{"CalendarEventNotification/query", map[string]any{"accountId": acctID}, "nq"},
		{"ParticipantIdentity/get", map[string]any{"accountId": acctID}, "pi0"},
	})
	verifyCalendarOutputs(t, aliceMbox, bobMbox, res.MethodResponses)
}

func verifyCalendarOutputs(t *testing.T, aliceMbox, bobMbox string, mr [][]any) {
	t.Helper()
	if occIDs := extractQueryIDs(t, mr[2]); len(occIDs) != 3 {
		t.Fatalf("expandRecurrences weekly count=3 returned %d ids: %v", len(occIDs), occIDs)
	}
	if notifIDs := extractQueryIDs(t, mr[3]); len(notifIDs) != 1 {
		t.Fatalf("expected 1 CalendarEventNotification from scheduling, got %v", notifIDs)
	}
	if len(mr[4][1].(map[string]any)["list"].([]any)) == 0 {
		t.Fatalf("ParticipantIdentity/get returned empty list: %v", mr[4])
	}
	evID := mr[1][1].(map[string]any)["created"].(map[string]any)["ev1"].(map[string]any)["id"].(string)
	_, msgID, ok := parseCollectionObjID("ce", evID)
	if !ok {
		t.Fatalf("invalid evID %s", evID)
	}
	assertCalDAVAndBobInvite(t, aliceMbox, bobMbox, msgID)
}

func assertCalDAVAndBobInvite(t *testing.T, aliceMbox, bobMbox string, msgID int64) {
	t.Helper()
	stAlice, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreLogged(nil, stAlice)
	msg, err := stAlice.OpenMessage(msgID)
	if err != nil {
		t.Fatal(err)
	}
	ics, err := oxcical.Export(msg, oxcical.Options{Resolver: stAlice.GetNamedPropIDs})
	if err != nil || !strings.Contains(string(ics), "SUMMARY:Weekly Sync") {
		t.Fatalf("CalDAV parity iCal export mismatch: %v %s", err, ics)
	}
	stBob, err := objectstore.OpenExisting(bobMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreLogged(nil, stBob)
	if bobMsgs, berr := stBob.ListMessages(int64(mapi.PrivateFIDInbox)); berr != nil || len(bobMsgs) != 1 {
		t.Fatalf("expected iTIP invite delivered to bob Inbox, got %d (err=%v)", len(bobMsgs), berr)
	}
}
