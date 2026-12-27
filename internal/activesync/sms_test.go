package activesync

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func sentID() string   { return strconv.FormatInt(int64(mapi.PrivateFIDSentItems), 10) }
func outboxID() string { return strconv.FormatInt(int64(mapi.PrivateFIDOutbox), 10) }

func smsOptions(ft string) *wbxml.Node {
	children := []*wbxml.Node{wbxml.Str(wbxml.ASClass, "SMS")}
	if ft != "" {
		children = append(children, wbxml.Str(wbxml.ASFilterType, ft))
	}
	children = append(children, wbxml.Elem(wbxml.ABBodyPreference, wbxml.Str(wbxml.ABType, "1")))
	return wbxml.Elem(wbxml.ASOptions, children...)
}

func emailOptions(ft string) *wbxml.Node {
	children := []*wbxml.Node{wbxml.Str(wbxml.ASClass, "Email")}
	if ft != "" {
		children = append(children, wbxml.Str(wbxml.ASFilterType, ft))
	}
	return wbxml.Elem(wbxml.ASOptions, children...)
}

func syncReqMultiOpts(collID, key string, opts []*wbxml.Node, cmds ...*wbxml.Node) *wbxml.Node {
	children := []*wbxml.Node{
		wbxml.Str(wbxml.ASSyncKey, key),
		wbxml.Str(wbxml.ASCollectionID, collID),
	}
	children = append(children, opts...)
	if len(cmds) > 0 {
		children = append(children, wbxml.Elem(wbxml.ASCommands, cmds...))
	}
	return wbxml.Elem(wbxml.ASSync, wbxml.Elem(wbxml.ASCollections, wbxml.Elem(wbxml.ASCollection, children...)))
}

func TestEASSMSSyncRoundTripAndStickyOptions(t *testing.T) {
	// Source: MS-ASMS 2.2.2.1, 3.1.4.1, 3.2.5.1 and MS-ASCMD 2.2.3.27.6.
	ts, dir := seededServer(t)
	postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "0", nil))

	addSMS := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "sms-1"),
		wbxml.Str(wbxml.ASClass, "SMS"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMFrom, `"Alice" [MOBILE:+905551112233]`),
			wbxml.Str(wbxml.EMTo, `"Bob" [MOBILE:+905559998877]`),
			wbxml.Str(wbxml.EMDateReceived, "2026-12-27T10:00:00.000Z"),
			wbxml.Str(wbxml.EMImportance, "1"),
			wbxml.Str(wbxml.EMRead, "0"),
			wbxml.Str(wbxml.EMInternetCPID, "65001"),
			wbxml.Elem(wbxml.ABBody, wbxml.Str(wbxml.ABType, "1"), wbxml.Str(wbxml.ABData, "Merhaba EAS SMS")),
		),
	)
	addResp := postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "1", []*wbxml.Node{smsOptions("0")}, addSMS))
	coll := respColl(t, addResp)
	if coll.ChildText(wbxml.ASStatus) != "1" {
		t.Fatalf("SMS Add collection status = %q, want 1", coll.ChildText(wbxml.ASStatus))
	}
	resps := coll.Child(wbxml.ASResponses)
	if resps == nil || resps.Child(wbxml.ASAdd) == nil || resps.Child(wbxml.ASAdd).ChildText(wbxml.ASStatus) != "1" {
		t.Fatalf("SMS Add item response missing or failed: %+v", resps)
	}
	sid := resps.Child(wbxml.ASAdd).ChildText(wbxml.ASServerID)
	if sid == "" {
		t.Fatal("SMS Add returned empty ServerId")
	}

	// Second device requesting default Email only must NOT receive SMS.
	postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "0", nil))
	emailOnly := postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "1", []*wbxml.Node{emailOptions("0")}))
	if cmds := respColl(t, emailOnly).Child(wbxml.ASCommands); cmds != nil {
		t.Fatalf("Email-only Sync leaked SMS item: %+v", cmds)
	}

	// Second device requesting both Email and SMS receives <Class>SMS</Class> and [MOBILE:...] losslessly.
	dual := postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "2", []*wbxml.Node{emailOptions("0"), smsOptions("0")}))
	assertSMSAddPayload(t, dual, sid)
	assertSMSChangeAndEstimate(t, ts, sid)
	assertSMSFetchAndSearch(t, ts, sid)
	assertSMSStickySoftDeleteAndDelete(t, ts, dir, sid)
}

func assertSMSAddPayload(t *testing.T, root *wbxml.Node, wantSID string) {
	t.Helper()
	cmds := respColl(t, root).Child(wbxml.ASCommands)
	if cmds == nil || cmds.Child(wbxml.ASAdd) == nil {
		t.Fatalf("dual Sync missing SMS Add command")
	}
	add := cmds.Child(wbxml.ASAdd)
	wantEq(t, "SMS Class", add.ChildText(wbxml.ASClass), "SMS")
	wantEq(t, "SMS ServerId", add.ChildText(wbxml.ASServerID), wantSID)
	data := add.Child(wbxml.ASData)
	wantEq(t, "SMS From", data.ChildText(wbxml.EMFrom), `"Alice" [MOBILE:+905551112233]`)
	wantEq(t, "SMS To", data.ChildText(wbxml.EMTo), `"Bob" [MOBILE:+905559998877]`)
	wantEq(t, "SMS InternetCPID", data.ChildText(wbxml.EMInternetCPID), "65001")
	if data.Child(wbxml.EM2ConversationId) == nil || data.Child(wbxml.EM2ConversationIndex) == nil {
		t.Fatal("SMS Add missing ConversationId or ConversationIndex")
	}
}

func assertSMSChangeAndEstimate(t *testing.T, ts *httptest.Server, sid string) {
	t.Helper()
	// Allowed SMS change: Read=1.
	chgOK := wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMRead, "1")),
	)
	out := postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "3", nil, chgOK))
	if resps := respColl(t, out).Child(wbxml.ASResponses); resps != nil && resps.Child(wbxml.ASChange) != nil {
		wantEq(t, "SMS Read Change status", resps.Child(wbxml.ASChange).ChildText(wbxml.ASStatus), "1")
	}

	// Disallowed SMS change: modifying Body or From must return Status 6.
	chgBad := wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, sid),
		wbxml.Elem(wbxml.ASData, wbxml.Str(wbxml.EMFrom, `"Mallory" [MOBILE:0]`)),
	)
	badOut := postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "4", nil, chgBad))
	badResp := respColl(t, badOut).Child(wbxml.ASResponses)
	if badResp == nil || badResp.Child(wbxml.ASChange) == nil {
		t.Fatal("missing Change refusal for disallowed SMS field")
	}
	wantEq(t, "SMS disallowed Change status", badResp.Child(wbxml.ASChange).ChildText(wbxml.ASStatus), "6")

	// Estimate with SMS option succeeds.
	estReq := wbxml.Elem(wbxml.GIEGetItemEstimate, wbxml.Elem(wbxml.GIECollections,
		wbxml.Elem(wbxml.GIECollection,
			wbxml.Str(wbxml.ASSyncKey, "5"),
			wbxml.Str(wbxml.GIECollectionID, inboxID()),
			smsOptions("0"),
		),
	))
	estOut := postCommandProtoDev2Cmd(t, ts, "GetItemEstimate", "16.1", estReq)
	estStatus := estOut.Child(wbxml.GIEResponse).ChildText(wbxml.GIEStatus)
	wantEq(t, "GetItemEstimate SMS status", estStatus, "1")
}

func assertSMSFetchAndSearch(t *testing.T, ts *httptest.Server, sid string) {
	t.Helper()
	fetchReq := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.ASCollectionID, inboxID()),
			wbxml.Str(wbxml.ASServerID, sid),
		),
	)
	fetchOut := postCommandProto(t, ts, "ItemOperations", "16.1", fetchReq)
	fetch := fetchOut.Child(wbxml.IOResponse).Child(wbxml.IOFetch)
	wantEq(t, "ItemOperations SMS status", fetch.ChildText(wbxml.IOStatus), "1")
	wantEq(t, "ItemOperations SMS class", fetch.ChildText(wbxml.ASClass), "SMS")

	srReq := wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, "Mailbox"),
			wbxml.Elem(wbxml.SRQuery,
				wbxml.Elem(wbxml.SRAnd,
					wbxml.Str(wbxml.ASClass, "SMS"),
					wbxml.Str(wbxml.SRFreeText, "merhaba"),
				),
			),
		),
	)
	srOut := postCommandProto(t, ts, "Search", "16.1", srReq)
	res := srOut.Child(wbxml.SRResponse).Child(wbxml.SRStore).Child(wbxml.SRResult)
	if res == nil {
		t.Fatal("Search with Class=SMS returned no result")
	}
	wantEq(t, "Search SMS class", res.ChildText(wbxml.ASClass), "SMS")
}

func assertSMSStickySoftDeleteAndDelete(t *testing.T, ts *httptest.Server, dir, sid string) {
	t.Helper()
	// Switching back to Email-only emits SoftDelete for the previously synced SMS item.
	dropSMS := postCommandProtoDev2(t, ts, syncReqMultiOpts(inboxID(), "5", []*wbxml.Node{emailOptions("0")}))
	cmds := respColl(t, dropSMS).Child(wbxml.ASCommands)
	if cmds == nil || cmds.Child(wbxml.ASSoftDelete) == nil {
		t.Fatalf("dropping SMS option did not emit SoftDelete: %+v", cmds)
	}
	wantEq(t, "SoftDelete SMS class", cmds.Child(wbxml.ASSoftDelete).ChildText(wbxml.ASClass), "SMS")

	// Delete via dev1 removes item cleanly.
	delCmd := wbxml.Elem(wbxml.ASDelete, wbxml.Str(wbxml.ASServerID, sid))
	postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "2", nil, delCmd))
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store after SMS delete", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list inbox after SMS delete", err)
	wantEq(t, "inbox empty after SMS delete", len(msgs), 0)
}

func TestEASSMSRejectionsAndAllowTextMessagingPolicy(t *testing.T) {
	// Source: MS-ASMS 3.1.4.1.2, 3.2.5.1, 3.2.5.3 and MS-ASPROV 2.2.2.16.
	ts, dir := seededServer(t)

	// Hostile: 3 Options blocks -> Status 4.
	postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "0", nil))
	threeOpts := postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "1",
		[]*wbxml.Node{emailOptions("0"), smsOptions("0"), wbxml.Elem(wbxml.ASOptions, wbxml.Str(wbxml.ASClass, "Notes"))}))
	wantEq(t, "3 Options status", respColl(t, threeOpts).ChildText(wbxml.ASStatus), "4")

	// Hostile: ConversationId on SMS Add -> Status 6.
	addWithConv := wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, "sms-conv"),
		wbxml.Str(wbxml.ASClass, "SMS"),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.EMFrom, `"A" [MOBILE:123]`),
			wbxml.Opaque(wbxml.EM2ConversationId, []byte{1, 2, 3, 4}),
		),
	)
	badConv := postCommandProto(t, ts, "Sync", "16.1", syncReqMultiOpts(inboxID(), "1", []*wbxml.Node{smsOptions("0")}, addWithConv))
	wantEq(t, "ConversationId on SMS Add", respColl(t, badConv).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	// Protocol 14.0 allows SMS on Inbox/Outbox/SentItems, refuses Drafts with Status 4.
	postCommandProto(t, ts, "Sync", "14.0", syncReqMultiOpts(draftsID(), "0", nil))
	draft14 := postCommandProto(t, ts, "Sync", "14.0", syncReqMultiOpts(draftsID(), "1", []*wbxml.Node{smsOptions("0")}))
	wantEq(t, "14.0 Drafts SMS status", respColl(t, draft14).ChildText(wbxml.ASStatus), "4")

	// Invalid Settings EnableOutboundSMS / oversized PhoneNumber -> Status 5.
	badSMSVal := postCommandProto(t, ts, "Settings", "16.1", settingsReq(wbxml.Elem(wbxml.STDeviceInformation, wbxml.Elem(wbxml.STSet,
		wbxml.Str(wbxml.STEnableOutboundSMS, "2"),
	))))
	wantEq(t, "invalid EnableOutboundSMS status", badSMSVal.Child(wbxml.STDeviceInformation).ChildText(wbxml.STStatus), "5")

	bigPhone := postCommandProto(t, ts, "Settings", "16.1", settingsReq(wbxml.Elem(wbxml.STDeviceInformation, wbxml.Elem(wbxml.STSet,
		wbxml.Str(wbxml.STPhoneNumber, strings.Repeat("9", 1025)),
	))))
	wantEq(t, "oversized PhoneNumber status", bigPhone.Child(wbxml.STDeviceInformation).ChildText(wbxml.STStatus), "5")

	// AllowTextMessaging=0 blocks SMS Sync (Status 4), GetItemEstimate (Status 4), and EnableOutboundSMS=1 (Status 7).
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store for sms policy", err)
	pol := easpolicy.Policy{}
	pol.SetInt("AllowTextMessaging", 0)
	mustNoErr(t, "set AllowTextMessaging=0", st.SetSyncPolicy(pol))
	mustClose(t, st)

	key := provisionPolicyKeyForTest(t, ts)
	syncBlocked := postCommandWithPolicyKey(t, ts, "Sync", key, syncReqMultiOpts(inboxID(), "0", nil))
	wantEq(t, "prime with policy", respColl(t, syncBlocked).ChildText(wbxml.ASStatus), "1")
	smsBlocked := postCommandWithPolicyKey(t, ts, "Sync", key, syncReqMultiOpts(inboxID(), "1", []*wbxml.Node{smsOptions("0")}))
	wantEq(t, "AllowTextMessaging=0 Sync SMS status", respColl(t, smsBlocked).ChildText(wbxml.ASStatus), "4")

	estBlocked := postCommandWithPolicyKey(t, ts, "GetItemEstimate", key, wbxml.Elem(wbxml.GIEGetItemEstimate, wbxml.Elem(wbxml.GIECollections,
		wbxml.Elem(wbxml.GIECollection, wbxml.Str(wbxml.ASSyncKey, "1"), wbxml.Str(wbxml.GIECollectionID, inboxID()), smsOptions("0")))))
	wantEq(t, "AllowTextMessaging=0 Estimate SMS status", estBlocked.Child(wbxml.GIEResponse).ChildText(wbxml.GIEStatus), "4")

	outBlocked := postCommandWithPolicyKey(t, ts, "Settings", key, settingsReq(wbxml.Elem(wbxml.STDeviceInformation, wbxml.Elem(wbxml.STSet,
		wbxml.Str(wbxml.STEnableOutboundSMS, "1"),
		wbxml.Str(wbxml.STPhoneNumber, "+905551112233"),
	))))
	wantEq(t, "AllowTextMessaging=0 EnableOutboundSMS status", outBlocked.Child(wbxml.STDeviceInformation).ChildText(wbxml.STStatus), "7")
	wantEq(t, "sent/outbox ids distinct", sentID() != outboxID(), true)
}

func postCommandProtoDev2Cmd(t *testing.T, ts *httptest.Server, cmd, proto string, body *wbxml.Node) *wbxml.Node {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd="+cmd+"&User="+testUser+"&DeviceId=dev2&DeviceType=iPhone",
		strings.NewReader(string(wbxml.Marshal(body))))
	mustNoErr(t, "new dev2 cmd req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", proto)
	resp, err := ts.Client().Do(req)
	mustNoErr(t, "do dev2 cmd req", err)
	defer mustClose(t, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read dev2 cmd resp", err)
	node, err := wbxml.Unmarshal(raw)
	mustNoErr(t, "decode dev2 cmd WBXML", err)
	return node
}
