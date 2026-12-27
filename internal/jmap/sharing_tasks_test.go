package jmap

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
)

func jmapCallUsing(t *testing.T, srv *Server, user, pass string, using []string, calls [][]any) Response {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"using": using, "methodCalls": calls})
	if err != nil {
		t.Fatalf("marshal jmap request: %v", err)
	}
	rr := jmapDo(t, srv, http.MethodPost, "/jmap/api", user, pass, payload, "application/json")
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /jmap/api code=%d body=%s", rr.Code, rr.Body.String())
	}
	var out Response
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v body=%s", err, rr.Body.String())
	}
	return out
}

func mustMapArg(t *testing.T, mr []any, wantName string) map[string]any {
	t.Helper()
	if len(mr) < 2 {
		t.Fatalf("short methodResponse: %#v", mr)
	}
	gotName, ok := mr[0].(string)
	if !ok || gotName != wantName {
		t.Fatalf("methodResponse name=%v want=%s full=%#v", mr[0], wantName, mr)
	}
	m, ok := mr[1].(map[string]any)
	if !ok {
		t.Fatalf("methodResponse args type=%T want map", mr[1])
	}
	return m
}

func mustCreatedID(t *testing.T, res map[string]any, cid string) string {
	t.Helper()
	created, ok := res["created"].(map[string]any)
	if !ok {
		t.Fatalf("missing created map in %#v", res)
	}
	obj, ok := created[cid].(map[string]any)
	if !ok {
		t.Fatalf("missing created[%s] in %#v", cid, res)
	}
	id, ok := obj["id"].(string)
	if !ok || id == "" {
		t.Fatalf("missing created[%s].id in %#v", cid, obj)
	}
	return id
}

func mustErrType(t *testing.T, raw any) string {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("error value type=%T val=%#v", raw, raw)
	}
	typ, ok := m["type"].(string)
	if !ok {
		t.Fatalf("error missing type: %#v", m)
	}
	return typ
}

func setupSharingTestServer(t *testing.T) (*Server, *jmapFakeDir, string, string) {
	t.Helper()
	dir, aliceMbox, bobMbox := newFakeJMAPDir(t)
	dir.gal = []directory.GALEntry{
		{Address: "alice@test.example", DisplayName: "Alice", DisplayType: 0},
		{Address: "bob@test.example", DisplayName: "Bob", DisplayType: 0},
		{Address: "team@test.example", DisplayName: "Team List", DisplayType: 1},
		{Address: "proj@test.example", DisplayName: "Projector", DisplayType: 8},
	}
	dir.rooms = []directory.GALEntry{
		{Address: "room1@test.example", DisplayName: "Board Room", DisplayType: directory.DisplayTypeRoom, OfficeLocation: "Floor 3"},
	}
	dir.shared = map[string][]directory.SharedMailbox{
		"bob@test.example": {{Address: "alice@test.example", StorePath: aliceMbox}},
	}
	srv := NewServer(dir, dir, dir, "mail.test.example")
	return srv, dir, aliceMbox, bobMbox
}

func allSharingUsing() []string {
	return []string{CapCore, CapMail, CapContacts, CapCalendars, CapPrincipals, CapTasks, CapTasksParse, CapBlob}
}

func TestJMAPSharingSessionAndPrincipals(t *testing.T) {
	srv, dir, aliceMbox, bobMbox := setupSharingTestServer(t)
	if dir == nil || aliceMbox == "" || bobMbox == "" {
		t.Fatal("invalid fixture")
	}
	aliceAcct := AccountIDFor("alice@test.example")
	alicePID := PrincipalIDFor("alice@test.example")
	verifySessionCapabilitiesRFC9670(t, srv, aliceAcct, alicePID)
	verifyPrincipalMethodsAndErrors(t, srv, aliceAcct, alicePID)
}

func verifySessionCapabilitiesRFC9670(t *testing.T, srv *Server, aliceAcct, alicePID string) {
	t.Helper()
	rr := jmapDo(t, srv, http.MethodGet, "/jmap/session", "alice@test.example", "pw-alice", nil, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("session code=%d body=%s", rr.Code, rr.Body.String())
	}
	var sess Session
	if err := json.Unmarshal(rr.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	assertSessionPrimaryCaps(t, sess, aliceAcct)
	assertSessionAccountCaps(t, sess, aliceAcct, alicePID)
}

func assertSessionPrimaryCaps(t *testing.T, sess Session, aliceAcct string) {
	t.Helper()
	for _, uri := range []string{CapPrincipals, CapTasks, CapTasksParse} {
		if _, ok := sess.Capabilities[uri]; !ok {
			t.Fatalf("session missing capability %s", uri)
		}
		if sess.PrimaryAccounts[uri] != aliceAcct {
			t.Fatalf("primaryAccounts[%s]=%q want %q", uri, sess.PrimaryAccounts[uri], aliceAcct)
		}
	}
	if _, forbidden := sess.Capabilities[CapPrincipalsOwner]; forbidden {
		t.Fatal("principals:owner must not appear in session capabilities (RFC 9670 §1.5.2)")
	}
}

func assertSessionAccountCaps(t *testing.T, sess Session, aliceAcct, alicePID string) {
	t.Helper()
	acctCaps := sess.Accounts[aliceAcct].AccountCapabilities
	pOwner, ok := acctCaps[CapPrincipalsOwner].(map[string]any)
	if !ok || pOwner["principalId"] != alicePID {
		t.Fatalf("unexpected principals:owner: %#v", acctCaps[CapPrincipalsOwner])
	}
	tasksCap, ok := acctCaps[CapTasks].(map[string]any)
	if !ok || tasksCap["maxTaskListsPerTask"] != float64(1) {
		t.Fatalf("unexpected tasks cap: %#v", acctCaps[CapTasks])
	}
}

func verifyPrincipalMethodsAndErrors(t *testing.T, srv *Server, aliceAcct, alicePID string) {
	t.Helper()
	resp := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"Principal/get", map[string]any{"accountId": aliceAcct}, "g0"},
		{"Principal/query", map[string]any{"accountId": aliceAcct, "filter": map[string]any{"type": "location"}}, "q0"},
		{"Principal/query", map[string]any{"accountId": aliceAcct, "filter": map[string]any{"text": "projector"}}, "q1"},
		{"Principal/changes", map[string]any{"accountId": aliceAcct, "sinceState": "0:0"}, "c0"},
		{"Principal/queryChanges", map[string]any{"accountId": aliceAcct, "sinceQueryState": "0:0"}, "qc0"},
		{"Principal/set", map[string]any{
			"accountId": aliceAcct,
			"create":    map[string]any{"x": map[string]any{"name": "Fake"}},
			"update":    map[string]any{alicePID: map[string]any{"name": "Hacked"}},
			"destroy":   []string{alicePID},
		}, "s0"},
		{"Principal/get", map[string]any{"accountId": "unknown-acct"}, "bad"},
	})
	getRes := mustMapArg(t, resp.MethodResponses[0], "Principal/get")
	list, ok := getRes["list"].([]any)
	if !ok || len(list) != 5 {
		t.Fatalf("expected 5 principals (alice,bob,team,proj,room1), got %#v", getRes["list"])
	}
	qLoc := mustMapArg(t, resp.MethodResponses[1], "Principal/query")
	if qLoc["total"] != float64(1) {
		t.Fatalf("location query total=%v want 1", qLoc["total"])
	}
	qProj := mustMapArg(t, resp.MethodResponses[2], "Principal/query")
	if qProj["total"] != float64(1) {
		t.Fatalf("text query total=%v want 1", qProj["total"])
	}
	if mustErrType(t, mustMapArg(t, resp.MethodResponses[3], "error")) != "cannotCalculateChanges" {
		t.Fatalf("Principal/changes unexpected: %#v", resp.MethodResponses[3])
	}
	if mustErrType(t, mustMapArg(t, resp.MethodResponses[4], "error")) != "cannotCalculateChanges" {
		t.Fatalf("Principal/queryChanges unexpected: %#v", resp.MethodResponses[4])
	}
	setRes := mustMapArg(t, resp.MethodResponses[5], "Principal/set")
	assertPrincipalSetForbidden(t, setRes, alicePID)
	if mustErrType(t, mustMapArg(t, resp.MethodResponses[6], "error")) != "accountNotFound" {
		t.Fatalf("unknown accountId unexpected: %#v", resp.MethodResponses[6])
	}
}

func assertPrincipalSetForbidden(t *testing.T, setRes map[string]any, alicePID string) {
	t.Helper()
	nc, ok := setRes["notCreated"].(map[string]any)
	if !ok || mustErrType(t, nc["x"]) != "forbidden" {
		t.Fatalf("notCreated=%#v", setRes["notCreated"])
	}
	nu, ok := setRes["notUpdated"].(map[string]any)
	if !ok || mustErrType(t, nu[alicePID]) != "forbidden" {
		t.Fatalf("notUpdated=%#v", setRes["notUpdated"])
	}
	nd, ok := setRes["notDestroyed"].(map[string]any)
	if !ok || mustErrType(t, nd[alicePID]) != "forbidden" {
		t.Fatalf("notDestroyed=%#v", setRes["notDestroyed"])
	}
}

func TestJMAPShareWithAndNotifications(t *testing.T) {
	srv, dir, aliceMbox, bobMbox := setupSharingTestServer(t)
	if dir == nil || bobMbox == "" {
		t.Fatal("invalid fixture")
	}
	aliceAcct := AccountIDFor("alice@test.example")
	alicePID := PrincipalIDFor("alice@test.example")
	bobAcct := AccountIDFor("bob@test.example")
	bobPID := PrincipalIDFor("bob@test.example")

	setup := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"Mailbox/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{"m1": map[string]any{"name": "SharedBox"}}}, "mc"},
		{"AddressBook/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{"a1": map[string]any{"name": "SharedAB"}}}, "ac"},
		{"Calendar/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{"c1": map[string]any{"name": "SharedCal"}}}, "cc"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{"t1": map[string]any{"name": "SharedTL"}}}, "tc"},
	})
	mbID := mustCreatedID(t, mustMapArg(t, setup.MethodResponses[0], "Mailbox/set"), "m1")
	abID := mustCreatedID(t, mustMapArg(t, setup.MethodResponses[1], "AddressBook/set"), "a1")
	calID := mustCreatedID(t, mustMapArg(t, setup.MethodResponses[2], "Calendar/set"), "c1")
	tlID := mustCreatedID(t, mustMapArg(t, setup.MethodResponses[3], "TaskList/set"), "t1")

	shareAllCollectionsWithBob(t, srv, aliceAcct, alicePID, bobPID, mbID, abID, calID, tlID)
	verifyBobPrincipalAndShareNotifications(t, srv, aliceAcct, bobAcct, tlID)
	verifyAlicePermissionStoreParity(t, aliceMbox, mbID)
}

func shareAllCollectionsWithBob(t *testing.T, srv *Server, aliceAcct, alicePID, bobPID, mbID, abID, calID, tlID string) {
	t.Helper()
	resp := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"Mailbox/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{mbID: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayReadItems": true}}}}}, "mu"},
		{"AddressBook/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{abID: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayRead": true}}}}}, "au"},
		{"Calendar/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{calID: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayReadItems": true}}}}}, "cu"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{tlID: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayReadItems": true, "mayWrite": true}}}}}, "tu"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{tlID: map[string]any{"shareWith": map[string]any{alicePID: map[string]any{"mayReadItems": true}}}}}, "self"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{tlID: map[string]any{"shareWith": map[string]any{"p-nonexistent": map[string]any{"mayReadItems": true}}}}}, "badp"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{tlID: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayReadItems": "yes"}}}}}, "badv"},
	})
	for i, want := range []string{"Mailbox/set", "AddressBook/set", "Calendar/set", "TaskList/set"} {
		res := mustMapArg(t, resp.MethodResponses[i], want)
		if nu, ok := res["notUpdated"].(map[string]any); ok && len(nu) > 0 {
			t.Fatalf("%s shareWith failed: %#v", want, nu)
		}
	}
	for _, idx := range []int{4, 5, 6} {
		res := mustMapArg(t, resp.MethodResponses[idx], "TaskList/set")
		nu, ok := res["notUpdated"].(map[string]any)
		if !ok || mustErrType(t, nu[tlID]) != "invalidProperties" {
			t.Fatalf("hostile shareWith[%d] expected invalidProperties, got %#v", idx, res)
		}
	}
}

func verifyBobPrincipalAndShareNotifications(t *testing.T, srv *Server, aliceAcct, bobAcct, tlID string) {
	t.Helper()
	assertBobSharedSessionCaps(t, srv, aliceAcct)
	firstNotif := assertBobShareNotifQueries(t, srv, aliceAcct, bobAcct, tlID)
	assertBobDeleteAndDestroyRevoke(t, srv, aliceAcct, bobAcct, tlID, firstNotif)
}

func assertBobSharedSessionCaps(t *testing.T, srv *Server, aliceAcct string) {
	t.Helper()
	rr := jmapDo(t, srv, http.MethodGet, "/jmap/session", "bob@test.example", "pw-bob", nil, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("bob session code=%d", rr.Code)
	}
	var sess Session
	if err := json.Unmarshal(rr.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	shAcct, ok := sess.Accounts[aliceAcct]
	if !ok || shAcct.AccountCapabilities[CapTasks] == nil || shAcct.AccountCapabilities[CapPrincipalsOwner] == nil {
		t.Fatalf("bob missing shared tasks/owner caps: %#v", sess.Accounts[aliceAcct])
	}
}

func assertBobShareNotifQueries(t *testing.T, srv *Server, aliceAcct, bobAcct, tlID string) string {
	t.Helper()
	bobResp := jmapCallUsing(t, srv, "bob@test.example", "pw-bob", allSharingUsing(), [][]any{
		{"Principal/get", map[string]any{"accountId": aliceAcct}, "p-on-sh"},
		{"ShareNotification/get", map[string]any{"accountId": bobAcct}, "sng"},
		{"ShareNotification/query", map[string]any{"accountId": bobAcct, "filter": map[string]any{"objectType": "TaskList"}}, "snq"},
		{"ShareNotification/set", map[string]any{"accountId": bobAcct, "create": map[string]any{"c1": map[string]any{}}}, "snc"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{tlID: map[string]any{"shareWith": nil}}}, "tl-forb"},
	})
	if mustErrType(t, mustMapArg(t, bobResp.MethodResponses[0], "error")) != "accountNotSupportedByMethod" {
		t.Fatalf("Principal/get on shared account should fail: %#v", bobResp.MethodResponses[0])
	}
	snGet := mustMapArg(t, bobResp.MethodResponses[1], "ShareNotification/get")
	if snList, ok := snGet["list"].([]any); !ok || len(snList) != 4 {
		t.Fatalf("expected 4 ShareNotifications, got %#v", snGet["list"])
	}
	snQ := mustMapArg(t, bobResp.MethodResponses[2], "ShareNotification/query")
	snIDs, ok := snQ["ids"].([]any)
	if !ok || len(snIDs) != 1 {
		t.Fatalf("expected 1 TaskList notification, got %#v", snQ)
	}
	assertMapErr(t, mustMapArg(t, bobResp.MethodResponses[3], "ShareNotification/set"), "notCreated", "c1", "forbidden")
	assertMapErr(t, mustMapArg(t, bobResp.MethodResponses[4], "TaskList/set"), "notUpdated", tlID, "forbidden")
	firstNotif, ok := snIDs[0].(string)
	if !ok {
		t.Fatalf("bad notification id: %#v", snIDs[0])
	}
	return firstNotif
}

func assertMapErr(t *testing.T, res map[string]any, bucket, key, want string) {
	t.Helper()
	m, ok := res[bucket].(map[string]any)
	if !ok || mustErrType(t, m[key]) != want {
		t.Fatalf("%s[%s] expected %s, got %#v", bucket, key, want, res)
	}
}

func assertBobDeleteAndDestroyRevoke(t *testing.T, srv *Server, aliceAcct, bobAcct, tlID, firstNotif string) {
	t.Helper()
	delAndRevoke := jmapCallUsing(t, srv, "bob@test.example", "pw-bob", allSharingUsing(), [][]any{
		{"ShareNotification/set", map[string]any{"accountId": bobAcct, "destroy": []string{firstNotif}}, "snd"},
		{"ShareNotification/get", map[string]any{"accountId": bobAcct, "ids": []string{firstNotif}}, "sng2"},
	})
	dRes := mustMapArg(t, delAndRevoke.MethodResponses[0], "ShareNotification/set")
	if len(dRes["destroyed"].([]any)) != 1 {
		t.Fatalf("expected destroyed notification: %#v", dRes)
	}
	if len(mustMapArg(t, delAndRevoke.MethodResponses[1], "ShareNotification/get")["notFound"].([]any)) != 1 {
		t.Fatalf("deleted notification still found")
	}
	jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "destroy": []string{tlID}}, "tld"},
	})
	afterDel := jmapCallUsing(t, srv, "bob@test.example", "pw-bob", allSharingUsing(), [][]any{
		{"ShareNotification/query", map[string]any{"accountId": bobAcct, "filter": map[string]any{"objectType": "TaskList"}}, "snq2"},
	})
	if mustMapArg(t, afterDel.MethodResponses[0], "ShareNotification/query")["total"] != float64(1) {
		t.Fatalf("destroy TaskList did not emit revoke ShareNotification: %#v", afterDel.MethodResponses[0])
	}
}

func verifyAlicePermissionStoreParity(t *testing.T, aliceMbox, mbID string) {
	t.Helper()
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	}()
	fid, ok := parseMailboxID(mbID)
	if !ok {
		t.Fatalf("invalid mbID %q", mbID)
	}
	perms, err := st.ListPermissions(fid)
	if err != nil {
		t.Fatalf("ListPermissions(%d): %v", fid, err)
	}
	foundBob := false
	for i := range perms {
		if strings.EqualFold(perms[i].Name, "bob@test.example") && perms[i].Rights&mapi.FrightsReadAny != 0 {
			foundBob = true
		}
	}
	if !foundBob {
		t.Fatalf("bob MAPI ACL missing from objectstore on mailbox %d: %+v", fid, perms)
	}
}

func TestJMAPTasksLifecycleExpandAndParse(t *testing.T) {
	srv, dir, aliceMbox, bobMbox := setupSharingTestServer(t)
	if dir == nil || bobMbox == "" {
		t.Fatal("invalid fixture")
	}
	aliceAcct := AccountIDFor("alice@test.example")
	tlID, secondTL, taskID := createTaskListsAndTasks(t, srv, aliceAcct)
	verifyOxTaskParity(t, aliceMbox, taskID)
	verifyTaskValidationExpandSortAndCopy(t, srv, aliceAcct, tlID, secondTL, taskID)
	verifyTaskParse(t, srv, aliceAcct)
}

func createTaskListsAndTasks(t *testing.T, srv *Server, aliceAcct string) (string, string, string) {
	t.Helper()
	defaultTL := TaskListID(int64(mapi.PrivateFIDTasks))
	resp := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"TaskList/set", map[string]any{
			"accountId": aliceAcct,
			"destroy":   []string{defaultTL},
		}, "tls"},
		{"TaskList/set", map[string]any{
			"accountId":             aliceAcct,
			"create":                map[string]any{"tl1": map[string]any{"name": "Work"}, "tl2": map[string]any{"name": "PersonalTasks"}},
			"onSuccessSetIsDefault": "#tl1",
		}, "tls2"},
		{"Task/set", map[string]any{
			"accountId": aliceAcct,
			"create": map[string]any{
				"t1": map[string]any{
					"taskListIds":     map[string]any{"#tl1": true},
					"title":           "Weekly report",
					"description":     "Send summary",
					"start":           "2026-12-01T09:00:00",
					"due":             "2026-12-01T10:00:00",
					"priority":        1,
					"progress":        "in-process",
					"percentComplete": 40,
					"keywords":        map[string]any{"finance": true},
					"recurrenceRules": []map[string]any{{"frequency": "weekly", "interval": 1}},
				},
				"t2": map[string]any{
					"taskListIds": map[string]any{"#tl1": true},
					"title":       "No due task",
					"progress":    "needs-action",
				},
			},
		}, "ts"},
	})
	firstTLRes := mustMapArg(t, resp.MethodResponses[0], "TaskList/set")
	nd := firstTLRes["notDestroyed"].(map[string]any)
	if mustErrType(t, nd[defaultTL]) != "forbidden" {
		t.Fatalf("default Tasks folder must be protected: %#v", firstTLRes)
	}
	tls2 := mustMapArg(t, resp.MethodResponses[1], "TaskList/set")
	tlID := mustCreatedID(t, tls2, "tl1")
	secondTL := mustCreatedID(t, tls2, "tl2")
	ts := mustMapArg(t, resp.MethodResponses[2], "Task/set")
	taskID := mustCreatedID(t, ts, "t1")
	if createdMap, ok := tls2["created"].(map[string]any); ok {
		if tl1Obj, ok2 := createdMap["tl1"].(map[string]any); !ok2 || tl1Obj["isDefault"] != true {
			t.Fatalf("onSuccessSetIsDefault did not mark #tl1 default: %#v", tls2)
		}
	}
	return tlID, secondTL, taskID
}

func verifyOxTaskParity(t *testing.T, aliceMbox, taskID string) {
	t.Helper()
	_, msgID, ok := parseCollectionObjID("tk", taskID)
	if !ok {
		t.Fatalf("bad taskID %q", taskID)
	}
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	}()
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		t.Fatal(err)
	}
	ot, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		t.Fatal(err)
	}
	if ot.Subject != "Weekly report" || ot.Status != 1 || ot.Importance != 2 || !strings.Contains(ot.RecurrenceRule, "WEEKLY") {
		t.Fatalf("oxtask parity mismatch: %+v", ot)
	}
}

func verifyTaskValidationExpandSortAndCopy(t *testing.T, srv *Server, aliceAcct, tlID, secondTL, taskID string) {
	t.Helper()
	resp := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"Task/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{
			"badm":  map[string]any{"taskListIds": map[string]any{tlID: true}, "method": "request", "title": "x"},
			"badtz": map[string]any{"taskListIds": map[string]any{tlID: true}, "timeZone": "UTC", "title": "x"},
			"badml": map[string]any{"taskListIds": map[string]any{tlID: true, secondTL: true}, "title": "x"},
		}}, "bad"},
		{"Task/query", map[string]any{"accountId": aliceAcct, "expandRecurrences": true, "filter": map[string]any{"operator": "AND", "conditions": []any{}}}, "ex1"},
		{"Task/query", map[string]any{"accountId": aliceAcct, "expandRecurrences": true, "filter": map[string]any{"after": "2026-01-01T00:00:00", "before": "2028-01-01T00:00:00"}}, "ex2"},
		{"Task/query", map[string]any{"accountId": aliceAcct, "expandRecurrences": true, "filter": map[string]any{"inTaskList": tlID, "after": "2026-12-01T00:00:00", "before": "2026-12-22T00:00:00"}}, "ex3"},
		{"Task/query", map[string]any{"accountId": aliceAcct, "filter": map[string]any{"inTaskList": tlID}, "sort": []map[string]any{{"property": "due", "isAscending": false}}}, "sdesc"},
		{"Task/copy", map[string]any{"fromAccountId": aliceAcct, "accountId": aliceAcct, "create": map[string]any{"cp1": map[string]any{"id": taskID, "taskListIds": map[string]any{secondTL: true}}}}, "cp"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "destroy": []string{tlID}}, "tld1"},
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "destroy": []string{tlID}, "onDestroyRemoveTasks": true}, "tld2"},
	})
	assertBadTaskCreates(t, mustMapArg(t, resp.MethodResponses[0], "Task/set"))
	assertTaskExpandAndSortResponses(t, resp, tlID, taskID)
}

func assertBadTaskCreates(t *testing.T, res map[string]any) {
	t.Helper()
	for _, k := range []string{"badm", "badtz", "badml"} {
		assertMapErr(t, res, "notCreated", k, "invalidProperties")
	}
}

func assertTaskExpandAndSortResponses(t *testing.T, resp Response, tlID, taskID string) {
	t.Helper()
	if mustErrType(t, mustMapArg(t, resp.MethodResponses[1], "error")) != "invalidArguments" {
		t.Fatalf("expand operator filter unexpected: %#v", resp.MethodResponses[1])
	}
	if mustErrType(t, mustMapArg(t, resp.MethodResponses[2], "error")) != "expandDurationTooLarge" {
		t.Fatalf("expand duration unexpected: %#v", resp.MethodResponses[2])
	}
	ex3 := mustMapArg(t, resp.MethodResponses[3], "Task/query")
	exIDs, ok := ex3["ids"].([]any)
	if !ok || len(exIDs) < 3 {
		t.Fatalf("expected >=3 expanded weekly VTODO occurrences, got %#v", ex3)
	}
	sdesc := mustMapArg(t, resp.MethodResponses[4], "Task/query")
	sIDs := sdesc["ids"].([]any)
	if len(sIDs) != 2 || sIDs[0] != taskID {
		t.Fatalf("unset due must sort last even descending: %#v", sIDs)
	}
	copiedID := mustCreatedID(t, mustMapArg(t, resp.MethodResponses[5], "Task/copy"), "cp1")
	if copiedID == "" || copiedID == taskID {
		t.Fatalf("unexpected copied task id=%q (src=%q)", copiedID, taskID)
	}
	assertMapErr(t, mustMapArg(t, resp.MethodResponses[6], "TaskList/set"), "notDestroyed", tlID, "taskListHasTask")
	tld2 := mustMapArg(t, resp.MethodResponses[7], "TaskList/set")
	if len(tld2["destroyed"].([]any)) != 1 {
		t.Fatalf("expected TaskList destroyed with onDestroyRemoveTasks: %#v", tld2)
	}
}

func verifyTaskParse(t *testing.T, srv *Server, aliceAcct string) {
	t.Helper()
	vtodo := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VTODO\r\nUID:vt-1\r\nSUMMARY:Review PR\r\nSTATUS:COMPLETED\r\nPERCENT-COMPLETE:100\r\nPRIORITY:2\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
	upOK := jmapDo(t, srv, http.MethodPost, "/jmap/upload/"+aliceAcct, "alice@test.example", "pw-alice", []byte(vtodo), "text/calendar")
	blobOK := extractJSONString(t, upOK.Body.Bytes(), "blobId")
	upBad := jmapDo(t, srv, http.MethodPost, "/jmap/upload/"+aliceAcct, "alice@test.example", "pw-alice", []byte("not-ical"), "text/plain")
	blobBad := extractJSONString(t, upBad.Body.Bytes(), "blobId")

	resp := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"Task/parse", map[string]any{"accountId": aliceAcct, "blobIds": []string{blobOK, blobBad, "missing-blob"}}, "tp"},
	})
	tp := mustMapArg(t, resp.MethodResponses[0], "Task/parse")
	parsed := tp["parsed"].(map[string]any)
	arr := parsed[blobOK].([]any)
	first := arr[0].(map[string]any)
	if first["title"] != "Review PR" || first["method"] != "request" || first["progress"] != "completed" {
		t.Fatalf("unexpected Task/parse output: %#v", first)
	}
	if len(tp["notParsable"].([]any)) != 1 || len(tp["notFound"].([]any)) != 1 {
		t.Fatalf("unexpected notParsable/notFound: %#v", tp)
	}
}

func TestJMAPSharedTaskPrivacyAndACL(t *testing.T) {
	srv, dir, aliceMbox, bobMbox := setupSharingTestServer(t)
	if dir == nil || aliceMbox == "" || bobMbox == "" {
		t.Fatal("invalid fixture")
	}
	aliceAcct := AccountIDFor("alice@test.example")
	bobPID := PrincipalIDFor("bob@test.example")
	defaultTL := TaskListID(int64(mapi.PrivateFIDTasks))

	setup := jmapCallUsing(t, srv, "alice@test.example", "pw-alice", allSharingUsing(), [][]any{
		{"TaskList/set", map[string]any{"accountId": aliceAcct, "update": map[string]any{defaultTL: map[string]any{"shareWith": map[string]any{bobPID: map[string]any{"mayReadItems": true, "mayWrite": true}}}}}, "sh"},
		{"Task/set", map[string]any{"accountId": aliceAcct, "create": map[string]any{
			"pub": map[string]any{"taskListIds": map[string]any{defaultTL: true}, "title": "Public task", "privacy": "public"},
			"prv": map[string]any{"taskListIds": map[string]any{defaultTL: true}, "title": "Private secret title", "description": "Hidden body", "privacy": "private"},
			"sec": map[string]any{"taskListIds": map[string]any{defaultTL: true}, "title": "Top secret", "privacy": "secret"},
		}}, "ts"},
	})
	ts := mustMapArg(t, setup.MethodResponses[1], "Task/set")
	pubID := mustCreatedID(t, ts, "pub")
	prvID := mustCreatedID(t, ts, "prv")
	secID := mustCreatedID(t, ts, "sec")

	bobResp := jmapCallUsing(t, srv, "bob@test.example", "pw-bob", allSharingUsing(), [][]any{
		{"Task/get", map[string]any{"accountId": aliceAcct, "ids": []string{pubID, prvID, secID}}, "bg"},
		{"Task/set", map[string]any{
			"accountId": aliceAcct,
			"create":    map[string]any{"bp": map[string]any{"taskListIds": map[string]any{defaultTL: true}, "title": "X", "privacy": "private"}},
			"update":    map[string]any{prvID: map[string]any{"title": "Overwrite"}},
			"destroy":   []string{prvID},
		}, "bs"},
		{"Task/copy", map[string]any{"fromAccountId": aliceAcct, "accountId": AccountIDFor("bob@test.example"), "create": map[string]any{"cs": map[string]any{"id": secID, "taskListIds": map[string]any{defaultTL: true}}, "cp": map[string]any{"id": prvID, "taskListIds": map[string]any{defaultTL: true}}}}, "bc"},
	})
	verifyBobPrivacyResponses(t, bobResp, pubID, prvID, secID)
}

func verifyBobPrivacyResponses(t *testing.T, bobResp Response, pubID, prvID, secID string) {
	t.Helper()
	assertBobPrivacyGet(t, mustMapArg(t, bobResp.MethodResponses[0], "Task/get"), pubID, prvID, secID)
	bs := mustMapArg(t, bobResp.MethodResponses[1], "Task/set")
	assertMapErr(t, bs, "notCreated", "bp", "invalidProperties")
	assertMapErr(t, bs, "notUpdated", prvID, "forbidden")
	assertMapErr(t, bs, "notDestroyed", prvID, "forbidden")
	bc := mustMapArg(t, bobResp.MethodResponses[2], "Task/copy")
	assertMapErr(t, bc, "notCreated", "cs", "notFound")
	assertMapErr(t, bc, "notCreated", "cp", "forbidden")
}

func assertBobPrivacyGet(t *testing.T, bg map[string]any, pubID, prvID, secID string) {
	t.Helper()
	list := bg["list"].([]any)
	if len(list) != 2 {
		t.Fatalf("bob should see public+private (not secret), got %#v", list)
	}
	for _, raw := range list {
		item := raw.(map[string]any)
		if item["id"] == prvID {
			if _, hasTitle := item["title"]; hasTitle {
				t.Fatalf("private task title leaked: %#v", item)
			}
		} else if item["id"] == pubID && item["title"] != "Public task" {
			t.Fatalf("public task wrong: %#v", item)
		}
	}
	nf := bg["notFound"].([]any)
	if len(nf) != 1 || nf[0] != secID {
		t.Fatalf("secret task should be notFound: %#v", nf)
	}
}
