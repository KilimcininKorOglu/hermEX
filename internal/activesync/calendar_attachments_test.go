package activesync

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func calCollID() string { return strconv.FormatInt(int64(mapi.PrivateFIDCalendar), 10) }

func calAddWithAttNode(clientID, subj, attCID, name, b64Content, ct string) *wbxml.Node {
	return wbxml.Elem(wbxml.ASAdd,
		wbxml.Str(wbxml.ASClientID, clientID),
		wbxml.Elem(wbxml.ASData,
			wbxml.Str(wbxml.CalSubject, subj),
			wbxml.Str(wbxml.CalStartTime, "20261225T090000Z"),
			wbxml.Str(wbxml.CalEndTime, "20261225T100000Z"),
			wbxml.Elem(wbxml.ABBody,
				wbxml.Str(wbxml.ABType, "1"),
				wbxml.Str(wbxml.ABData, "Agenda text")),
			wbxml.Elem(wbxml.ABAttachments,
				wbxml.Elem(wbxml.ABAdd,
					wbxml.Str(wbxml.ABClientId, attCID),
					wbxml.Str(wbxml.ABAttDisplayName, name),
					wbxml.Str(wbxml.ABContent, b64Content),
					wbxml.Str(wbxml.ABContentType, ct))),
		))
}

// TestCalendarAttachmentsSyncFetchAndDelete verifies EAS 16.1 calendar attachment
// upload on Add, retrieval via GetAttachment and ItemOperations, body round-trip,
// and removal on Change ([MS-ASAIRS] 2.2.2.2, 2.2.2.14, 2.2.2.21).
func TestCalendarAttachmentsSyncFetchAndDelete(t *testing.T) {
	ts, dir := seededServer(t)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(calCollID(), "0", nil))

	payload := []byte("calendar agenda pdf bytes")
	b64 := base64.StdEncoding.EncodeToString(payload)
	add := calAddWithAttNode("cal-cli-1", "Q1 Plan", "att-c1", "agenda.pdf", b64, "application/pdf")
	root := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(calCollID(), "1", nil, add))
	addResp := respColl(t, root).Child(wbxml.ASResponses).Child(wbxml.ASAdd)
	if addResp == nil || addResp.ChildText(wbxml.ASStatus) != "1" {
		t.Fatalf("unexpected Add response: %+v", addResp)
	}
	serverID := addResp.ChildText(wbxml.ASServerID)
	fileRef := extractReturnedCalFileRef(t, addResp, "att-c1")

	assertCalendarGetAttachment(t, ts, fileRef, payload, "application/pdf")
	assertCalendarItemOpsFetch(t, ts, serverID, fileRef, "Agenda text")

	// Delete the attachment via Change and verify it is no longer fetchable.
	key := respColl(t, root).ChildText(wbxml.ASSyncKey)
	chg := wbxml.Elem(wbxml.ASChange,
		wbxml.Str(wbxml.ASServerID, serverID),
		wbxml.Elem(wbxml.ASData,
			wbxml.Elem(wbxml.ABAttachments,
				wbxml.Elem(wbxml.ABDelete, wbxml.Str(wbxml.ABFileReference, fileRef)))))
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(calCollID(), key, nil, chg))

	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	if _, _, ok := resolveAttachment(st, fileRef); ok {
		t.Fatal("deleted calendar attachment still resolves")
	}
}

func extractReturnedCalFileRef(t *testing.T, cmdResp *wbxml.Node, wantClientID string) string {
	t.Helper()
	data := cmdResp.Child(wbxml.ASData)
	if data == nil || data.Child(wbxml.ABAttachments) == nil {
		t.Fatalf("missing attachment response data: %+v", cmdResp)
	}
	att := data.Child(wbxml.ABAttachments).Child(wbxml.ABAttachment)
	if att == nil || att.ChildText(wbxml.ABClientId) != wantClientID {
		t.Fatalf("unexpected attachment mapping: %+v", att)
	}
	ref := att.ChildText(wbxml.ABFileReference)
	if !strings.HasPrefix(ref, calFileRefPrefix) {
		t.Fatalf("FileReference %q missing cal: prefix", ref)
	}
	return ref
}

func assertCalendarGetAttachment(t *testing.T, ts *httptest.Server, ref string, wantData []byte, wantCT string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd=GetAttachment&AttachmentName="+ref+"&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
		nil)
	mustNoErr(t, "new req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("MS-ASProtocolVersion", "16.1")
	resp, err := ts.Client().Do(req)
	mustNoErr(t, "do GetAttachment", err)
	defer mustClose(t, resp.Body)
	body, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read attachment", err)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, wantData) {
		t.Fatalf("GetAttachment HTTP %d body=%q want=%q", resp.StatusCode, body, wantData)
	}
	wantEq(t, "Content-Type", resp.Header.Get("Content-Type"), wantCT)
}

func assertCalendarItemOpsFetch(t *testing.T, ts *httptest.Server, serverID, wantRef, wantBody string) {
	t.Helper()
	fetch := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.ASCollectionID, calCollID()),
			wbxml.Str(wbxml.ASServerID, serverID)))
	root := postCommandProto(t, ts, "ItemOperations", "16.1", fetch)
	f := root.Child(wbxml.IOResponse).Child(wbxml.IOFetch)
	if f == nil || f.ChildText(wbxml.IOStatus) != "1" {
		t.Fatalf("ItemOperations Fetch failed: %+v", f)
	}
	wantEq(t, "Fetch Class", f.ChildText(wbxml.ASClass), "Calendar")
	props := f.Child(wbxml.IOProperties)
	if props == nil || props.Child(wbxml.ABAttachments) == nil {
		t.Fatalf("Fetch properties missing Attachments: %+v", props)
	}
	wantEq(t, "Fetch FileReference", props.Child(wbxml.ABAttachments).Child(wbxml.ABAttachment).ChildText(wbxml.ABFileReference), wantRef)
	if gotBody := string(props.Child(wbxml.ABBody).Child(wbxml.ABData).Opaque); gotBody != wantBody {
		t.Fatalf("Fetch body = %q, want %q", gotBody, wantBody)
	}
}

// TestCalendarAttachmentsRejectsHostileAndPolicyInputs verifies protocol version
// gating (14.1), disabled AttachmentsEnabled policy, MaxAttachmentSize overflow,
// invalid base64, and cross-object Delete refusal.
func TestCalendarAttachmentsRejectsHostileAndPolicyInputs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	mustNoErr(t, "close store", st.Close())
	accs := policyAccounts{
		StaticAccounts: directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}},
		def:            easpolicy.Policy{"AttachmentsEnabled": 1, "MaxAttachmentSize": 8},
	}
	srv := NewServer(accs, accs, "mail.hermex.test")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	key := easpolicy.Key(accs.def)
	postPolicySync := func(proto string, body *wbxml.Node) *wbxml.Node {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost,
			ts.URL+"/Microsoft-Server-ActiveSync?Cmd=Provision&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
			bytes.NewReader(wbxml.Marshal(body)))
		mustNoErr(t, "prov req", err)
		req.SetBasicAuth(testUser, testPass)
		req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
		req.Header.Set("MS-ASProtocolVersion", proto)
		resp, err := ts.Client().Do(req)
		mustNoErr(t, "prov do", err)
		raw, err := io.ReadAll(resp.Body)
		mustNoErr(t, "prov read", err)
		mustNoErr(t, "prov close", resp.Body.Close())
		node, err := wbxml.Unmarshal(raw)
		mustNoErr(t, "prov unmarshal", err)
		return node
	}
	p1 := postPolicySync("16.1", wbxml.Elem(wbxml.PVProvision, wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML")))))
	tmpKey := p1.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).ChildText(wbxml.PVPolicyKey)
	postPolicySync("16.1", wbxml.Elem(wbxml.PVProvision, wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"), wbxml.Str(wbxml.PVPolicyKey, tmpKey), wbxml.Str(wbxml.PVStatus, "1")))))

	syncWithKey := func(proto string, body *wbxml.Node) *wbxml.Node {
		req, err := http.NewRequest(http.MethodPost,
			ts.URL+"/Microsoft-Server-ActiveSync?Cmd=Sync&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
			bytes.NewReader(wbxml.Marshal(body)))
		mustNoErr(t, "sync req", err)
		req.SetBasicAuth(testUser, testPass)
		req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
		req.Header.Set("MS-ASProtocolVersion", proto)
		req.Header.Set("X-MS-PolicyKey", key)
		resp, err := ts.Client().Do(req)
		mustNoErr(t, "sync do", err)
		raw, err := io.ReadAll(resp.Body)
		mustNoErr(t, "sync read", err)
		mustNoErr(t, "sync close", resp.Body.Close())
		node, err := wbxml.Unmarshal(raw)
		mustNoErr(t, "sync unmarshal", err)
		return node
	}

	syncWithKey("16.1", syncReqColl(calCollID(), "0", nil))
	// Pre-16.0 protocol refuses attachment Add with Status 6.
	b64OK := base64.StdEncoding.EncodeToString([]byte("1234"))
	r14 := syncWithKey("14.1", syncReqColl(calCollID(), "1", nil, calAddWithAttNode("c14", "S", "a1", "a.txt", b64OK, "text/plain")))
	wantEq(t, "14.1 Add status", r14.Child(wbxml.ASCollections).Child(wbxml.ASCollection).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	// Oversized attachment (> MaxAttachmentSize=8) fails with Status 6.
	k := r14.Child(wbxml.ASCollections).Child(wbxml.ASCollection).ChildText(wbxml.ASSyncKey)
	b64Big := base64.StdEncoding.EncodeToString([]byte("123456789"))
	rBig := syncWithKey("16.1", syncReqColl(calCollID(), k, nil, calAddWithAttNode("cbig", "S", "a2", "big.bin", b64Big, "application/octet-stream")))
	wantEq(t, "oversized Add status", rBig.Child(wbxml.ASCollections).Child(wbxml.ASCollection).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	// Invalid base64 fails with Status 6.
	k = rBig.Child(wbxml.ASCollections).Child(wbxml.ASCollection).ChildText(wbxml.ASSyncKey)
	rBad := syncWithKey("16.1", syncReqColl(calCollID(), k, nil, calAddWithAttNode("cbad", "S", "a3", "bad.bin", "!!!not-base64!!!", "application/octet-stream")))
	wantEq(t, "invalid b64 Add status", rBad.Child(wbxml.ASCollections).Child(wbxml.ASCollection).Child(wbxml.ASResponses).Child(wbxml.ASAdd).ChildText(wbxml.ASStatus), "6")

	// Unit check: disabled policy and cross-object delete are rejected.
	disabledPlan, stDisabled := planCalendarAttachments(
		calAddWithAttNode("cdis", "S", "a4", "x.txt", b64OK, "text/plain").Child(wbxml.ASData),
		calCollID(), 0, "16.1", easpolicy.Policy{"AttachmentsEnabled": 0}, false)
	if stDisabled != syncStatusProtocolError || len(disabledPlan.adds) != 0 {
		t.Fatalf("disabled policy status=%d plan=%+v", stDisabled, disabledPlan)
	}
	crossDel := wbxml.Elem(wbxml.ASData,
		wbxml.Elem(wbxml.ABAttachments,
			wbxml.Elem(wbxml.ABDelete, wbxml.Str(wbxml.ABFileReference, "cal:"+calCollID()+":999:cal-deadbeef"))))
	_, stCross := planCalendarAttachments(crossDel, calCollID(), 42, "16.1", nil, true)
	wantEq(t, "cross-object delete status", strconv.Itoa(stCross), "6")
}
