package activesync

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func TestSearchStructuredOrDateRangeAndBodyPrefs(t *testing.T) {
	ts, dir := seededServer(t)
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	d1 := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	d2 := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	m1, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test.local\r\nSubject: Alpha\r\n\r\nAlpha longer body text here"), d1, 0)
	mustNoErr(t, "append alpha", err)
	if m1.UID == 0 {
		t.Fatal("expected nonzero UID for alpha")
	}
	m2, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), []byte("From: a@test.local\r\nCc: bob@test.local\r\nSubject: Beta\r\n\r\nBeta report text"), d2, 0)
	mustNoErr(t, "append beta", err)
	if m2.UID == 0 {
		t.Fatal("expected nonzero UID for beta")
	}
	mustClose(t, st)

	sentID := strconv.FormatInt(int64(mapi.PrivateFIDSentItems), 10)
	orQuery := wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, "Mailbox"),
			wbxml.Elem(wbxml.SRQuery,
				wbxml.Elem(wbxml.SROr,
					wbxml.Elem(wbxml.SRAnd, wbxml.Str(wbxml.ASCollectionID, inboxID()), wbxml.Str(wbxml.SRFreeText, "Alpha")),
					wbxml.Elem(wbxml.SRAnd, wbxml.Str(wbxml.ASCollectionID, sentID), wbxml.Str(wbxml.SRFreeText, "Beta")),
				),
			),
			wbxml.Elem(wbxml.SROptions,
				wbxml.Empty(wbxml.SRRebuildResults),
				wbxml.Elem(wbxml.ABBodyPreference, wbxml.Str(wbxml.ABType, "1"), wbxml.Str(wbxml.ABTruncationSize, "5"), wbxml.Str(wbxml.ABPreview, "10")),
			),
		),
	)
	orResp, orRoot := postCommand(t, ts, "Search", orQuery)
	wantEq(t, "Or search HTTP", orResp.StatusCode, http.StatusOK)
	orStore := searchStore(t, orRoot)
	wantEq(t, "Or search Total", orStore.ChildText(wbxml.SRTotal), "2")

	// Date range filter: only Beta (2026-06-20) matches GreaterThan 2026-06-15.
	dateQuery := wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, "Mailbox"),
			wbxml.Elem(wbxml.SRQuery,
				wbxml.Elem(wbxml.SRAnd,
					wbxml.Str(wbxml.ASCollectionID, inboxID()),
					wbxml.Str(wbxml.ASCollectionID, sentID),
					wbxml.Elem(wbxml.SRGreaterThan,
						wbxml.Empty(wbxml.EMDateReceived),
						wbxml.Str(wbxml.SRValue, "2026-06-15T00:00:00.000Z"),
					),
				),
			),
		),
	)
	dateResp, dateRoot := postCommand(t, ts, "Search", dateQuery)
	wantEq(t, "Date search HTTP", dateResp.StatusCode, http.StatusOK)
	dateStore := searchStore(t, dateRoot)
	wantEq(t, "Date GreaterThan Total", dateStore.ChildText(wbxml.SRTotal), "1")
	res := dateStore.Child(wbxml.SRResult)
	wantEq(t, "Date hit Subject", res.Child(wbxml.SRProperties).ChildText(wbxml.EMSubject), "Beta")

	// Hostile invalid date reports Store Status 2.
	badDate := wbxml.Elem(wbxml.SRSearch,
		wbxml.Elem(wbxml.SRStore,
			wbxml.Str(wbxml.SRName, "Mailbox"),
			wbxml.Elem(wbxml.SRQuery, wbxml.Elem(wbxml.SRAnd,
				wbxml.Elem(wbxml.SRGreaterThan, wbxml.Empty(wbxml.EMDateReceived), wbxml.Str(wbxml.SRValue, "not-a-date")),
			)),
		),
	)
	badResp, badRoot := postCommand(t, ts, "Search", badDate)
	wantEq(t, "BadDate search HTTP", badResp.StatusCode, http.StatusOK)
	wantEq(t, "invalid date status", searchStore(t, badRoot).ChildText(wbxml.SRStatus), "2")

	// Find 16.1 extra props.
	findRoot := postCommandProto(t, ts, "Find", "16.1", findReq("beta", ""))
	fResp := findResponse(t, findRoot)
	fProps := fResp.Child(wbxml.FNDResult).Child(wbxml.FNDProperties)
	if fProps.Child(wbxml.FNDPreview) == nil || fProps.Child(wbxml.FNDHasAttachments) == nil {
		t.Fatalf("Find missing 16.1 Preview/HasAttachments: %+v", fProps.Children)
	}
	wantEq(t, "Find DisplayCc", fProps.ChildText(wbxml.FNDDisplayCc), "bob@test.local")
}

func TestItemOperationsLongIdSchemaRangeAndMultipart(t *testing.T) {
	ts, dir := seededServer(t)
	seedAttachmentMail(t, dir)
	postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "0", nil))
	syncRoot := postCommandProto(t, ts, "Sync", "16.1", syncReqColl(inboxID(), "1", nil))
	addNode := respColl(t, syncRoot).Child(wbxml.ASCommands).Child(wbxml.ASAdd)
	sid := addNode.ChildText(wbxml.ASServerID)
	attRef := addNode.Child(wbxml.ASData).Child(wbxml.ABAttachments).Child(wbxml.ABAttachment).ChildText(wbxml.ABFileReference)
	longID := inboxID() + ":" + sid

	// LongId + BodyPreference + Schema.
	longReq := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.SRLongId, longID),
			wbxml.Elem(wbxml.IOOptions,
				wbxml.Elem(wbxml.IOSchema, wbxml.Empty(wbxml.EMSubject), wbxml.Empty(wbxml.ABBody)),
				wbxml.Elem(wbxml.ABBodyPreference, wbxml.Str(wbxml.ABType, "1"), wbxml.Str(wbxml.ABTruncationSize, "4")),
			),
		),
	)
	longRoot := postCommandProto(t, ts, "ItemOperations", "16.1", longReq)
	longFetch := longRoot.Child(wbxml.IOResponse).Child(wbxml.IOFetch)
	wantEq(t, "LongId Fetch Status", longFetch.ChildText(wbxml.IOStatus), "1")
	wantEq(t, "LongId echoed", longFetch.ChildText(wbxml.SRLongId), longID)
	lProps := longFetch.Child(wbxml.IOProperties)
	wantEq(t, "Schema kept Subject", lProps.ChildText(wbxml.EMSubject), "WithAttach")
	if lProps.Child(wbxml.EMFrom) != nil {
		t.Fatal("Schema should have excluded EMFrom")
	}
	wantEq(t, "BodyPreference Type 1", lProps.Child(wbxml.ABBody).ChildText(wbxml.ABType), "1")
	wantEq(t, "Truncated body bytes", string(lProps.Child(wbxml.ABBody).Child(wbxml.ABData).Opaque), "body")

	verifyAttachmentRangeAndMultipart(t, ts, attRef)
}

func seedAttachmentMail(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	raw := "From: a@test.local\r\nTo: b@test.local\r\nSubject: WithAttach\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=bnd\r\n\r\n" +
		"--bnd\r\nContent-Type: text/plain\r\n\r\nbody hello\r\n" +
		"--bnd\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"sample.txt\"\r\n\r\n0123456789\r\n--bnd--\r\n"
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now().UTC(), 0)
	mustNoErr(t, "append mail with attach", err)
	if info.UID == 0 {
		t.Fatal("expected nonzero UID")
	}
	mustClose(t, st)
}

func verifyAttachmentRangeAndMultipart(t *testing.T, ts *httptest.Server, attRef string) {
	t.Helper()
	rngReq := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.ABFileReference, attRef),
			wbxml.Elem(wbxml.IOOptions, wbxml.Str(wbxml.IORange, "2-5")),
		),
	)
	rngRoot := postCommandProto(t, ts, "ItemOperations", "16.1", rngReq)
	rngFetch := rngRoot.Child(wbxml.IOResponse).Child(wbxml.IOFetch)
	wantEq(t, "Range Fetch status", rngFetch.ChildText(wbxml.IOStatus), "1")
	props := rngFetch.Child(wbxml.IOProperties)
	wantEq(t, "Range echoed", props.ChildText(wbxml.IORange), "2-5")
	wantEq(t, "Total echoed", props.ChildText(wbxml.IOTotal), "10")
	wantEq(t, "Range slice data", string(props.Child(wbxml.IOData).Opaque), "2345")

	badRangeReq := wbxml.Elem(wbxml.IOItemOperations,
		wbxml.Elem(wbxml.IOFetch,
			wbxml.Str(wbxml.IOStore, "Mailbox"),
			wbxml.Str(wbxml.ABFileReference, attRef),
			wbxml.Elem(wbxml.IOOptions, wbxml.Str(wbxml.IORange, "50-60")),
		),
	)
	badRoot := postCommandProto(t, ts, "ItemOperations", "16.1", badRangeReq)
	wantEq(t, "Out-of-bounds Range status", badRoot.Child(wbxml.IOResponse).Child(wbxml.IOFetch).ChildText(wbxml.IOStatus), "8")

	// Multipart request.
	req, err := http.NewRequest(http.MethodPost,
		ts.URL+"/Microsoft-Server-ActiveSync?Cmd=ItemOperations&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone",
		strings.NewReader(string(wbxml.Marshal(rngReq))))
	mustNoErr(t, "new multipart req", err)
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	req.Header.Set("MS-ASProtocolVersion", "16.1")
	req.Header.Set("MS-ASAcceptMultiPart", "T")
	resp, err := ts.Client().Do(req)
	mustNoErr(t, "do multipart req", err)
	defer mustClose(t, resp.Body)
	wantEq(t, "Multipart Content-Type", resp.Header.Get("Content-Type"), "application/vnd.ms-sync.multipart")
	rawMP, err := io.ReadAll(resp.Body)
	mustNoErr(t, "read multipart", err)
	if len(rawMP) < 20 {
		t.Fatalf("short multipart response: %d bytes", len(rawMP))
	}
	count := binary.LittleEndian.Uint32(rawMP[0:4])
	wantEq(t, "Multipart count", count, uint32(2))
	p0Off, p0Len := binary.LittleEndian.Uint32(rawMP[4:8]), binary.LittleEndian.Uint32(rawMP[8:12])
	p1Off, p1Len := binary.LittleEndian.Uint32(rawMP[12:16]), binary.LittleEndian.Uint32(rawMP[16:20])
	mpTree, err := wbxml.Unmarshal(rawMP[p0Off : p0Off+p0Len])
	mustNoErr(t, "unmarshal multipart part 0", err)
	mpProps := mpTree.Child(wbxml.IOResponse).Child(wbxml.IOFetch).Child(wbxml.IOProperties)
	wantEq(t, "Multipart IOPart", mpProps.ChildText(wbxml.IOPart), "1")
	wantEq(t, "Multipart Part 1 bytes", string(rawMP[p1Off:p1Off+p1Len]), "2345")
}
