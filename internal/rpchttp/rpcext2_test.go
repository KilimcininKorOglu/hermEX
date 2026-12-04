package rpchttp

import (
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/ndr"
	"hermex/internal/objectstore"
	"hermex/internal/oxmapihttp"
)

// buildRpcExt2Stub assembles an EcDoRpcExt2 request stub carrying a ROP buffer.
func buildRpcExt2Stub(cxh ContextHandle, pin []byte) []byte {
	p := ndr.NewPush()
	pushCtxHandle(p, cxh)
	p.Uint32(0)                // flags
	p.Uint32(uint32(len(pin))) // pin max_count
	p.Raw(pin)
	p.Uint32(uint32(len(pin))) // cb_in
	p.Uint32(0x40000)          // cb_out (offered)
	p.Uint32(0)                // AUX-in max_count
	p.Uint32(0)                // cb_auxin
	p.Uint32(0)                // cb_auxout
	return p.Bytes()
}

// parseRpcExt2Out decodes an EcDoRpcExt2 response: the echoed handle, the ROP
// response buffer, and the result.
func parseRpcExt2Out(t *testing.T, stub []byte) (ContextHandle, []byte, uint32) {
	t.Helper()
	p := ndr.NewPull(stub)
	cxh, err := pullCtxHandle(p)
	mustNoErr(t, err, "pull the echoed context handle")
	mustU32(t, p, "flags")
	mc := mustU32(t, p, "cb_out max_count")
	mustU32(t, p, "cb_out offset")
	mustU32(t, p, "cb_out actual_count")
	pout := mustRaw(t, p, int(mc), "ROP output")
	mustU32(t, p, "cb_out")
	amc := mustU32(t, p, "AUX max_count")
	mustU32(t, p, "AUX offset")
	mustU32(t, p, "AUX actual_count")
	mustRaw(t, p, int(amc), "AUX output")
	mustU32(t, p, "cb_auxout")
	mustU32(t, p, "trans_time")
	return cxh, pout, mustU32(t, p, "rpc result")
}

// connectFresh runs EcDoConnectEx against a fresh on-disk mailbox and returns the
// minted context handle; the ROP store opens at RopLogon.
func connectFresh(t *testing.T, ems *EMSMDB) ContextHandle {
	t.Helper()
	return connectAt(t, ems, "alice@hermex.test", provisionedDir(t))
}

// connectAt runs EcDoConnectEx for user against mailbox, failing the test unless
// it succeeds, and returns the minted context handle.
func connectAt(t *testing.T, ems *EMSMDB, user, mailbox string) ContextHandle {
	t.Helper()
	out, fault := ems.Handle(&Session{User: user, Mailbox: mailbox}, opEcDoConnectEx, buildConnectExStub("/o=hermex/cn=alice"))
	wantEq(t, fault, uint32(0), "connect fault")
	cxh, result := parseConnectExOut(t, out)
	wantEq(t, result, uint32(ecSuccess), "connect result")
	return cxh
}

// ropHeader reads a ROP response's RopId and ReturnValue, skipping the output
// handle index between them.
func ropHeader(t *testing.T, rp *ext.Pull) (uint8, uint32) {
	t.Helper()
	id, err := rp.Uint8()
	mustNoErr(t, err, "read the RopId")
	_, err = rp.Uint8()
	mustNoErr(t, err, "read the OutputHandleIndex")
	rv, err := rp.Uint32()
	mustNoErr(t, err, "read the ReturnValue")
	return id, rv
}

// logonExecuteBuffer builds the ROP buffer Outlook carries in EcDoRpcExt2 for a
// private-mailbox RopLogon: the ROP-command region plus the handle table, wrapped
// in the RPC_HEADER_EXT envelope.
func logonExecuteBuffer() []byte {
	rb := ext.NewPush(ext.FlagUTF16)
	rb.Uint8(0xFE) // RopLogon ([MS-OXCROPS] 2.2.3.1)
	rb.Uint8(0)    // LogonId
	rb.Uint8(0)    // OutputHandleIndex
	rb.Uint8(0x01) // LogonFlags = Private
	rb.Uint32(0)   // OpenFlags
	rb.Uint32(0)   // StoreState
	rb.Uint16(0)   // EssdnSize (none; the session is keyed by the mailbox)
	return oxmapihttp.EncodeExecute(rb.Bytes(), []uint32{0xFFFFFFFF})
}

// TestRpcExt2Logon proves EcDoRpcExt2 carries a ROP buffer byte-for-byte through
// the same decode/dispatch/encode path the MAPI/HTTP Execute uses: a RopLogon
// against a fresh mailbox returns a RopLogon response (ReturnValue 0) inside the
// wrapped output buffer, and the context handle is echoed.
func TestRpcExt2Logon(t *testing.T) {
	ems := NewEMSMDB(nil)
	// Connect against a fresh on-disk mailbox; the ROP store opens at RopLogon.
	cxh := connectFresh(t, ems)

	resp, fault := ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, logonExecuteBuffer()))
	if fault != 0 {
		t.Fatalf("EcDoRpcExt2 fault = %#x", fault)
	}
	gotCxh, pout, result := parseRpcExt2Out(t, resp)
	if result != ecSuccess {
		t.Fatalf("EcDoRpcExt2 result = %#x, want ecSuccess", result)
	}
	if gotCxh.GUID != cxh.GUID {
		t.Errorf("EcDoRpcExt2 did not echo the context handle")
	}

	rops, _, err := oxmapihttp.DecodeExecute(pout)
	if err != nil {
		t.Fatalf("decode ROP response: %v", err)
	}
	rp := ext.NewPull(rops, ext.FlagUTF16)
	ropID, rv := ropHeader(t, rp)
	if ropID != 0xFE || rv != ecSuccess {
		t.Errorf("ROP response = (RopId %#x, ReturnValue %#x), want (0xFE, 0), a RopLogon success", ropID, rv)
	}
}

// openFolderExecuteBuffer builds the ROP buffer for a RopOpenFolder(Inbox) that
// resolves the logon handle a prior Execute minted (slot 0) and places the opened
// folder in slot 1.
func openFolderExecuteBuffer(logonH uint32) []byte {
	rb := ext.NewPush(ext.FlagUTF16)
	rb.Uint8(0x02) // RopOpenFolder ([MS-OXCROPS] 2.2.4.1)
	rb.Uint8(0)    // LogonId
	rb.Uint8(0)    // InputHandleIndex (slot 0 = logon handle)
	rb.Uint8(1)    // OutputHandleIndex (slot 1 = opened folder)
	rb.Uint64(uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox)))
	rb.Uint8(0) // OpenModeFlags
	return oxmapihttp.EncodeExecute(rb.Bytes(), []uint32{logonH, 0xFFFFFFFF})
}

// TestRpcExt2CrossExecuteHandle proves the EcDoRpcExt2 session keyed by the
// context handle persists the ROP object/handle table across separate Execute
// calls: a RopLogon in the first Execute mints a logon handle, and a RopOpenFolder
// in a second Execute on the same context handle resolves that handle to open the
// Inbox. Both calls go through ems.Handle, so it is the cxh -> session lookup
// (distinct code from the MAPI/HTTP sid-cookie map) that is exercised; if that
// lookup ever stopped persisting handles, the second Execute's OpenFolder would
// fail to resolve the logon handle and return ecError.
func TestRpcExt2CrossExecuteHandle(t *testing.T) {
	ems := NewEMSMDB(nil)
	cxh := connectFresh(t, ems)

	// Execute #1: RopLogon -> the logon handle lands in the response handle table.
	resp, fault := ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, logonExecuteBuffer()))
	wantEq(t, fault, uint32(0), "logon EcDoRpcExt2 fault")
	_, pout, result := parseRpcExt2Out(t, resp)
	wantEq(t, result, uint32(ecSuccess), "logon result")
	_, handles, err := oxmapihttp.DecodeExecute(pout)
	mustNoErr(t, err, "decode the logon response")
	if len(handles) != 1 {
		t.Fatalf("logon handles = %v, want one", handles)
	}
	wantTrue(t, handles[0] != 0xFFFFFFFF, "logon mints a handle")
	logonH := handles[0]

	// Execute #2 on the same context handle: RopOpenFolder(Inbox) reusing the logon
	// handle the first Execute minted.
	resp, fault = ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, openFolderExecuteBuffer(logonH)))
	wantEq(t, fault, uint32(0), "open-folder EcDoRpcExt2 fault")
	_, pout, result = parseRpcExt2Out(t, resp)
	wantEq(t, result, uint32(ecSuccess), "open-folder EcDoRpcExt2 result")
	rops, handles, err := oxmapihttp.DecodeExecute(pout)
	mustNoErr(t, err, "decode the open-folder response")

	rp := ext.NewPull(rops, ext.FlagUTF16)
	ropID, rv := ropHeader(t, rp)
	wantEq(t, ropID, uint8(0x02), "open-folder RopId")
	// A non-zero return value here means the logon handle did not survive into the
	// second Execute.
	wantEq(t, rv, uint32(ecSuccess), "open-folder ReturnValue")
	if len(handles) != 2 {
		t.Fatalf("open-folder handles = %v, want two", handles)
	}
	wantTrue(t, handles[1] != 0xFFFFFFFF, "open-folder mints a folder handle in slot 1")
}

// TestRpcExt2UnknownHandleFaults proves EcDoRpcExt2 with an unknown context
// handle faults (context mismatch) rather than acting on a missing session.
func TestRpcExt2UnknownHandleFaults(t *testing.T) {
	ems := NewEMSMDB(nil)
	bogus := ContextHandle{GUID: mapi.GUID{Data1: 0xDEAD}}
	if _, fault := ems.Handle(&Session{}, opEcDoRpcExt2, buildRpcExt2Stub(bogus, nil)); fault != ndr.FaultContextMismatch {
		t.Errorf("unknown-handle fault = %#x, want context mismatch", fault)
	}
	ems.mu.Lock()
	n := len(ems.sessions)
	ems.mu.Unlock()
	wantEq(t, n, 0, "sessions after unknown-handle refusal")
}

// buildRpcExt2WithCb builds an EcDoRpcExt2 stub with caller-chosen cb_in and cb_out.
func buildRpcExt2WithCb(cxh ContextHandle, pin []byte, cbIn, cbOut uint32) []byte {
	p := ndr.NewPush()
	pushCtxHandle(p, cxh)
	p.Uint32(0)                // flags
	p.Uint32(uint32(len(pin))) // pin max_count
	p.Raw(pin)
	p.Uint32(cbIn)
	p.Uint32(cbOut)
	p.Uint32(0) // AUX-in max_count
	p.Uint32(0) // cb_auxin
	p.Uint32(0) // cb_auxout
	return p.Bytes()
}

// TestRpcExt2RefusesHostileCallersAndStubs proves EcDoRpcExt2 rejects cross-account
// callers, mismatched cb_in, truncated stubs, malformed ROP envelopes, and
// undersized cb_out buffers without disturbing the owner's live session or handles.
func TestRpcExt2RefusesHostileCallersAndStubs(t *testing.T) {
	ems := NewEMSMDB(nil)
	cxh := connectFresh(t, ems)

	// Log on as Alice so a live ROP logon handle exists in the session.
	resp, fault := ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, logonExecuteBuffer()))
	wantEq(t, fault, uint32(0), "alice logon fault")
	_, pout, result := parseRpcExt2Out(t, resp)
	wantEq(t, result, uint32(ecSuccess), "alice logon result")
	_, handles, err := oxmapihttp.DecodeExecute(pout)
	mustNoErr(t, err, "decode alice logon")
	logonH := handles[0]

	// Cross-account caller presenting Alice's context handle is refused.
	_, fault = ems.Handle(&Session{User: "bob@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, openFolderExecuteBuffer(logonH)))
	wantEq(t, fault, uint32(ndr.FaultContextMismatch), "cross-account fault")

	// Truncated stub, mismatched cb_in, and malformed ROP payload all fault with FaultNdr.
	badStubs := []struct {
		name string
		stub []byte
	}{
		{"truncated", []byte{1, 2, 3}},
		{"mismatched cb_in", buildRpcExt2WithCb(cxh, logonExecuteBuffer(), 1, 0x40000)},
		{"malformed ROP envelope", buildRpcExt2Stub(cxh, []byte{0xFF, 0xFF, 0x01, 0x02})},
	}
	for _, tc := range badStubs {
		_, fault = ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, tc.stub)
		wantEq(t, fault, uint32(ndr.FaultNdr), tc.name+" fault")
	}

	// Undersized cb_out returns ecResponseTooBig ([MS-OXCRPC] 3.1.4.2) with empty pout.
	resp, fault = ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2WithCb(cxh, openFolderExecuteBuffer(logonH), uint32(len(openFolderExecuteBuffer(logonH))), 4))
	wantEq(t, fault, uint32(0), "small cb_out fault")
	_, smallOut, smallRes := parseRpcExt2Out(t, resp)
	wantEq(t, smallRes, uint32(ecResponseTooBig), "small cb_out result")
	wantEq(t, len(smallOut), 0, "small cb_out buffer length")

	// State unchanged: Alice's session and logon handle still open Inbox.
	resp, fault = ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, openFolderExecuteBuffer(logonH)))
	wantEq(t, fault, uint32(0), "post-hostile open-folder fault")
	_, pout, result = parseRpcExt2Out(t, resp)
	wantEq(t, result, uint32(ecSuccess), "post-hostile open-folder result")
	rops, _, err := oxmapihttp.DecodeExecute(pout)
	mustNoErr(t, err, "decode post-hostile open-folder")
	_, rv := ropHeader(t, ext.NewPull(rops, ext.FlagUTF16))
	wantEq(t, rv, uint32(ecSuccess), "post-hostile open-folder ReturnValue")
}

// buildCategorizedSortExec builds one batched ROP buffer that opens the Inbox
// contents table, sets columns, applies a categorized SortTable, and queries rows.
func buildCategorizedSortExec(folderH uint32) []byte {
	rb := ext.NewPush(ext.FlagUTF16)
	// RopGetContentsTable (slot 0 = folder, output slot 1 = table)
	rb.Uint8(0x05)
	rb.Uint8(0)
	rb.Uint8(0)
	rb.Uint8(1)
	rb.Uint8(0) // TableFlags
	// RopSetColumns on slot 1
	rb.Uint8(0x12)
	rb.Uint8(0)
	rb.Uint8(1)
	rb.Uint8(0) // SetColumnsFlags
	mustNoErrPush(rb.PropTags([]mapi.PropTag{
		mapi.PropTag(0x674D0014), // PidTagInstID
		mapi.PropTag(0x0FF50003), // PidTagRowType
		mapi.PrSenderName,
	}))
	// RopSortTable categorized on slot 1 (CategoryCount=1, ExpandedCount=0)
	rb.Uint8(0x13)
	rb.Uint8(0)
	rb.Uint8(1)
	rb.Uint8(0)  // SortTableFlags
	rb.Uint16(1) // SortOrderCount
	rb.Uint16(1) // CategoryCount
	rb.Uint16(0) // ExpandedCount
	rb.Uint16(uint16(mapi.PrSenderName.Type()))
	rb.Uint16(mapi.PrSenderName.ID())
	rb.Uint8(0) // Ascending
	// RopQueryRows on slot 1
	rb.Uint8(0x15)
	rb.Uint8(0)
	rb.Uint8(1)
	rb.Uint8(0)  // QueryRowsFlags
	rb.Uint8(1)  // ForwardRead
	rb.Uint16(8) // RowCount
	return oxmapihttp.EncodeExecute(rb.Bytes(), []uint32{folderH, 0xFFFFFFFF})
}

func mustNoErrPush(err error) {
	if err != nil {
		panic(err)
	}
}

func seedRPCCatInbox(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, err, "open store")
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	}()
	for _, sender := range []string{"Beta", "Alpha"} {
		raw := []byte("From: " + sender + "\r\nTo: alice@hermex.test\r\nSubject: Hi\r\n\r\nbody\r\n")
		info, aerr := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
		mustNoErr(t, aerr, "append")
		mustNoErr(t, st.ModifyMessageProperties(info.ID, mapi.PropertyValues{
			{Tag: mapi.PrSenderName, Value: sender},
		}), "modify props")
	}
}

func runRPCExec(t *testing.T, ems *EMSMDB, cxh ContextHandle, reqBuf []byte, label string) ([]byte, []uint32) {
	t.Helper()
	resp, fault := ems.Handle(&Session{User: "alice@hermex.test"}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, reqBuf))
	wantEq(t, fault, uint32(0), label+" fault")
	echoCxh, pout, result := parseRpcExt2Out(t, resp)
	wantEq(t, echoCxh.GUID, cxh.GUID, label+" cxh")
	wantEq(t, result, uint32(ecSuccess), label+" rpc result")
	rops, handles, err := oxmapihttp.DecodeExecute(pout)
	mustNoErr(t, err, label+" decode")
	return rops, handles
}

func expectScalarU32(t *testing.T, val uint32, err error, what string) uint32 {
	t.Helper()
	mustNoErr(t, err, what)
	return val
}

func expectScalarU8(t *testing.T, val uint8, err error, what string) uint8 {
	t.Helper()
	mustNoErr(t, err, what)
	return val
}

// TestRpcExt2CategorizedSortTable confirms RPC/HTTP shares categorized SortTable
// semantics with direct ROP dispatch via the unified Session.Dispatch path.
func TestRpcExt2CategorizedSortTable(t *testing.T) {
	dir := provisionedDir(t)
	seedRPCCatInbox(t, dir)
	ems := NewEMSMDB(nil)
	cxh := connectAt(t, ems, "alice@hermex.test", dir)

	logonRops, h1 := runRPCExec(t, ems, cxh, logonExecuteBuffer(), "logon")
	lid, lrv := ropHeader(t, ext.NewPull(logonRops, ext.FlagUTF16))
	wantEq(t, lid, uint8(0xFE), "logon op")
	wantEq(t, lrv, uint32(ecSuccess), "logon ec")

	openRops, h2 := runRPCExec(t, ems, cxh, openFolderExecuteBuffer(h1[0]), "openFolder")
	oid, orv := ropHeader(t, ext.NewPull(openRops, ext.FlagUTF16))
	wantEq(t, oid, uint8(0x02), "openFolder op")
	wantEq(t, orv, uint32(ecSuccess), "openFolder ec")

	catRops, catHandles := runRPCExec(t, ems, cxh, buildCategorizedSortExec(h2[1]), "catSort")
	if len(catHandles) < 2 {
		t.Fatalf("handles = %v, want table handle", catHandles)
	}
	cp := ext.NewPull(catRops, ext.FlagUTF16)
	idGCT, ecGCT := ropHeader(t, cp)
	wantEq(t, idGCT, uint8(0x05), "GetContentsTable op")
	wantEq(t, ecGCT, uint32(ecSuccess), "GetContentsTable ec")
	gctRows, gctErr := cp.Uint32()
	wantEq(t, expectScalarU32(t, gctRows, gctErr, "GetContentsTable RowCount"), uint32(2), "inbox row count")

	idSC, ecSC := ropHeader(t, cp)
	wantEq(t, idSC, uint8(0x12), "SetColumns op")
	wantEq(t, ecSC, uint32(ecSuccess), "SetColumns ec")
	scStat, scErr := cp.Uint8()
	wantEq(t, expectScalarU8(t, scStat, scErr, "SetColumns status"), uint8(0), "SetColumns status")

	idST, ecST := ropHeader(t, cp)
	wantEq(t, idST, uint8(0x13), "SortTable op")
	wantEq(t, ecST, uint32(ecSuccess), "SortTable ec")
	stStat, stErr := cp.Uint8()
	wantEq(t, expectScalarU8(t, stStat, stErr, "SortTable status"), uint8(0), "SortTable status")

	idQR, ecQR := ropHeader(t, cp)
	wantEq(t, idQR, uint8(0x15), "QueryRows op")
	wantEq(t, ecQR, uint32(ecSuccess), "QueryRows ec")
	seekPos, seekErr := cp.Uint8()
	wantEq(t, expectScalarU8(t, seekPos, seekErr, "QueryRows SeekPos"), uint8(2), "QueryRows END")
	rc, err := cp.Uint16()
	mustNoErr(t, err, "QueryRows RowCount")
	wantEq(t, rc, uint16(2), "collapsed category header count")
}
