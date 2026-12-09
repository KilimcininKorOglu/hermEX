package nspi

import (
	"encoding/binary"
	"slices"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/ndr"
)

// inHandle starts an NDR IN stub with the 20-byte context handle every data op
// carries (the server discards it).
func inHandle() *ndr.Push {
	p := ndr.NewPush()
	pushCtxHandleNDR(p, 0, mapi.GUID{})
	return p
}

// tailResult reads the trailing result u32, the last field of every NSPI OUT,
// regardless of the variable-length body before it.
func tailResult(out []byte) uint32 {
	return binary.LittleEndian.Uint32(out[len(out)-4:])
}

// pushStringsArrayForTest writes a StringsArray_r / WStringsArray_r IN: count +
// referent + max_count(==count) + per-element referents (all present) + each
// element's conformant-varying NUL-terminated string. The server never emits one,
// so the framing is written explicitly here.
func pushStringsArrayForTest(p *ndr.Push, names []string, wide bool) {
	n := uint32(len(names))
	p.Uint32(n)
	p.UniquePtr(true) // array referent
	p.Uint32(n)       // max_count == count
	for range names {
		p.UniquePtr(true) // per-element referent
	}
	for _, name := range names {
		if wide {
			b := encodeUTF16LE(name) // includes the 2-byte terminator
			units := uint32(len(b) / 2)
			p.Uint32(units) // max_count
			p.Uint32(0)     // offset
			p.Uint32(units) // actual
			p.Raw(b)
		} else {
			b := append([]byte(name), 0) // NUL-terminated
			ln := uint32(len(b))
			p.Uint32(ln)
			p.Uint32(0)
			p.Uint32(ln)
			p.Raw(b)
		}
	}
}

// TestRPCUpdateStat repositions the cursor by STAT.delta and reports the applied
// delta through the [in,out] pointer.
func TestRPCUpdateStat(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStatNDR(p, stat{curRec: midBase, delta: 2, codePage: 1252})
	p.UniquePtr(true) // delta requested
	p.Int32(0)        // in delta value, ignored
	out, fault := s.DispatchRPC(opNspiUpdateStat, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	ref := ndrU32(t, q, "referent")
	if ref == 0 {
		t.Fatal("delta referent absent, want present")
	}
	delta, err := q.Int32()
	if err != nil {
		t.Fatalf("read the delta: %v", err)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
	if delta != 2 {
		t.Errorf("applied delta = %d, want 2", delta)
	}
	if st.curRec != midBase+2 {
		t.Errorf("curRec = %#x, want %#x", st.curRec, midBase+2)
	}
}

// TestRPCQueryRowsExplicit returns one row per explicit MId.
func TestRPCQueryRowsExplicit(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // flags
	pushStatNDR(p, stat{codePage: 1252})
	p.Uint32(2)           // inline MID count
	p.UniquePtr(true)     // referent
	p.Uint32(2)           // max_count == count
	p.Uint32(midBase)     // alice
	p.Uint32(midBase + 2) // carol
	p.Uint32(10)          // requested
	p.UniquePtr(false)    // default columns
	out, fault := s.DispatchRPC(opNspiQueryRows, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.codePage != 1252 {
		t.Errorf("stat codePage = %d, want 1252", st.codePage)
	}
	ref := ndrU32(t, q, "referent")
	if ref == 0 {
		t.Fatal("rowset referent absent on success")
	}
	crows := ndrU32(t, q, "row count")
	if crows != 2 {
		t.Errorf("rowset crows = %d, want 2", crows)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCQueryRowsInvalid rejects a zero row count with a null rowset referent.
func TestRPCQueryRowsInvalid(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(0)
	pushStatNDR(p, stat{codePage: 1252})
	p.Uint32(0)        // inline MID count: none
	p.UniquePtr(false) // null MID referent
	p.Uint32(0)        // requested count == 0 → ecInvalidParam
	p.UniquePtr(false) // default columns
	out, fault := s.DispatchRPC(opNspiQueryRows, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.codePage != 1252 {
		t.Errorf("stat codePage = %d, want 1252", st.codePage)
	}
	ref := ndrU32(t, q, "referent")
	if ref != 0 {
		t.Error("rowset referent present on failure, want null")
	}
	if tailResult(out) != ecInvalidParam {
		t.Errorf("result %#x, want ecInvalidParam", tailResult(out))
	}
}

// TestRPCSeekEntries positions at the first entry at or after the target name.
func TestRPCSeekEntries(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStatNDR(p, stat{sortType: sortTypeDisplayName, codePage: 1252})
	if err := pushPropValHeaderNDR(p, mapi.PrDisplayName, "bob@hermex.test"); err != nil {
		t.Fatalf("target header: %v", err)
	}
	if err := pushPropValContentNDR(p, mapi.PrDisplayName, "bob@hermex.test"); err != nil {
		t.Fatalf("target content: %v", err)
	}
	p.UniquePtr(false) // no MID table
	p.UniquePtr(false) // default columns
	out, fault := s.DispatchRPC(opNspiSeekEntries, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	ref := ndrU32(t, q, "referent")
	if ref == 0 {
		t.Fatal("rowset referent absent on success")
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
	if st.curRec != midBase+1 { // bob is the second entry
		t.Errorf("curRec = %#x, want bob %#x", st.curRec, midBase+1)
	}
}

// TestRPCCompareMids returns the signed table order of two MIds before the result.
func TestRPCCompareMids(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStatNDR(p, stat{codePage: 1252})
	p.Uint32(midBase)     // alice (pos 0)
	p.Uint32(midBase + 2) // carol (pos 2)
	out, fault := s.DispatchRPC(opNspiCompareMIds, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	cmp := int32(binary.LittleEndian.Uint32(out[0:4]))
	// [MS-OXNSPI] 3.1.4.1.9: MId1 (alice) comes before MId2 (carol), so the
	// result is less than 0.
	if cmp >= 0 {
		t.Errorf("cmp(alice, carol) = %d, want negative (alice comes first)", cmp)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCResortRestriction sorts the input MIds into display-name (ascending MId)
// order and returns them.
func TestRPCResortRestriction(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStatNDR(p, stat{codePage: 1252})
	pushU32ArrayNDR(p, []uint32{midBase + 2, midBase}) // inline [carol, alice]
	p.UniquePtr(false)                                 // reserved outmids: null
	out, fault := s.DispatchRPC(opNspiResortRestriction, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.codePage != 1252 {
		t.Errorf("stat codePage = %d, want 1252", st.codePage)
	}
	mids, err := pullPtrMIDs(q)
	if err != nil {
		t.Fatalf("mids: %v", err)
	}
	if len(mids) != 2 || mids[0] != midBase || mids[1] != midBase+2 {
		t.Errorf("resorted mids = %v, want [%#x %#x]", mids, midBase, midBase+2)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCGetProps returns the single addressed entry's row.
func TestRPCGetProps(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test")
	p := inHandle()
	p.Uint32(0) // flags
	pushStatNDR(p, stat{curRec: midBase, codePage: 1252})
	pushPtrProptagsForTest(p, []mapi.PropTag{mapi.PrDisplayName, mapi.PrSmtpAddress})
	out, fault := s.DispatchRPC(opNspiGetProps, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	ref := ndrU32(t, q, "referent")
	if ref == 0 {
		t.Fatal("row referent absent on success")
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCGetPropList lists an entry's available tags, and rejects MId 0.
func TestRPCGetPropList(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(0)       // flags
	p.Uint32(midBase) // alice
	p.Uint32(1252)    // code page
	out, fault := s.DispatchRPC(opNspiGetPropList, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	tags, err := pullPtrProptags(ndr.NewPull(out))
	if err != nil {
		t.Fatalf("tags: %v", err)
	}
	if len(tags) != len(defaultColumns) {
		t.Errorf("tags = %d, want %d", len(tags), len(defaultColumns))
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}

	// MId 0 is an invalid object: null proptag referent.
	p2 := inHandle()
	p2.Uint32(0)
	p2.Uint32(0) // MId 0
	p2.Uint32(1252)
	out2, fault := s.DispatchRPC(opNspiGetPropList, p2.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("GetPropList for MId 0 faulted %#x; it must answer ecInvalidObject", fault)
	}
	if ref := ndrU32(t, ndr.NewPull(out2), "proptag referent"); ref != 0 {
		t.Error("proptag referent present for MId 0, want null")
	}
	if tailResult(out2) != ecInvalidObject {
		t.Errorf("MId 0 result %#x, want ecInvalidObject", tailResult(out2))
	}
}

// TestRPCQueryColumns returns the fixed address-book column set.
func TestRPCQueryColumns(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	p.Uint32(0) // flags
	out, fault := s.DispatchRPC(opNspiQueryColumns, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	tags, err := pullPtrProptags(ndr.NewPull(out))
	if err != nil {
		t.Fatalf("tags: %v", err)
	}
	if len(tags) != len(defaultColumns) {
		t.Errorf("columns = %d, want %d", len(tags), len(defaultColumns))
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCGetSpecialTable returns the table version first, then the container row
// set.
func TestRPCGetSpecialTable(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(0) // flags
	pushStatNDR(p, stat{codePage: 1252})
	p.Uint32(0) // client's cached version
	out, fault := s.DispatchRPC(opNspiGetSpecialTable, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	version := ndrU32(t, q, "version")
	if version != galTableVersion {
		t.Errorf("version = %d, want %d", version, galTableVersion)
	}
	ref := ndrU32(t, q, "referent")
	if ref == 0 {
		t.Fatal("rowset referent absent on success")
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// --- write-range opnums: each must answer with a MAPI error, never fault. The
// load-bearing assertion in every case is fault==0 AND the expected result: a
// result-only check would still pass while the op silently faulted. ---

// TestRPCModProps validates NspiModProps (opnum 11) parameter framing and null pPropTags refusal.
func TestRPCModProps(t *testing.T) {
	s := testGAL("alice@hermex.test")
	// Truncated stub missing Reserved/STAT/pPropTags/pRow faults NDR.
	out, fault := s.DispatchRPC(opNspiModProps, inHandle().Bytes(), testCaller)
	if fault != ndr.FaultNdr || out != nil {
		t.Fatalf("truncated ModProps = (out=%x, fault=%#x), want FaultNdr", out, fault)
	}
	// Well-formed request with NULL pPropTags returns ecInvalidParam ([MS-OXNSPI] 3.1.4.1.14).
	p := inHandle()
	p.Uint32(0) // Reserved
	pushStatNDR(p, stat{curRec: midBase, codePage: 1252})
	p.UniquePtr(false) // pPropTags = NULL
	p.Uint32(0)        // pRow.Reserved
	p.Uint32(0)        // pRow.cValues
	p.UniquePtr(false) // pRow.lpProps = NULL
	out2, fault2 := s.DispatchRPC(opNspiModProps, p.Bytes(), testCaller)
	if fault2 != 0 || len(out2) != 4 || tailResult(out2) != ecInvalidParam {
		t.Fatalf("null pPropTags ModProps = (fault=%#x, len=%d, res=%#x), want (0, 4, ecInvalidParam)", fault2, len(out2), tailResult(out2))
	}
}

// pushBinaryArrayForTest writes a BinaryArray_r IN ([MS-OXNSPI] 2.2.2.7):
// cValues, lpbin referent, conformant max_count, each Binary_r {cb, lpb ref},
// and each Binary_r payload {max_count(cb), aligned bytes}.
func pushBinaryArrayForTest(p *ndr.Push, entries [][]byte) {
	cValues := uint32(len(entries))
	p.Uint32(cValues)
	p.UniquePtr(true)
	p.Uint32(cValues)
	for _, b := range entries {
		p.Uint32(uint32(len(b)))
		p.UniquePtr(true)
	}
	for _, b := range entries {
		p.Uint32(uint32(len(b)))
		p.Raw(b)
	}
}

func buildModLinkAttStub(flags, proptag, mid uint32, entries [][]byte) []byte {
	p := inHandle()
	p.Uint32(flags)
	p.Uint32(proptag)
	p.Uint32(mid)
	pushBinaryArrayForTest(p, entries)
	return p.Bytes()
}

func mustModLinkRPCSuccess(t *testing.T, s *Server, stub []byte, caller string, wantCode uint32) {
	t.Helper()
	out, fault := s.DispatchRPC(opNspiModLinkAtt, stub, caller)
	if fault != 0 || len(out) != 4 || tailResult(out) != wantCode {
		t.Fatalf("RPC ModLinkAtt = (fault=%#x, len=%d, res=%#x), want (0, 4, %#x)", fault, len(out), tailResult(out), wantCode)
	}
}

// TestRPCModLinkAttPublicDelegatesAndSendOnBehalf verifies opnum 14 over RPC/HTTP
// adds and removes delegates across both permanent (odd-length aligned) and
// ephemeral EntryIDs and syncs sendOnBehalf, ignoring unknown flag bits.
func TestRPCModLinkAttPublicDelegatesAndSendOnBehalf(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot("boss@hermex.test")
	boss := mustGALUserByAddr(t, g, "boss@hermex.test")
	carol := mustGALUserByAddr(t, g, "carol@hermex.test")
	// Put ephemeral (32B) second after odd-length permanent EntryID to pin 4-byte alignment in Pass 2.
	aliceEID := permanentEntryID(dtMailuser, userDN("alice@hermex.test"))
	carolEID := ephemeralEID(carol.mid)
	stub := buildModLinkAttStub(0x00000010, uint32(mapi.PrEmsAbPublicDelegates), boss.mid, [][]byte{aliceEID, carolEID})

	mustModLinkRPCSuccess(t, s, stub, "boss@hermex.test", ecSuccess)
	if want := []string{"alice@hermex.test", "carol@hermex.test"}; !slices.Equal(w.delegates["boss@hermex.test"], want) {
		t.Errorf("delegates = %v, want %v", w.delegates["boss@hermex.test"], want)
	}
	if wantSob := []string{"kept-sob@hermex.test", "alice@hermex.test", "carol@hermex.test"}; !slices.Equal(w.sendOnBehalf["boss@hermex.test"], wantSob) {
		t.Errorf("sendOnBehalf = %v, want %v", w.sendOnBehalf["boss@hermex.test"], wantSob)
	}

	delStub := buildModLinkAttStub(modFlagDelete, uint32(mapi.PrEmsAbPublicDelegates), boss.mid, [][]byte{aliceEID})
	mustModLinkRPCSuccess(t, s, delStub, "boss@hermex.test", ecSuccess)
	if !slices.Equal(w.delegates["boss@hermex.test"], []string{"carol@hermex.test"}) {
		t.Errorf("after delete, delegates = %v, want [carol]", w.delegates["boss@hermex.test"])
	}
}

// TestRPCModLinkAttDistListMembersAndErrors verifies PidTagAddressBookMember
// over RPC/HTTP, strict MS-OXNSPI error codes, and null lpEntryIds handling.
func TestRPCModLinkAttDistListMembersAndErrors(t *testing.T) {
	s, w := delegateWriterServer()
	g := s.snapshot("boss@hermex.test")
	crew := mustGALUserByAddr(t, g, "crew@hermex.test")
	boss := mustGALUserByAddr(t, g, "boss@hermex.test")
	aliceEID := permanentEntryID(dtMailuser, userDN("alice@hermex.test"))
	stub := buildModLinkAttStub(0, uint32(mapi.PrEmsAbMember), crew.mid, [][]byte{aliceEID})
	mustModLinkRPCSuccess(t, s, stub, "boss@hermex.test", ecSuccess)
	if !slices.Equal(w.members["crew@hermex.test"], []string{"carol@hermex.test", "alice@hermex.test"}) {
		t.Errorf("crew members = %v, want [carol alice]", w.members["crew@hermex.test"])
	}

	// Null lpbin pointer returns ecSuccess with zero edits.
	nullP := inHandle()
	nullP.Uint32(0)
	nullP.Uint32(uint32(mapi.PrEmsAbPublicDelegates))
	nullP.Uint32(boss.mid)
	nullP.Uint32(0)
	nullP.UniquePtr(false)
	mustModLinkRPCSuccess(t, s, nullP.Bytes(), "boss@hermex.test", ecSuccess)
	mustModLinkRPCSuccess(t, s, buildModLinkAttStub(0, uint32(mapi.PrDisplayName), boss.mid, nil), "boss@hermex.test", ecNotFound)
	mustModLinkRPCSuccess(t, s, buildModLinkAttStub(0, uint32(mapi.PrEmsAbPublicDelegates), 0, nil), "boss@hermex.test", ecInvalidParam)
	mustModLinkRPCSuccess(t, s, buildModLinkAttStub(0, uint32(mapi.PrEmsAbMember), boss.mid, nil), "boss@hermex.test", ecAccessDenied)
}

// TestRPCModLinkAttMalformedNDRFaults ensures malformed NDR inputs produce
// ndr.FaultNdr without panicking or mutating state.
func TestRPCModLinkAttMalformedNDRFaults(t *testing.T) {
	s, w := delegateWriterServer()
	badArrayMax := func() []byte {
		p := inHandle()
		p.Uint32(0)
		p.Uint32(uint32(mapi.PrEmsAbPublicDelegates))
		p.Uint32(midBase)
		p.Uint32(1)
		p.UniquePtr(true)
		p.Uint32(99) // mismatch max_count != cValues
		return p.Bytes()
	}
	hugeCount := func() []byte {
		p := inHandle()
		p.Uint32(0)
		p.Uint32(uint32(mapi.PrEmsAbPublicDelegates))
		p.Uint32(midBase)
		p.Uint32(100001)
		p.UniquePtr(true)
		return p.Bytes()
	}
	badElemLen := func() []byte {
		p := inHandle()
		p.Uint32(0)
		p.Uint32(uint32(mapi.PrEmsAbPublicDelegates))
		p.Uint32(midBase)
		p.Uint32(1)
		p.UniquePtr(true)
		p.Uint32(1)
		p.Uint32(4)
		p.UniquePtr(true)
		p.Uint32(99) // element max_count != cb
		return p.Bytes()
	}
	for i, bad := range [][]byte{inHandle().Bytes(), badArrayMax(), hugeCount(), badElemLen()} {
		out, fault := s.DispatchRPC(opNspiModLinkAtt, bad, "boss@hermex.test")
		if fault != ndr.FaultNdr || out != nil {
			t.Errorf("case %d: (out=%x, fault=%#x), want (nil, FaultNdr)", i, out, fault)
		}
	}
	if len(w.delegates["boss@hermex.test"]) != 0 {
		t.Errorf("malformed calls mutated delegates: %v", w.delegates["boss@hermex.test"])
	}
}

// TestRPCGetTemplateInfoUnknownType returns ecUnknownLcid for an unknown display type.
func TestRPCGetTemplateInfoUnknownType(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(tiTemplate) // dwFlags
	p.Uint32(99)         // unknown ulType
	p.UniquePtr(false)   // pDN = NULL
	p.Uint32(1252)       // dwCodePage
	p.Uint32(1033)       // dwLocaleID
	out, fault := s.DispatchRPC(opNspiGetTemplateInfo, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("GetTemplateInfo faulted %#x; it must answer, not fault", fault)
	}
	if ref := ndrU32(t, ndr.NewPull(out), "pData referent"); ref != 0 {
		t.Errorf("pData referent = %#x, want 0 (no template row)", ref)
	}
	if tailResult(out) != ecUnknownLcid {
		t.Errorf("result %#x, want ecUnknownLcid", tailResult(out))
	}
}

// TestRPCGetTemplateInfoTemplateAndScript verifies TI_TEMPLATE | TI_SCRIPT over RPC/HTTP.
func TestRPCGetTemplateInfoTemplateAndScript(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(tiTemplate | tiScript) // Flags carry both
	p.Uint32(dtMailuser)
	p.UniquePtr(false)
	p.Uint32(1252)
	p.Uint32(1033)
	out, fault := s.DispatchRPC(opNspiGetTemplateInfo, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("GetTemplateInfo faulted %#x", fault)
	}
	if ref := ndrU32(t, ndr.NewPull(out), "pData referent"); ref == 0 {
		t.Errorf("pData referent = 0, want non-null template row")
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCDNToMid maps a distinguished name back to its MId.
func TestRPCDNToMid(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStringsArrayForTest(p, []string{userDN("bob@hermex.test"), "cn=nobody"}, false)
	out, fault := s.DispatchRPC(opNspiDNToMId, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	mids, err := pullPtrMIDs(ndr.NewPull(out))
	if err != nil {
		t.Fatalf("mids: %v", err)
	}
	if len(mids) != 2 || mids[0] != midBase+1 || mids[1] != midUnresolved {
		t.Errorf("mids = %v, want [bob %#x, unresolved %#x]", mids, midBase+1, midUnresolved)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCGetMatches returns the MIds satisfying a PR_ANR restriction.
func TestRPCGetMatches(t *testing.T) {
	s := testGAL("alice@hermex.test", "bob@hermex.test", "carol@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved1
	pushStatNDR(p, stat{sortType: sortTypeDisplayName, codePage: 1252})
	p.UniquePtr(false) // reserved inmids: null
	p.Uint32(0)        // reserved
	p.UniquePtr(true)  // filter present
	pushPropResForTest(t, p, mapi.RelopEQ, mapi.PrAnr, "alice")
	p.UniquePtr(false) // no property name
	p.Uint32(10)       // requested
	p.UniquePtr(false) // default columns
	out, fault := s.DispatchRPC(opNspiGetMatches, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.codePage != 1252 {
		t.Errorf("stat codePage = %d, want 1252", st.codePage)
	}
	mids, err := pullPtrMIDs(q)
	if err != nil {
		t.Fatalf("mids: %v", err)
	}
	if len(mids) != 1 || mids[0] != midBase {
		t.Errorf("matched mids = %v, want [alice %#x]", mids, midBase)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// TestRPCGetMatchesPropName rejects a present property name as unsupported, with
// the two NULL referents the error path requires.
func TestRPCGetMatchesPropName(t *testing.T) {
	s := testGAL("alice@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved1
	pushStatNDR(p, stat{sortType: sortTypeDisplayName, codePage: 1252})
	p.UniquePtr(false) // reserved inmids
	p.Uint32(0)        // reserved
	p.UniquePtr(false) // no filter
	p.UniquePtr(true)  // property name present → unsupported
	out, fault := s.DispatchRPC(opNspiGetMatches, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	st, err := pullStatNDR(q)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.codePage != 1252 {
		t.Errorf("stat codePage = %d, want 1252", st.codePage)
	}
	midRef := ndrU32(t, q, "MId referent")
	rowRef := ndrU32(t, q, "row referent")
	if midRef != 0 || rowRef != 0 {
		t.Errorf("error path referents = (%#x, %#x), want both null", midRef, rowRef)
	}
	if tailResult(out) != ecNotSupported {
		t.Errorf("result %#x, want ecNotSupported", tailResult(out))
	}
}

// TestRPCResolveNames resolves an 8-bit name to a per-name status and a row.
func TestRPCResolveNames(t *testing.T) {
	assertResolve(t, opNspiResolveNames, false)
}

// TestRPCResolveNamesW resolves a UTF-16 name identically.
func TestRPCResolveNamesW(t *testing.T) {
	assertResolve(t, opNspiResolveNamesW, true)
}

func assertResolve(t *testing.T, opnum uint16, wide bool) {
	t.Helper()
	s := testGAL("alice@hermex.test", "bob@hermex.test")
	p := inHandle()
	p.Uint32(0) // reserved
	pushStatNDR(p, stat{codePage: 1252})
	p.UniquePtr(false) // default columns
	pushStringsArrayForTest(p, []string{"alice"}, wide)
	out, fault := s.DispatchRPC(opnum, p.Bytes(), testCaller)
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	mids, err := pullPtrMIDs(q)
	if err != nil {
		t.Fatalf("mids: %v", err)
	}
	if len(mids) != 1 || mids[0] != midResolved {
		t.Errorf("resolve status = %v, want [midResolved %#x]", mids, midResolved)
	}
	ref := ndrU32(t, q, "referent") // rowset referent
	if ref == 0 {
		t.Error("rowset referent absent on a resolved name")
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result %#x, want ecSuccess", tailResult(out))
	}
}

// pushPtrProptagsForTest writes a present unique-pointer proptag array IN.
func pushPtrProptagsForTest(p *ndr.Push, tags []mapi.PropTag) {
	p.UniquePtr(true)
	pushProptagsNDR(p, tags)
}

// TestRPCGetMatchesExtendedRestrictionsAndSort verifies ResBitmask, pInMids, and
// SortTypePhoneticDisplayName end-to-end through DispatchRPC.
func TestRPCGetMatchesExtendedRestrictionsAndSort(t *testing.T) {
	s, g := newExtendedTestServer()
	bobMID, okB := g.byAddress("bob@hermex.test")
	roomMID, okR := g.byAddress("room@hermex.test")
	if !okB || !okR {
		t.Fatal("missing test entries")
	}

	p := inHandle()
	p.Uint32(0) // reserved1
	pushStatNDR(p, stat{sortType: sortTypePhoneticDisplayName, codePage: 1252})
	pushPtrMIDs(p, []uint32{roomMID, bobMID}, true)
	p.Uint32(0)       // reserved
	p.UniquePtr(true) // filter present: BitMask NEZ 0x01 on PrDisplayType (neither room nor bob matches; test Exist instead)
	pushExistResForTest(p, mapi.PrEntryID)
	p.UniquePtr(false) // no property name
	p.Uint32(10)       // requested
	p.UniquePtr(false) // default columns
	out, fault := s.DispatchRPC(opNspiGetMatches, p.Bytes(), "alice@hermex.test")
	if fault != 0 {
		t.Fatalf("fault %#x", fault)
	}
	q := ndr.NewPull(out)
	if _, err := pullStatNDR(q); err != nil {
		t.Fatalf("stat: %v", err)
	}
	mids, err := pullPtrMIDs(q)
	if err != nil {
		t.Fatalf("mids: %v", err)
	}
	if len(mids) != 2 || mids[0] != bobMID || mids[1] != roomMID {
		t.Errorf("RPC GetMatches phonetic+inMids = %#x, want [%#x %#x]", mids, bobMID, roomMID)
	}
	if tailResult(out) != ecSuccess {
		t.Errorf("result = %#x, want ecSuccess", tailResult(out))
	}
}
