package nspi

import (
	"bytes"
	"encoding/binary"
	"testing"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/ndr"
)

func buildGetTemplateInfoHTTP(flags, dispType uint32, dn string, hasDN bool, cp, lcid uint32) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(flags)
	p.Uint32(dispType)
	if hasDN {
		p.Uint8(1)
		p.Raw(append([]byte(dn), 0))
	} else {
		p.Uint8(0)
	}
	p.Uint32(cp)
	p.Uint32(lcid)
	p.Uint32(0) // AuxiliaryBufferSize
	return p.Bytes()
}

func readTRowString(t *testing.T, blob []byte, headerEnd, rowIdx int) string {
	t.Helper()
	row := blob[8+36*rowIdx:]
	strOff := int(binary.LittleEndian.Uint32(row[32:36]))
	if strOff < headerEnd || strOff >= len(blob) {
		t.Fatalf("row %d ulString=%d out of range [%d,%d)", rowIdx, strOff, headerEnd, len(blob))
	}
	nul := bytes.IndexByte(blob[strOff:], 0)
	if nul < 0 {
		t.Fatalf("row %d string not NUL-terminated", rowIdx)
	}
	return string(blob[strOff : strOff+nul])
}

func assertValidTRowSet(t *testing.T, blob []byte, minRows uint32, wantText string) {
	t.Helper()
	if len(blob) < 8 {
		t.Fatalf("TRowSet too short: %d", len(blob))
	}
	typ := binary.LittleEndian.Uint32(blob[0:4])
	cRows := binary.LittleEndian.Uint32(blob[4:8])
	headerEnd := 8 + 36*int(cRows)
	if typ != 1 || cRows < minRows || len(blob) <= headerEnd {
		t.Fatalf("TRowSet Type=%d cRows=%d len=%d", typ, cRows, len(blob))
	}
	foundText := false
	for i := range int(cRows) {
		if readTRowString(t, blob, headerEnd, i) == wantText {
			foundText = true
		}
	}
	if !foundText {
		t.Fatalf("TRowSet missing label %q", wantText)
	}
}

func mustDecodeGetTemplateInfoHTTP(t *testing.T, resp []byte) mapi.PropertyValues {
	t.Helper()
	p := ext.NewPull(resp, abkFlags)
	status, err := p.Uint32()
	code, err2 := p.Uint32()
	cp, err3 := p.Uint32()
	hasRow, err4 := p.Uint8()
	if err != nil || err2 != nil || err3 != nil || err4 != nil {
		t.Fatalf("GetTemplateInfo header decode failed: %v %v %v %v", err, err2, err3, err4)
	}
	if status != 0 || code != ecSuccess || cp != 1252 || hasRow == 0 {
		t.Fatalf("GetTemplateInfo header mismatch: status=%d code=%#x cp=%d hasRow=%d", status, code, cp, hasRow)
	}
	row, err := p.PropertyValuesLong()
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func TestGetTemplateInfoHTTPMailUserAndDistList(t *testing.T) {
	srv := testGAL("alice@hermex.test")
	resp := srv.GetTemplateInfo(buildGetTemplateInfoHTTP(tiTemplate|tiScript|tiEMT, dtMailuser, "", false, 1252, 1033))
	row := mustDecodeGetTemplateInfoHTTP(t, resp)

	tmpl, ok := row.Get(mapi.PrTemplateData)
	if !ok {
		t.Fatal("missing PrTemplateData")
	}
	assertValidTRowSet(t, tmpl.([]byte), 5, "&Display Name:")

	script, ok := row.Get(mapi.PrScriptData)
	if !ok || !bytes.Equal(script.([]byte), encodeHaltScript()) {
		t.Fatalf("unexpected PrScriptData: ok=%v", ok)
	}

	rpcReq := inHandle()
	rpcReq.Uint32(tiTemplate)
	rpcReq.Uint32(dtMailuser)
	rpcReq.UniquePtr(true)
	dn := "/o=hermEX/cn=Configuration/cn=Display-Templates/cn=DistList"
	// #nosec G115 -- short test string
	dnLen := uint32(len(dn) + 1)
	rpcReq.Uint32(dnLen)
	rpcReq.Uint32(0)
	rpcReq.Uint32(dnLen)
	rpcReq.Raw(append([]byte(dn), 0))
	rpcReq.Align(4)
	rpcReq.Uint32(1252)
	rpcReq.Uint32(1033)
	out, fault := srv.DispatchRPC(opNspiGetTemplateInfo, rpcReq.Bytes(), testCaller)
	if fault != 0 || tailResult(out) != ecSuccess {
		t.Fatalf("RPC GetTemplateInfo DistList = (fault=%#x, res=%#x)", fault, tailResult(out))
	}
}

func TestGetTemplateInfoCodePageAndDNValidation(t *testing.T) {
	srv := testGAL("alice@hermex.test")
	r1 := srv.getTemplateInfoCore(getTemplateInfoRequest{flags: tiTemplate, dispType: dtMailuser, codePage: cpWinUnicode})
	if r1.result != ecInvalidCodePage {
		t.Fatalf("CP_WINUNICODE = %#x, want ecInvalidCodePage", r1.result)
	}
	r2 := srv.getTemplateInfoCore(getTemplateInfoRequest{flags: tiTemplate, hasDN: true, dn: "/cn=UnknownTemplate", codePage: 1252})
	if r2.result != ecUnknownLcid {
		t.Fatalf("unknown DN = %#x, want ecUnknownLcid", r2.result)
	}
	if outBad, fault := srv.DispatchRPC(opNspiGetTemplateInfo, inHandle().Bytes(), testCaller); fault != ndr.FaultNdr || outBad != nil {
		t.Fatalf("truncated GetTemplateInfo = (out=%x, fault=%#x), want FaultNdr", outBad, fault)
	}
}
