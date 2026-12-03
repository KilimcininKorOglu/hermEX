package rpchttp

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/ndr"
	"hermex/internal/nspi"
)

// pushNspiStat writes the NSPI STAT block (9 NDR u32 fields, [MS-OXNSPI] 2.2.8).
// Only the code page and current record are meaningful for this driver; the rest
// start the cursor at the table beginning.
func pushNspiStat(p *ndr.Push, codePage, curRec uint32) {
	p.Uint32(0)        // sort_type (display name)
	p.Uint32(0)        // container_id
	p.Uint32(curRec)   // cur_rec
	p.Uint32(0)        // delta
	p.Uint32(0)        // num_pos
	p.Uint32(0)        // total_rec
	p.Uint32(codePage) // codepage
	p.Uint32(0)        // template_locale
	p.Uint32(0)        // sort_locale
}

// TestEndToEndNSPI drives the full RPC/HTTP vertical against the NSPI address-book
// interface: the RTS handshake, a DCE/RPC bind of the NSPI interface, then
// NspiBind and NspiQueryRows over the live transport, proving the transport, the
// dispatch engine, and the NSPI stub compose end-to-end against a seeded GAL,
// through the same Dispatcher.Register adapter internal/mapihttp wires in
// production.
//
// The byte layers are exercised here against this hand-rolled driver, which is
// NOT an independent oracle (it shares this codebase's framing); a real Outlook
// NSPI session is the only true close and is Outlook-PENDING in this environment.
func TestEndToEndNSPI(t *testing.T) {
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: "x", MailboxPath: "/mb/alice"},
		"bob@hermex.test":   {Password: "x", MailboxPath: "/mb/bob"},
	}
	nsp := nspi.NewServer(accs, mapi.GUID{Data1: 0xABCD1234})
	disp := NewDispatcher()
	disp.Register(nspi.RPCInterfaceUUID, nspi.RPCInterfaceVersion, func(sess *Session, opnum uint16, stub []byte) ([]byte, uint32) {
		user := ""
		if sess != nil {
			user = sess.User
		}
		return nsp.DispatchRPC(opnum, stub, user)
	})
	srv := httptest.NewServer(NewServer(Config{Auth: okAuth, Dispatch: disp.Dispatch}))
	defer srv.Close()
	url := srv.URL + "/rpc/rpcproxy.dll?testhost:6004"

	// RTS handshake: OUT channel opens (CONN/A3), IN channel joins (CONN/C2).
	outResp, err := http.DefaultClient.Do(mustReq(t, "RPC_OUT_DATA", url, bytes.NewReader(connA1())))
	mustNoErr(t, err, "OUT request")
	defer func() {
		if cerr := outResp.Body.Close(); cerr != nil {
			t.Errorf("close OUT body: %v", cerr)
		}
	}()
	wantEq(t, outResp.StatusCode, http.StatusOK, "OUT status")
	_, err = readPDU(outResp.Body) // CONN/A3
	mustNoErr(t, err, "read CONN/A3")

	pr, pw := io.Pipe()
	inDone := make(chan error, 1)
	go func() {
		resp, doErr := http.DefaultClient.Do(mustReq(t, "RPC_IN_DATA", url, pr))
		if resp != nil {
			if cerr := resp.Body.Close(); cerr != nil && doErr == nil {
				doErr = cerr
			}
		}
		inDone <- doErr
	}()
	mustWrite(t, pw, connB1(), "CONN/B1")
	_, err = readPDU(outResp.Body) // CONN/C2
	mustNoErr(t, err, "read CONN/C2")

	// Bind the NSPI interface (UUID f5cc5a18..., version 56).
	mustWrite(t, pw, buildBindPDU(0x30, nspi.RPCInterfaceUUID, nspi.RPCInterfaceVersion, 0), "the bind")
	wantPDUType(t, readReply(t, outResp.Body, "bind_ack"), ndr.PktBindAck, "bind reply")

	// NspiBind (opnum 0): flags + STAT + an [in,out] server-GUID pointer.
	bindStub := ndr.NewPush()
	bindStub.Uint32(0) // flags
	pushNspiStat(bindStub, 1252, 0)
	bindStub.Uint32(0x00020000) // server GUID referent (non-null)
	bindStub.Raw(make([]byte, 16))
	mustWrite(t, pw, buildRequestPDU(0x31, 0, 0, bindStub.Bytes(), ndr.PfcFirstFrag|ndr.PfcLastFrag), "NspiBind")
	bindResp := readReply(t, outResp.Body, "NspiBind response")
	wantPDUType(t, bindResp, ndr.PktResponse, "NspiBind reply")
	bp := ndr.NewPull(responseStub(t, bindResp))
	mustU32(t, bp, "server GUID referent")
	gotGUID, err := bp.GUID()
	mustNoErr(t, err, "read server GUID")
	wantEq(t, gotGUID, mapi.GUID{Data1: 0xABCD1234}, "server GUID")
	handle, err := pullCtxHandle(bp)
	mustNoErr(t, err, "pull the NspiBind handle")
	bindResult := mustU32(t, bp, "NspiBind result")
	wantEq(t, bindResult, uint32(ecSuccess), "NspiBind result")
	wantTrue(t, handle.GUID != (mapi.GUID{}), "the NspiBind reply carries a handle")

	// An unknown NSPI opnum (99) must fault without disturbing the live session.
	mustWrite(t, pw, buildRequestPDU(0x32, 0, 99, nil, ndr.PfcFirstFrag|ndr.PfcLastFrag), "unknown NSPI opnum")
	wantPDUType(t, readReply(t, outResp.Body, "unknown NSPI opnum response"), ndr.PktFault, "unknown NSPI opnum reply")

	// NspiQueryRows (opnum 3) with the live bound handle still succeeds.
	mustWrite(t, pw, buildRequestPDU(0x33, 0, 3, buildNspiQueryRowsStub(handle), ndr.PfcFirstFrag|ndr.PfcLastFrag), "NspiQueryRows")
	qrResp := readReply(t, outResp.Body, "NspiQueryRows response")
	wantPDUType(t, qrResp, ndr.PktResponse, "NspiQueryRows reply")
	qstub := responseStub(t, qrResp)
	wantEq(t, binary.LittleEndian.Uint32(qstub[len(qstub)-4:]), uint32(ecSuccess), "NspiQueryRows result")

	mustNoErr(t, pw.Close(), "close IN pipe")
	if err := <-inDone; err != nil {
		t.Errorf("RPC_IN_DATA request: %v", err)
	}
}

// buildNspiQueryRowsStub builds an NspiQueryRows (opnum 3) request stub for handle.
func buildNspiQueryRowsStub(handle ContextHandle) []byte {
	qrStub := ndr.NewPush()
	pushCtxHandle(qrStub, handle)
	qrStub.Uint32(0) // flags
	pushNspiStat(qrStub, 1252, 0)
	qrStub.Uint32(0)  // inline MID count
	qrStub.Uint32(0)  // null MID referent
	qrStub.Uint32(10) // requested rows
	qrStub.Uint32(0)  // null column referent
	return qrStub.Bytes()
}

type rpcDelegatingAccounts struct {
	directory.StaticAccounts
	delegates    map[string][]string
	sendOnBehalf map[string][]string
}

func (r rpcDelegatingAccounts) Delegates(userAddr string) ([]string, error) {
	return r.delegates[strings.ToLower(userAddr)], nil
}

func (r rpcDelegatingAccounts) UpdatePublicDelegates(userAddr string, update func([]string) []string) error {
	key := strings.ToLower(userAddr)
	r.delegates[key] = update(slices.Clone(r.delegates[key]))
	r.sendOnBehalf[key] = update(slices.Clone(r.sendOnBehalf[key]))
	return nil
}

func buildNspiModLinkAttStub(handle ContextHandle, flags, proptag, mid uint32, entryIDs [][]byte) []byte {
	p := ndr.NewPush()
	pushCtxHandle(p, handle)
	p.Uint32(flags)
	p.Uint32(proptag)
	p.Uint32(mid)
	cValues := uint32(len(entryIDs))
	p.Uint32(cValues)
	p.UniquePtr(true)
	p.Uint32(cValues)
	for _, eid := range entryIDs {
		p.Uint32(uint32(len(eid)))
		p.UniquePtr(true)
	}
	for _, eid := range entryIDs {
		p.Uint32(uint32(len(eid)))
		p.Raw(eid)
	}
	return p.Bytes()
}

// TestEndToEndNSPIModLinkAtt exercises NspiBind followed by NspiModLinkAtt
// (add delegate, deny foreign edit, fDelete removal) over live RPC/HTTP.
func TestEndToEndNSPIModLinkAtt(t *testing.T) {
	accs := rpcDelegatingAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "x", MailboxPath: "/mb/alice"},
			"bob@hermex.test":   {Password: "x", MailboxPath: "/mb/bob"},
		},
		delegates:    map[string][]string{},
		sendOnBehalf: map[string][]string{},
	}
	outBody, pw, inDone, handle := openBoundNSPISession(t, accs)

	bobEID := nspi.MailUserEntryID("bob@hermex.test")
	wantEq(t, rpcModLinkCall(t, pw, outBody, 0x32, buildNspiModLinkAttStub(handle, 0, uint32(mapi.PrEmsAbPublicDelegates), 0x10, [][]byte{bobEID})), uint32(ecSuccess), "ModLinkAtt add result")
	if !slices.Equal(accs.delegates["alice@hermex.test"], []string{"bob@hermex.test"}) || !slices.Equal(accs.sendOnBehalf["alice@hermex.test"], []string{"bob@hermex.test"}) {
		t.Errorf("after add: del=%v sob=%v", accs.delegates["alice@hermex.test"], accs.sendOnBehalf["alice@hermex.test"])
	}

	denyStub := buildNspiModLinkAttStub(handle, 0, uint32(mapi.PrEmsAbPublicDelegates), 0x11, [][]byte{nspi.MailUserEntryID("alice@hermex.test")})
	wantEq(t, rpcModLinkCall(t, pw, outBody, 0x33, denyStub), uint32(0x80070005), "foreign edit denied")
	wantEq(t, len(accs.delegates["bob@hermex.test"]), 0, "bob delegates untouched after denial")
	wantEq(t, len(accs.sendOnBehalf["bob@hermex.test"]), 0, "bob sendOnBehalf untouched after denial")

	delStub := buildNspiModLinkAttStub(handle, 1, uint32(mapi.PrEmsAbPublicDelegates), 0x10, [][]byte{bobEID})
	wantEq(t, rpcModLinkCall(t, pw, outBody, 0x34, delStub), uint32(ecSuccess), "ModLinkAtt delete result")
	wantEq(t, len(accs.delegates["alice@hermex.test"]), 0, "delegates empty after delete")
	wantEq(t, len(accs.sendOnBehalf["alice@hermex.test"]), 0, "sendOnBehalf empty after delete")

	mustNoErr(t, pw.Close(), "close IN pipe")
	mustNoErr(t, <-inDone, "RPC_IN_DATA request")
}

func openBoundNSPISession(t *testing.T, gal directory.GAL) (io.Reader, *io.PipeWriter, chan error, ContextHandle) {
	t.Helper()
	nsp := nspi.NewServer(gal, mapi.GUID{Data1: 0xABCD1234})
	disp := NewDispatcher()
	disp.Register(nspi.RPCInterfaceUUID, nspi.RPCInterfaceVersion, func(sess *Session, opnum uint16, stub []byte) ([]byte, uint32) {
		user := ""
		if sess != nil {
			user = sess.User
		}
		return nsp.DispatchRPC(opnum, stub, user)
	})
	srv := httptest.NewServer(NewServer(Config{Auth: okAuth, Dispatch: disp.Dispatch}))
	t.Cleanup(srv.Close)
	url := srv.URL + "/rpc/rpcproxy.dll?testhost:6004"

	outResp, err := http.DefaultClient.Do(mustReq(t, "RPC_OUT_DATA", url, bytes.NewReader(connA1())))
	mustNoErr(t, err, "OUT request")
	t.Cleanup(func() {
		if cerr := outResp.Body.Close(); cerr != nil {
			t.Errorf("close OUT body: %v", cerr)
		}
	})
	if pduA3, err := readPDU(outResp.Body); err != nil || len(pduA3) < 16 {
		t.Fatalf("read CONN/A3 (len=%d): %v", len(pduA3), err)
	}

	pr, pw := io.Pipe()
	inDone := make(chan error, 1)
	go func() {
		resp, doErr := http.DefaultClient.Do(mustReq(t, "RPC_IN_DATA", url, pr))
		if resp != nil {
			if cerr := resp.Body.Close(); cerr != nil && doErr == nil {
				doErr = cerr
			}
		}
		inDone <- doErr
	}()
	mustWrite(t, pw, connB1(), "CONN/B1")
	if pduC2, err := readPDU(outResp.Body); err != nil || len(pduC2) < 16 {
		t.Fatalf("read CONN/C2 (len=%d): %v", len(pduC2), err)
	}

	mustWrite(t, pw, buildBindPDU(0x30, nspi.RPCInterfaceUUID, nspi.RPCInterfaceVersion, 0), "bind")
	wantPDUType(t, readReply(t, outResp.Body, "bind ack"), ndr.PktBindAck, "bind reply")

	bindStub := ndr.NewPush()
	bindStub.Uint32(0)
	pushNspiStat(bindStub, 1252, 0)
	bindStub.UniquePtr(false)
	mustWrite(t, pw, buildRequestPDU(0x31, 0, 0, bindStub.Bytes(), ndr.PfcFirstFrag|ndr.PfcLastFrag), "NspiBind")
	bp := ndr.NewPull(responseStub(t, readReply(t, outResp.Body, "NspiBind")))
	mustU32(t, bp, "serverGUID ref")
	handle, err := pullCtxHandle(bp)
	mustNoErr(t, err, "pull handle")
	wantEq(t, mustU32(t, bp, "NspiBind res"), uint32(ecSuccess), "NspiBind result")
	return outResp.Body, pw, inDone, handle
}

func rpcModLinkCall(t *testing.T, pw io.Writer, outBody io.Reader, callID uint32, stub []byte) uint32 {
	t.Helper()
	mustWrite(t, pw, buildRequestPDU(callID, 0, 14, stub, ndr.PfcFirstFrag|ndr.PfcLastFrag), "ModLinkAtt call")
	out := responseStub(t, readReply(t, outBody, "ModLinkAtt reply"))
	return binary.LittleEndian.Uint32(out)
}
