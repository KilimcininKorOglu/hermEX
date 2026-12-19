package rpchttp

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- NTLMv2 test client computes [MS-NLMP] HMAC-MD5
	"crypto/rc4" // #nosec G402 -- NTLMv2 test client uses RC4 per [MS-NLMP]
	"encoding/asn1"
	"encoding/binary"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/ndr"
	"hermex/internal/ntlm"
)

type testNTLMClient struct {
	flags uint32
	cSign [16]byte
	sSign [16]byte
	cSeal *rc4.Cipher
	sSeal *rc4.Cipher
	cSeq  uint32
	sSeq  uint32
}

func testNTLMType1(flags uint32) []byte {
	b := []byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, make([]byte, 16)...)
	return append(b, 6, 1, 0xB1, 0x1D, 0, 0, 0, 0x0F)
}

func testHMACMD5(key []byte, parts ...[]byte) [16]byte {
	mac := hmac.New(md5.New, key)
	for i := range parts {
		if _, err := mac.Write(parts[i]); err != nil {
			panic(err)
		}
	}
	var out [16]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func testRC4(t *testing.T, key []byte) *rc4.Cipher {
	t.Helper()
	c, err := rc4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newTestNTLMClient(t *testing.T, t1, t2 []byte, user, domain, pass string, flags uint32) (*testNTLMClient, []byte) {
	t.Helper()
	tiLen := int(binary.LittleEndian.Uint16(t2[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(t2[44:48]))
	ti := append([]byte(nil), t2[tiOff:tiOff+tiLen]...)
	temp := buildNTLMv2Temp(ti)

	respKey := ntlm.ComputeNTOWFv2(ntlm.NTHash(pass), user, domain)
	proof := testHMACMD5(respKey[:], t2[24:32], temp)
	ntResp := append(proof[:], temp...)
	baseKey := testHMACMD5(respKey[:], proof[:])
	exportKey := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	encSess := make([]byte, 16)
	testRC4(t, baseKey[:]).XORKeyStream(encSess, exportKey[:])

	t3 := assembleType3(user, domain, ntResp, encSess, flags)
	mic := testHMACMD5(exportKey[:], t1, t2, t3)
	copy(t3[72:88], mic[:])

	cli := &testNTLMClient{
		flags: flags,
		// #nosec G401 -- [MS-NLMP] 3.4.5 MD5 subkey derivation
		cSign: md5.Sum(append(exportKey[:], "session key to client-to-server signing key magic constant\x00"...)),
		// #nosec G401 -- [MS-NLMP] 3.4.5 MD5 subkey derivation
		sSign: md5.Sum(append(exportKey[:], "session key to server-to-client signing key magic constant\x00"...)),
	}
	// #nosec G401 -- [MS-NLMP] 3.4.5.3 MD5 seal subkey derivation
	cSK := md5.Sum(append(exportKey[:], "session key to client-to-server sealing key magic constant\x00"...))
	// #nosec G401 -- [MS-NLMP] 3.4.5.3 MD5 seal subkey derivation
	sSK := md5.Sum(append(exportKey[:], "session key to server-to-client sealing key magic constant\x00"...))
	cli.cSeal = testRC4(t, cSK[:])
	cli.sSeal = testRC4(t, sSK[:])
	return cli, t3
}

func buildNTLMv2Temp(ti []byte) []byte {
	var av []byte
	for len(ti) >= 4 {
		id := binary.LittleEndian.Uint16(ti[0:2])
		ln := int(binary.LittleEndian.Uint16(ti[2:4]))
		if id == 0 {
			av = append(av, 6, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0)
			break
		}
		av = append(av, ti[:4+ln]...)
		ti = ti[4+ln:]
	}
	temp := make([]byte, 28)
	temp[0], temp[1] = 1, 1
	copy(temp[16:24], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	temp = append(temp, av...)
	return append(temp, 0, 0, 0, 0)
}

func appendDesc(b []byte, ln int, off uint32) []byte {
	// #nosec G115 -- small test buffers
	b = binary.LittleEndian.AppendUint16(b, uint16(ln))
	// #nosec G115 -- small test buffers
	b = binary.LittleEndian.AppendUint16(b, uint16(ln))
	return binary.LittleEndian.AppendUint32(b, off)
}

func assembleType3(user, domain string, ntResp, encSess []byte, flags uint32) []byte {
	domB, usrB := ntlm.EncodeUTF16LE(domain), ntlm.EncodeUTF16LE(user)
	off := uint32(88)
	msg := append([]byte(nil), []byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}...)
	msg = binary.LittleEndian.AppendUint32(msg, 3)
	msg = appendDesc(msg, 0, off)
	msg = appendDesc(msg, len(ntResp), off)
	// #nosec G115 -- small test buffers
	off += uint32(len(ntResp))
	msg = appendDesc(msg, len(domB), off)
	// #nosec G115 -- small test buffers
	off += uint32(len(domB))
	msg = appendDesc(msg, len(usrB), off)
	// #nosec G115 -- small test buffers
	off += uint32(len(usrB))
	msg = appendDesc(msg, 0, off)
	msg = appendDesc(msg, len(encSess), off)
	msg = binary.LittleEndian.AppendUint32(msg, flags)
	msg = append(msg, 6, 1, 0xB1, 0x1D, 0, 0, 0, 0x0F)
	msg = append(msg, make([]byte, 16)...)
	msg = append(msg, ntResp...)
	msg = append(msg, domB...)
	msg = append(msg, usrB...)
	return append(msg, encSess...)
}

func (c *testNTLMClient) sealRequest(callID uint32, ctxID, opnum uint16, stub []byte, level uint8, hdrSign bool) []byte {
	padLen := (16 - len(stub)%16) % 16
	plainBody := append(append([]byte(nil), stub...), make([]byte, padLen)...)

	hdr := ndr.NewPush()
	hdr.Uint8(5)
	hdr.Uint8(0)
	hdr.Uint8(ndr.PktRequest)
	hdr.Uint8(ndr.PfcFirstFrag | ndr.PfcLastFrag)
	hdr.Raw([]byte{0x10, 0, 0, 0})
	// #nosec G115 -- small test buffers
	hdr.Uint16(uint16(24 + len(plainBody) + 8 + 16))
	hdr.Uint16(16)
	hdr.Uint32(callID)
	// #nosec G115 -- small test buffers
	hdr.Uint32(uint32(len(stub)))
	hdr.Uint16(ctxID)
	hdr.Uint16(opnum)
	hdrBytes := hdr.Bytes()

	// #nosec G115 -- padLen < 16
	sec := []byte{ndr.AuthTypeNTLMSSP, level, uint8(padLen), 0, 1, 0, 0, 0}
	wireBody := append([]byte(nil), plainBody...)
	if level == ndr.AuthLevelPktPrivacy {
		c.cSeal.XORKeyStream(wireBody, plainBody)
	}
	sig := clientSignChunks(c.cSign, c.cSeal, c.cSeq, hdrBytes, plainBody, sec, hdrSign)
	c.cSeq++
	return append(append(append(hdrBytes, wireBody...), sec...), sig...)
}

func clientSignChunks(key [16]byte, seal *rc4.Cipher, seq uint32, hdr, body, sec []byte, hdrSign bool) []byte {
	var seqBuf [4]byte
	binary.LittleEndian.PutUint32(seqBuf[:], seq)
	mac := hmac.New(md5.New, key[:])
	mustMACWrite(mac, seqBuf[:])
	if hdrSign {
		mustMACWrite(mac, hdr)
		mustMACWrite(mac, body)
		mustMACWrite(mac, sec)
	} else {
		mustMACWrite(mac, body)
	}
	sum := mac.Sum(nil)[:8]
	enc := make([]byte, 8)
	seal.XORKeyStream(enc, sum)
	sig := make([]byte, 16)
	binary.LittleEndian.PutUint32(sig[0:4], 1)
	copy(sig[4:12], enc)
	copy(sig[12:16], seqBuf[:])
	return sig
}

func mustMACWrite(w interface{ Write([]byte) (int, error) }, data []byte) {
	if _, err := w.Write(data); err != nil {
		panic(err)
	}
}

func (c *testNTLMClient) unsealResponse(t *testing.T, raw []byte, level uint8, hdrSign bool) []byte {
	t.Helper()
	pdu, err := ndr.ParsePDU(raw)
	if err != nil || pdu.Auth == nil || pdu.Auth.Level != level {
		t.Fatalf("ParsePDU(resp) = (%+v, %v)", pdu, err)
	}
	plain := append([]byte(nil), pdu.BodyRaw...)
	if level == ndr.AuthLevelPktPrivacy {
		c.sSeal.XORKeyStream(plain, pdu.BodyRaw)
	}
	wantSig := clientSignChunks(c.sSign, c.sSeal, c.sSeq, pdu.HeaderRaw, plain, pdu.SecTrailerRaw, hdrSign)
	c.sSeq++
	if !bytes.Equal(pdu.Auth.Token, wantSig) {
		t.Fatalf("server signature mismatch: got %x want %x", pdu.Auth.Token, wantSig)
	}
	return plain[:len(plain)-int(pdu.Auth.PadLen)]
}

func buildAuthBindPDU(t *testing.T, pktType uint8, callID uint32, pfcFlags, authType, level uint8, tok []byte) []byte {
	t.Helper()
	base := buildBindPDU(callID, dummyUUID, 1, 0)
	body := base[16:]
	padLen := (16 - len(body)%16) % 16
	padded := append(append([]byte(nil), body...), make([]byte, padLen)...)
	out := make([]byte, 16)
	copy(out, base[:16])
	out[2] = pktType
	out[3] = ndr.PfcFirstFrag | ndr.PfcLastFrag | pfcFlags
	// #nosec G115 -- small test buffers
	binary.LittleEndian.PutUint16(out[8:10], uint16(16+len(padded)+8+len(tok)))
	// #nosec G115 -- small test buffers
	binary.LittleEndian.PutUint16(out[10:12], uint16(len(tok)))
	out = append(out, padded...)
	// #nosec G115 -- padLen < 16
	out = append(out, authType, level, uint8(padLen), 0, 1, 0, 0, 0)
	return append(out, tok...)
}

func buildAuth3PDU(callID uint32, authType, level uint8, tok []byte) []byte {
	out := make([]byte, 20)
	out[0], out[2], out[3], out[4] = 5, ndr.PktAuth3, ndr.PfcFirstFrag|ndr.PfcLastFrag, 0x10
	// #nosec G115 -- small test buffers
	binary.LittleEndian.PutUint16(out[8:10], uint16(20+8+len(tok)))
	// #nosec G115 -- small test buffers
	binary.LittleEndian.PutUint16(out[10:12], uint16(len(tok)))
	binary.LittleEndian.PutUint32(out[12:16], callID)
	binary.LittleEndian.PutUint16(out[16:18], 0x16D0)
	binary.LittleEndian.PutUint16(out[18:20], 0x16D0)
	out = append(out, authType, level, 0, 0, 1, 0, 0, 0)
	return append(out, tok...)
}

func newTestNTLMDispatcher(pass string) (*Dispatcher, *Session) {
	d := echoDispatcher()
	d.SetServerName("mail.hermex.test")
	d.SetNTHashProvider(directory.StaticAccounts{
		"alice@hermex.test": {Password: pass},
		"bob@hermex.test":   {Password: "BobPass!1"},
	})
	return d, &Session{User: "alice@hermex.test"}
}

func testClientFlags() uint32 {
	return ntlm.FlagUnicode | ntlm.FlagRequestTarget | ntlm.FlagSign | ntlm.FlagSeal |
		ntlm.FlagNTLM | ntlm.FlagAlwaysSign | ntlm.FlagExtendedSessionSec | ntlm.FlagVersion |
		ntlm.Flag128 | ntlm.FlagKeyExch | ntlm.Flag56
}

func runBindAndAuth3(t *testing.T, d *Dispatcher, sess *Session, level uint8, hdrSign bool, ntlmUser, ntlmDom, pass string) (*testNTLMClient, uint32) {
	t.Helper()
	t1 := testNTLMType1(testClientFlags())
	var pfc uint8
	if hdrSign {
		pfc |= ndr.PfcSupportHeaderSign
	}
	bindOut := d.Dispatch(sess, buildAuthBindPDU(t, ndr.PktBind, 1, pfc, ndr.AuthTypeNTLMSSP, level, t1))
	ack, err := ndr.ParsePDU(bindOut[0])
	if err != nil || ack.Header.Type != ndr.PktBindAck || ack.Auth == nil {
		t.Fatalf("BIND_ACK parse = (%+v, %v)", ack, err)
	}
	cli, t3 := newTestNTLMClient(t, t1, ack.Auth.Token, ntlmUser, ntlmDom, pass, testClientFlags())
	faultOut := d.Dispatch(sess, buildAuth3PDU(1, ndr.AuthTypeNTLMSSP, level, t3))
	if len(faultOut) == 0 {
		return cli, 0
	}
	fp, err := ndr.ParsePDU(faultOut[0])
	if err != nil || fp.Header.Type != ndr.PktFault {
		t.Fatalf("unexpected AUTH3 response: %v", err)
	}
	return nil, binary.LittleEndian.Uint32(faultOut[0][24:28])
}

func TestRPCNTLMSSPLevels(t *testing.T) {
	cases := []struct {
		name    string
		level   uint8
		hdrSign bool
		user    string
		dom     string
	}{
		{"Connect", ndr.AuthLevelConnect, false, "alice@hermex.test", "HERMEX"},
		{"PktIntg_NoHdrSign", ndr.AuthLevelPktIntg, false, "alice", "hermex.test"},
		{"PktIntg_WithHdrSign", ndr.AuthLevelPktIntg, true, "alice", "HERMEX"},
		{"PktPrivacy_WithHdrSign", ndr.AuthLevelPktPrivacy, true, "alice@hermex.test", ""},
	}
	for i := range cases {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			d, sess := newTestNTLMDispatcher("SecretPass!1")
			cli, fault := runBindAndAuth3(t, d, sess, tc.level, tc.hdrSign, tc.user, tc.dom, "SecretPass!1")
			if fault != 0 {
				t.Fatalf("AUTH3 fault = %x", fault)
			}
			stub := []byte("hello world!")
			var req []byte
			if tc.level == ndr.AuthLevelConnect {
				req = buildRequestPDU(2, 0, 5, stub, ndr.PfcFirstFrag|ndr.PfcLastFrag)
			} else {
				req = cli.sealRequest(2, 0, 5, stub, tc.level, tc.hdrSign)
			}
			resp := d.Dispatch(sess, req)
			if len(resp) != 1 {
				t.Fatalf("responses = %d, want 1", len(resp))
			}
			if tc.level == ndr.AuthLevelConnect {
				assertPayload(t, resp[0][24:], append([]byte{5, 0}, stub...))
				return
			}
			plain := cli.unsealResponse(t, resp[0], tc.level, tc.hdrSign)
			assertPayload(t, plain, append([]byte{5, 0}, stub...))
		})
	}
}

func TestRPCNTLMSSPVTAndAlterContextSPNEGO(t *testing.T) {
	d, sess := newTestNTLMDispatcher("SecretPass!1")
	cli, fault := runBindAndAuth3(t, d, sess, ndr.AuthLevelPktPrivacy, true, "alice@hermex.test", "HERMEX", "SecretPass!1")
	if fault != 0 {
		t.Fatalf("AUTH3 fault = %x", fault)
	}
	// Request carrying a 4-byte-aligned [MS-RPCE] 2.2.2.13 Verification Trailer.
	stub := []byte("test")
	vt := append(append([]byte(nil), stub...), 0x8A, 0xE3, 0x13, 0x71, 0x02, 0xF4, 0x36, 0x71)
	vt = binary.LittleEndian.AppendUint16(vt, 0x4001)
	vt = binary.LittleEndian.AppendUint16(vt, 4)
	vt = binary.LittleEndian.AppendUint32(vt, 1)
	resp := d.Dispatch(sess, cli.sealRequest(2, 0, 3, vt, ndr.AuthLevelPktPrivacy, true))
	plain := cli.unsealResponse(t, resp[0], ndr.AuthLevelPktPrivacy, true)
	assertPayload(t, plain, append([]byte{3, 0}, stub...))

	// SPNEGO handshake using BIND -> BIND_ACK -> ALTER_CONTEXT -> ALTER_CONTEXT_RESP.
	verifySPNEGOAlterHandshake(t)
}

func verifySPNEGOAlterHandshake(t *testing.T) {
	t.Helper()
	d, sess := newTestNTLMDispatcher("SecretPass!1")
	t1 := testNTLMType1(testClientFlags())
	spInit := wrapTestSPNEGOInit(t, t1)
	bindOut := d.Dispatch(sess, buildAuthBindPDU(t, ndr.PktBind, 1, ndr.PfcSupportHeaderSign, ndr.AuthTypeGSSNegot, ndr.AuthLevelPktPrivacy, spInit))
	ack, err := ndr.ParsePDU(bindOut[0])
	if err != nil || ack.Auth == nil {
		t.Fatalf("SPNEGO BIND_ACK failed: %v", err)
	}
	t2, isSP := ntlm.UnwrapSPNEGO(ack.Auth.Token)
	if !isSP || len(t2) == 0 {
		t.Fatalf("expected SPNEGO challenge")
	}
	cli, t3 := newTestNTLMClient(t, t1, t2, "alice@hermex.test", "", "SecretPass!1", testClientFlags())
	altOut := d.Dispatch(sess, buildAuthBindPDU(t, ndr.PktAlter, 1, ndr.PfcSupportHeaderSign, ndr.AuthTypeGSSNegot, ndr.AuthLevelPktPrivacy, wrapTestSPNEGOResp(t, t3)))
	altAck, err := ndr.ParsePDU(altOut[0])
	if err != nil || altAck.Header.Type != ndr.PktAlterAck {
		t.Fatalf("ALTER_ACK parse = (%+v, %v)", altAck, err)
	}
	req := cli.sealRequest(2, 0, 9, []byte("ok"), ndr.AuthLevelPktPrivacy, true)
	resp := d.Dispatch(sess, req)
	plain := cli.unsealResponse(t, resp[0], ndr.AuthLevelPktPrivacy, true)
	assertPayload(t, plain, []byte{9, 0, 'o', 'k'})
}

func wrapTestSPNEGOInit(t *testing.T, mechTok []byte) []byte {
	t.Helper()
	type negInit struct {
		MechTypes []asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		ReqFlags  asn1.BitString          `asn1:"optional,explicit,tag:1"`
		MechToken []byte                  `asn1:"optional,explicit,tag:2"`
	}
	body, err := asn1.Marshal(negInit{
		MechTypes: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}},
		MechToken: mechTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx0, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 0, IsCompound: true, Bytes: append(oid, ctx0...)})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func wrapTestSPNEGOResp(t *testing.T, respTok []byte) []byte {
	t.Helper()
	type negResp struct {
		NegState      asn1.Enumerated       `asn1:"optional,explicit,tag:0"`
		SupportedMech asn1.ObjectIdentifier `asn1:"optional,explicit,tag:1"`
		ResponseToken []byte                `asn1:"optional,explicit,tag:2"`
	}
	body, err := asn1.Marshal(negResp{NegState: 1, ResponseToken: respTok})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func assertFaultAccessDenied(t *testing.T, replies [][]byte, desc string) {
	t.Helper()
	if len(replies) != 1 || len(replies[0]) < 28 {
		t.Fatalf("%s: unexpected replies=%d", desc, len(replies))
	}
	p, err := ndr.ParsePDU(replies[0])
	if err != nil || p.Header.Type != ndr.PktFault {
		t.Fatalf("%s: expected PktFault, got %+v err=%v", desc, p, err)
	}
	if got := binary.LittleEndian.Uint32(replies[0][24:28]); got != ndr.FaultAccessDenied {
		t.Fatalf("%s: fault = %x, want FaultAccessDenied", desc, got)
	}
}

func TestRPCNTLMSSPHostileFailures(t *testing.T) {
	// 1. Wrong password in AUTH3 returns FaultAccessDenied and blocks further requests.
	d1, s1 := newTestNTLMDispatcher("SecretPass!1")
	if c1, fault := runBindAndAuth3(t, d1, s1, ndr.AuthLevelPktPrivacy, true, "alice@hermex.test", "HERMEX", "WrongPass"); fault != ndr.FaultAccessDenied || c1 != nil {
		t.Fatalf("wrong pass fault = %x (cli=%v)", fault, c1)
	}
	// 2. Cross-user mismatch (session is alice, Type 3 claims bob with BobPass!1) rejected.
	d2, s2 := newTestNTLMDispatcher("SecretPass!1")
	if c2, fault := runBindAndAuth3(t, d2, s2, ndr.AuthLevelPktPrivacy, true, "bob@hermex.test", "HERMEX", "BobPass!1"); fault != ndr.FaultAccessDenied || c2 != nil {
		t.Fatalf("cross-user fault = %x (cli=%v)", fault, c2)
	}
	// 3. Downgrade / tampering / replay lock the session fail-closed.
	d3, s3 := newTestNTLMDispatcher("SecretPass!1")
	cli, fault := runBindAndAuth3(t, d3, s3, ndr.AuthLevelPktPrivacy, true, "alice@hermex.test", "HERMEX", "SecretPass!1")
	if fault != 0 {
		t.Fatalf("setup AUTH3 fault = %x", fault)
	}
	// Downgrade attempt: auth-none request on sealed connection.
	assertFaultAccessDenied(t, d3.Dispatch(s3, buildRequestPDU(2, 0, 1, []byte("x"), ndr.PfcFirstFrag|ndr.PfcLastFrag)), "downgrade")
	// Tampered signature poisons the connection permanently.
	tampered := cli.sealRequest(3, 0, 1, []byte("ok"), ndr.AuthLevelPktPrivacy, true)
	tampered[len(tampered)-1] ^= 0xFF
	assertFaultAccessDenied(t, d3.Dispatch(s3, tampered), "tampered")
	// Next valid-looking call must also fail because rpcSec.failed is sticky.
	nextValid := cli.sealRequest(4, 0, 1, []byte("ok"), ndr.AuthLevelPktPrivacy, true)
	assertFaultAccessDenied(t, d3.Dispatch(s3, nextValid), "post-tamper poisoned session")
	if !strings.Contains(s3.User, "alice") {
		t.Fatal("unexpected session user")
	}
}
