package ndr

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildTestRequestWithAuth(stub []byte, level uint8, pad []byte, sig [16]byte) []byte {
	hdr := NewPush()
	// #nosec G115 -- small unit test buffer
	fragLen := uint16(24 + len(stub) + len(pad) + 8 + 16)
	pushHeader(hdr, Header{
		Type:    PktRequest,
		Flags:   PfcFirstFrag | PfcLastFrag,
		FragLen: fragLen,
		AuthLen: 16,
		CallID:  7,
	})
	hdr.Uint32(uint32(len(stub)))
	hdr.Uint16(1)
	hdr.Uint16(2)
	var out []byte
	out = append(out, hdr.Bytes()...)
	out = append(out, stub...)
	out = append(out, pad...)
	// #nosec G115 -- pad length < 16
	out = append(out, AuthTypeNTLMSSP, level, uint8(len(pad)), 0)
	out = binary.LittleEndian.AppendUint32(out, 0x11223344)
	out = append(out, sig[:]...)
	return out
}

func assertAuthSegments(t *testing.T, pdu *PDU, stub []byte) {
	t.Helper()
	if pdu.Auth == nil || pdu.Auth.Type != AuthTypeNTLMSSP || pdu.Auth.Level != AuthLevelPktIntg {
		t.Fatalf("unexpected Auth: %+v", pdu.Auth)
	}
	if pdu.Auth.PadLen != 11 || pdu.Auth.ContextID != 0x11223344 || !bytes.Equal(pdu.Request.Stub, stub) {
		t.Fatalf("Auth/Stub mismatch: pad=%d ctx=%x stub=%x", pdu.Auth.PadLen, pdu.Auth.ContextID, pdu.Request.Stub)
	}
	if len(pdu.HeaderRaw) != 24 || len(pdu.BodyRaw) != 16 || len(pdu.SecTrailerRaw) != 8 {
		t.Fatalf("segment lengths = (%d, %d, %d), want (24, 16, 8)", len(pdu.HeaderRaw), len(pdu.BodyRaw), len(pdu.SecTrailerRaw))
	}
}

func TestParsePDUWithAuthAndBounds(t *testing.T) {
	stub := []byte{1, 2, 3, 4, 5}
	pad := make([]byte, 11)
	raw := buildTestRequestWithAuth(stub, AuthLevelPktIntg, pad, [16]byte{0xAA, 0xBB, 0xCC})

	pdu, err := ParsePDU(raw)
	if err != nil {
		t.Fatalf("ParsePDU: %v", err)
	}
	assertAuthSegments(t, pdu, stub)

	bad := append([]byte(nil), raw...)
	bad[len(bad)-16-6] = 200
	if gotBad, err := ParsePDU(bad); err == nil {
		t.Fatalf("expected error for oversized pad_length, got %+v", gotBad)
	}
}

func TestStripVerificationTrailer(t *testing.T) {
	payload := []byte{0x10, 0x20, 0x30}
	padded := append(append([]byte(nil), payload...), 0x00)
	vtValid := append(append([]byte(nil), padded...), verificationTrailerSig[:]...)
	vtValid = binary.LittleEndian.AppendUint16(vtValid, 0x4001)
	vtValid = binary.LittleEndian.AppendUint16(vtValid, 4)
	vtValid = binary.LittleEndian.AppendUint32(vtValid, 1)

	got, fault := StripVerificationTrailer(vtValid)
	if fault != 0 || !bytes.Equal(got, padded) {
		t.Fatalf("StripVerificationTrailer = (%x, %x), want (%x, 0)", got, fault, padded)
	}

	vtMust := append(append([]byte(nil), padded...), verificationTrailerSig[:]...)
	vtMust = binary.LittleEndian.AppendUint16(vtMust, 0xC099)
	vtMust = binary.LittleEndian.AppendUint16(vtMust, 4)
	vtMust = binary.LittleEndian.AppendUint32(vtMust, 0)
	if resStub, fault := StripVerificationTrailer(vtMust); fault != FaultAccessDenied {
		t.Fatalf("expected FaultAccessDenied for unknown must-process VT command, got (%x, %x)", resStub, fault)
	}
}

func TestFrameBindAckWithAuth(t *testing.T) {
	ba := &BindAck{
		MaxXmitFrag: 5840,
		MaxRecvFrag: 5840,
		Results:     []AckCtx{{Result: AckResultAccept, Syntax: TransferSyntaxNDR}},
	}
	ack := FrameBindAckWithAuth(PktAlterAck, 4, PfcSupportHeaderSign, ba, &AuthTrailer{
		Type:      AuthTypeNTLMSSP,
		Level:     AuthLevelPktPrivacy,
		ContextID: 9,
		Token:     []byte{1, 2, 3, 4},
	})
	parsed, err := ParsePDU(ack)
	if err != nil || parsed.Header.Type != PktAlterAck || parsed.Header.Flags&PfcSupportHeaderSign == 0 {
		t.Fatalf("ParsePDU(ALTER_ACK) = (%+v, %v)", parsed, err)
	}
	if parsed.Auth == nil || len(parsed.Auth.Token) != 4 || parsed.Auth.ContextID != 9 {
		t.Fatalf("unexpected ACK auth: %+v", parsed.Auth)
	}
}

func TestFrameResponseWithAuth(t *testing.T) {
	var capturedChunks int
	resp, err := FrameResponseWithAuth(7, PfcFirstFrag|PfcLastFrag, 1, 5, []byte("hello"), AuthTypeNTLMSSP, AuthLevelPktIntg, 9, true, func(plainBody []byte, signChunks [][]byte, seal bool) ([]byte, []byte, error) {
		capturedChunks = len(signChunks)
		if seal {
			t.Fatal("expected seal=false for PktIntg")
		}
		if len(plainBody) != 16 {
			t.Fatalf("plainBody len = %d, want 16", len(plainBody))
		}
		return plainBody, make([]byte, 16), nil
	})
	if err != nil || capturedChunks != 3 || len(resp) != 24+16+8+16 {
		t.Fatalf("FrameResponseWithAuth = (len=%d chunks=%d err=%v)", len(resp), capturedChunks, err)
	}
}
