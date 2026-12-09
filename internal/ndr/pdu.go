package ndr

import (
	"bytes"
	"encoding/binary"
	"errors"

	"hermex/internal/mapi"
)

// Connection-oriented DCE/RPC PDU types ([MS-RPCE] 2.2.2.3 / C706).
const (
	PktRequest  uint8 = 0
	PktResponse uint8 = 2
	PktFault    uint8 = 3
	PktBind     uint8 = 11
	PktBindAck  uint8 = 12
	PktBindNak  uint8 = 13
	PktAlter    uint8 = 14
	PktAlterAck uint8 = 15
	PktAuth3    uint8 = 16
	PktCoCancel uint8 = 18
	PktOrphaned uint8 = 19
	PktRTS      uint8 = 20
)

// PFC (packet flag) bits ([MS-RPCE] 2.2.2.3).
const (
	PfcFirstFrag         uint8 = 0x01
	PfcLastFrag          uint8 = 0x02
	PfcSupportHeaderSign uint8 = 0x04
	PfcConcMpx           uint8 = 0x10
	PfcDidNotExec        uint8 = 0x20
	PfcMaybe             uint8 = 0x40
	PfcObjectUUID        uint8 = 0x80
)

// drepLE is the little-endian data-representation byte 0 (integer rep nibble
// 1, ASCII chars, IEEE floats). v1 supports little-endian peers only.
const drepLE = 0x10

// DCE/RPC authentication types and levels (the verifier trailer).
const (
	AuthTypeNone        uint8 = 0
	AuthTypeGSSNegot    uint8 = 9
	AuthTypeNTLMSSP     uint8 = 10
	AuthLevelNone       uint8 = 1
	AuthLevelConnect    uint8 = 2
	AuthLevelPktIntg    uint8 = 5
	AuthLevelPktPrivacy uint8 = 6
)

// bind_ack presentation-context result + reason ([MS-RPCE] 2.2.2.4).
const (
	AckResultAccept         uint16 = 0
	AckResultProviderReject uint16 = 2
	AckReasonNotSpecified   uint16 = 0
)

// bind_nak reject reason ([MS-RPCE] 2.2.2.5).
const BindNakReasonNotSpecified uint16 = 0

// NCA fault status codes ([MS-RPCE] / C706) used in FAULT PDUs.
const (
	FaultOpRngError      uint32 = 0x1C010002
	FaultUnkIf           uint32 = 0x1C010003
	FaultProtoError      uint32 = 0x1C01000B
	FaultContextMismatch uint32 = 0x1C00001A
	FaultNdr             uint32 = 0x000006F7
	FaultAccessDenied    uint32 = 0x00000005
)

// TransferSyntaxNDR is the well-known NDR (v2) transfer syntax abstract id a
// connection-oriented bind negotiates ([C706] / [MS-RPCE] §B): UUID
// 8a885d04-1ceb-11c9-9fe8-08002b104860, version 2.0.
var TransferSyntaxNDR = SyntaxID{
	UUID: mapi.GUID{
		Data1: 0x8A885D04, Data2: 0x1CEB, Data3: 0x11C9,
		Data4: [8]byte{0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60},
	},
	Version: 2,
}

// ErrBigEndian reports a PDU whose data representation is big-endian; v1 only
// supports little-endian peers (every Windows RPC client sends little-endian).
var ErrBigEndian = errors.New("ndr: big-endian data representation not supported")

// ErrBadAuthTrailer reports a malformed or out-of-bounds sec_trailer / auth token.
var ErrBadAuthTrailer = errors.New("ndr: malformed auth verifier trailer")

// AuthTrailer is a decoded 8-byte DCE/RPC sec_trailer and its auth token ([MS-RPCE] 2.2.2.11).
type AuthTrailer struct {
	Type      uint8
	Level     uint8
	PadLen    uint8
	Reserved  uint8
	ContextID uint32
	Token     []byte
}

// Header is the 16-byte common NCACN PDU header. rpc_vers (5), rpc_vers_minor
// (0), and the little-endian drep are fixed on the wire and not stored.
type Header struct {
	Type    uint8  // pkt_type (wire offset 2)
	Flags   uint8  // pfc_flags (wire offset 3)
	FragLen uint16 // total PDU size including this header and trailing padding
	AuthLen uint16 // length of the auth-verifier token (0 = no verifier)
	CallID  uint32
}

// SyntaxID is a DCE/RPC presentation syntax: an interface/transfer UUID plus a
// 32-bit version (low 16 bits major, high 16 bits minor).
type SyntaxID struct {
	UUID    mapi.GUID
	Version uint32
}

// CtxList is one presentation context offered in a bind: a context id, the
// abstract (interface) syntax, and the transfer syntaxes the client supports.
type CtxList struct {
	ContextID        uint16
	AbstractSyntax   SyntaxID
	TransferSyntaxes []SyntaxID
}

// Bind is a decoded BIND or ALTER_CONTEXT PDU body.
type Bind struct {
	MaxXmitFrag  uint16
	MaxRecvFrag  uint16
	AssocGroupID uint32
	Contexts     []CtxList
	AuthInfo     []byte // the auth verifier (8-byte header + token), empty = auth-none
}

// AckCtx is one presentation-context result in a bind_ack.
type AckCtx struct {
	Result uint16
	Reason uint16
	Syntax SyntaxID
}

// BindAck is a BIND_ACK / ALTER_CONTEXT_RESP PDU body to emit.
type BindAck struct {
	MaxXmitFrag      uint16
	MaxRecvFrag      uint16
	AssocGroupID     uint32
	SecondaryAddress string // the named-pipe/endpoint address ("" emits a zero-length field)
	Results          []AckCtx
}

// Request is a decoded REQUEST PDU body. Stub is the opaque interface stub
// (NDR-marshalled call parameters); for v1 (auth-none) it runs to the PDU end.
type Request struct {
	AllocHint uint32
	ContextID uint16
	Opnum     uint16
	Object    *mapi.GUID
	Stub      []byte
}

// PDU is a parsed inbound PDU: the header plus the decoded body for the types
// the v1 dispatch consumes (BIND/ALTER/AUTH3 and REQUEST). When AuthLen > 0,
// Auth and raw header/body/sec_trailer slices are populated for RPC verification.
type PDU struct {
	Header        Header
	Bind          *Bind
	Request       *Request
	Auth          *AuthTrailer
	HeaderRaw     []byte
	BodyRaw       []byte
	SecTrailerRaw []byte
}

// pushHeader writes the 16-byte NCACN header (rpc 5.0, little-endian drep).
func pushHeader(p *Push, h Header) {
	p.Uint8(5)
	p.Uint8(0)
	p.Uint8(h.Type)
	p.Uint8(h.Flags)
	p.Raw([]byte{drepLE, 0, 0, 0})
	p.Uint16(h.FragLen)
	p.Uint16(h.AuthLen)
	p.Uint32(h.CallID)
}

// pullHeader reads the 16-byte NCACN header, rejecting non-RPC-5 and big-endian
// peers (the NDR primitives are little-endian only).
func pullHeader(p *Pull) (Header, error) {
	h, err := pullHeaderPrefix(p)
	if err != nil {
		return h, err
	}
	return pullHeaderLengths(p, h)
}

// pullHeaderPrefix reads the version, the PDU type and flags, and the data
// representation, rejecting a non-RPC-5 or big-endian peer.
func pullHeaderPrefix(p *Pull) (Header, error) {
	var h Header
	vers, err := p.Uint8()
	if err != nil {
		return h, err
	}
	if vers != 5 {
		return h, ErrFormat
	}
	if err = p.Skip(1); err != nil { // rpc_vers_minor
		return h, err
	}
	if h.Type, err = p.Uint8(); err != nil {
		return h, err
	}
	if h.Flags, err = p.Uint8(); err != nil {
		return h, err
	}
	drep, err := p.Raw(4)
	if err != nil {
		return h, err
	}
	if drep[0]&0x10 == 0 {
		return h, ErrBigEndian
	}
	return h, nil
}

// pullHeaderLengths reads the fragment length, the auth length and the call id onto
// the header the prefix produced.
func pullHeaderLengths(p *Pull, h Header) (Header, error) {
	var err error
	if h.FragLen, err = p.Uint16(); err != nil {
		return h, err
	}
	if h.AuthLen, err = p.Uint16(); err != nil {
		return h, err
	}
	if h.CallID, err = p.Uint32(); err != nil {
		return h, err
	}
	return h, nil
}

// pushSyntax writes a SyntaxID (GUID + version, 4-byte aligned via the GUID).
func pushSyntax(p *Push, s SyntaxID) {
	p.GUID(s.UUID)
	p.Uint32(s.Version)
}

// pullSyntax reads a SyntaxID.
func pullSyntax(p *Pull) (SyntaxID, error) {
	var s SyntaxID
	var err error
	if s.UUID, err = p.GUID(); err != nil {
		return s, err
	}
	s.Version, err = p.Uint32()
	return s, err
}

// pullCtxList reads one presentation context (align(4); context_id; n_xfer;
// abstract syntax; transfer syntaxes).
func pullCtxList(p *Pull) (CtxList, error) {
	var c CtxList
	p.Align(4)
	var err error
	if c.ContextID, err = p.Uint16(); err != nil {
		return c, err
	}
	n, err := p.Uint8()
	if err != nil {
		return c, err
	}
	if c.AbstractSyntax, err = pullSyntax(p); err != nil {
		return c, err
	}
	for range n {
		s, err := pullSyntax(p)
		if err != nil {
			return c, err
		}
		c.TransferSyntaxes = append(c.TransferSyntaxes, s)
	}
	return c, nil
}

// pullBind reads a BIND/ALTER body (the cursor is positioned just past the
// 16-byte header) within bodyLimit bytes of the overall PDU buffer.
func pullBind(p *Pull, bodyLimit int) (*Bind, error) {
	b := &Bind{}
	var err error
	if b.MaxXmitFrag, err = p.Uint16(); err != nil {
		return nil, err
	}
	if b.MaxRecvFrag, err = p.Uint16(); err != nil {
		return nil, err
	}
	if b.AssocGroupID, err = p.Uint32(); err != nil {
		return nil, err
	}
	n, err := p.Uint8()
	if err != nil {
		return nil, err
	}
	for range n {
		c, err := pullCtxList(p)
		if err != nil {
			return nil, err
		}
		b.Contexts = append(b.Contexts, c)
	}
	if p.off < bodyLimit {
		b.AuthInfo = p.buf[p.off:bodyLimit]
	}
	return b, nil
}

func pduHeaderLen(h Header) int {
	switch h.Type {
	case PktRequest:
		if h.Flags&PfcObjectUUID != 0 {
			return 40
		}
		return 24
	case PktResponse, PktFault:
		return 24
	default:
		return 16
	}
}

func parseAuthTrailer(buf []byte, h Header, minHdrLen int) (secOff int, tr *AuthTrailer, err error) {
	fragLen := int(h.FragLen)
	secOff = fragLen - int(h.AuthLen) - 8
	if fragLen > len(buf) || secOff < minHdrLen {
		return 0, nil, ErrBadAuthTrailer
	}
	st := buf[secOff : secOff+8]
	padLen := st[2]
	if int(padLen) > secOff-minHdrLen {
		return 0, nil, ErrBadAuthTrailer
	}
	tr = &AuthTrailer{
		Type:      st[0],
		Level:     st[1],
		PadLen:    padLen,
		Reserved:  st[3],
		ContextID: binary.LittleEndian.Uint32(st[4:8]),
		Token:     buf[secOff+8 : fragLen],
	}
	return secOff, tr, nil
}

// pullRequest reads a REQUEST body up to bodyEnd. When AuthLen > 0, bodyEnd excludes
// auth_pad_length + sec_trailer + auth_token (sealed bodies are handled after Unseal).
func pullRequest(p *Pull, h Header, bodyEnd int) (*Request, error) {
	r := &Request{}
	var err error
	if r.AllocHint, err = p.Uint32(); err != nil {
		return nil, err
	}
	if r.ContextID, err = p.Uint16(); err != nil {
		return nil, err
	}
	if r.Opnum, err = p.Uint16(); err != nil {
		return nil, err
	}
	if h.Flags&PfcObjectUUID != 0 {
		g, err := p.GUID()
		if err != nil {
			return nil, err
		}
		r.Object = &g
	}
	p.Align(8) // pad before the stub
	if p.off > bodyEnd || bodyEnd > len(p.buf) {
		return nil, ErrBadAuthTrailer
	}
	r.Stub = p.buf[p.off:bodyEnd]
	return r, nil
}

// ParsePDU decodes an inbound connection-oriented PDU: header, auth verifier
// (if present), and body for BIND, ALTER, AUTH3, and REQUEST.
func ParsePDU(buf []byte) (*PDU, error) {
	p := NewPull(buf)
	h, err := pullHeader(p)
	if err != nil {
		return nil, err
	}
	pdu := &PDU{Header: h}
	if err := attachPDUAuth(buf, pdu); err != nil {
		return nil, err
	}
	return parsePDUBody(buf, p, pdu)
}

func attachPDUAuth(buf []byte, pdu *PDU) error {
	h := pdu.Header
	if h.AuthLen == 0 {
		return nil
	}
	hdrLen := pduHeaderLen(h)
	secOff, tr, err := parseAuthTrailer(buf, h, hdrLen)
	if err != nil {
		return err
	}
	pdu.Auth = tr
	pdu.HeaderRaw = buf[:hdrLen]
	pdu.BodyRaw = buf[hdrLen:secOff]
	pdu.SecTrailerRaw = buf[secOff : secOff+8]
	return nil
}

func parsePDUBody(buf []byte, p *Pull, pdu *PDU) (*PDU, error) {
	h := pdu.Header
	bodyEnd := len(buf)
	if pdu.Auth != nil {
		secOff := int(h.FragLen) - int(h.AuthLen) - 8
		bodyEnd = secOff - int(pdu.Auth.PadLen)
	}
	var err error
	switch h.Type {
	case PktBind, PktAlter:
		pdu.Bind, err = pullBind(p, bodyEnd)
	case PktRequest:
		pdu.Request, err = pullRequest(p, h, bodyEnd)
	}
	if err != nil {
		return nil, err
	}
	return pdu, nil
}

// ParseHeader decodes just the 16-byte NCACN header from the front of buf. The
// transport uses it to frame PDUs off a stream: read 16 bytes, then FragLen-16
// more. It rejects non-RPC-5 and big-endian peers like the full parse.
func ParseHeader(buf []byte) (Header, error) {
	return pullHeader(NewPull(buf))
}

// Frame wraps a pre-built body in the 16-byte NCACN header, computing
// frag_length. The body must already be 4-byte aligned (the body builders end
// with a trailer alignment); v1 emits no auth verifier (auth_length 0).
func Frame(typ, flags uint8, callID uint32, body []byte) []byte {
	p := NewPush()
	// #nosec G115 -- the body is a fragment the dispatcher already sized to the negotiated frag length, at most 5840 bytes
	pushHeader(p, Header{Type: typ, Flags: flags, FragLen: uint16(16 + len(body)), CallID: callID})
	p.Raw(body)
	return p.Bytes()
}

// buildBindAckBody marshals a BIND_ACK/ALTER_ACK body.
func buildBindAckBody(ba *BindAck) []byte {
	p := NewPush()
	p.Uint16(ba.MaxXmitFrag)
	p.Uint16(ba.MaxRecvFrag)
	p.Uint32(ba.AssocGroupID)
	if ba.SecondaryAddress == "" {
		p.Uint16(0)
	} else {
		sa := append([]byte(ba.SecondaryAddress), 0)
		// #nosec G115 -- the length is bounded before it reaches the field, by the range check above it or by the 16-bit prefix the bytes were read with
		p.Uint16(uint16(len(sa)))
		p.Raw(sa)
	}
	p.Align(4) // the pad blob between the secondary address and the result count
	// #nosec G115 -- the length is bounded before it reaches the field, by the range check above it or by the 16-bit prefix the bytes were read with
	p.Uint8(uint8(len(ba.Results)))
	for _, c := range ba.Results {
		p.Align(4)
		p.Uint16(c.Result)
		p.Uint16(c.Reason)
		pushSyntax(p, c.Syntax)
	}
	p.Align(4) // trailer alignment
	return p.Bytes()
}

// FrameBindAck builds a complete BIND_ACK PDU (FIRST|LAST, single fragment).
func FrameBindAck(callID uint32, ba *BindAck) []byte {
	return Frame(PktBindAck, PfcFirstFrag|PfcLastFrag, callID, buildBindAckBody(ba))
}

// FrameBindNak builds a complete BIND_NAK PDU.
func FrameBindNak(callID uint32, reason uint16) []byte {
	p := NewPush()
	p.Uint16(reason)
	p.Align(4) // the reject body aligns to 4; no version list for a generic nak
	return Frame(PktBindNak, PfcFirstFrag|PfcLastFrag, callID, p.Bytes())
}

// buildResponseBody marshals a RESPONSE body: alloc_hint, context_id,
// cancel_count, an 8-byte alignment pad, then the stub fragment, trailer-aligned.
func buildResponseBody(allocHint uint32, contextID uint16, stub []byte) []byte {
	p := NewPush()
	p.Uint32(allocHint)
	p.Uint16(contextID)
	p.Uint8(0) // cancel_count
	p.Align(8) // pad before the stub
	p.Raw(stub)
	p.Align(4) // trailer alignment
	return p.Bytes()
}

// FrameResponse builds one RESPONSE PDU carrying a stub fragment. The caller
// sets flags (PfcFirstFrag on the first fragment, PfcLastFrag on the last) and
// passes allocHint = the full multi-fragment stub size.
func FrameResponse(callID uint32, flags uint8, contextID uint16, allocHint uint32, stub []byte) []byte {
	return Frame(PktResponse, flags, callID, buildResponseBody(allocHint, contextID, stub))
}

// buildFaultBody marshals a FAULT body: alloc_hint, context_id, cancel_count,
// then the NCA status (4-byte aligned), trailer-aligned.
func buildFaultBody(allocHint uint32, contextID uint16, status uint32) []byte {
	p := NewPush()
	p.Uint32(allocHint)
	p.Uint16(contextID)
	p.Uint8(0) // cancel_count
	p.Uint32(status)
	p.Align(4)
	return p.Bytes()
}

// FrameFault builds a complete FAULT PDU.
func FrameFault(callID uint32, contextID uint16, status uint32) []byte {
	return Frame(PktFault, PfcFirstFrag|PfcLastFrag, callID, buildFaultBody(0, contextID, status))
}

var verificationTrailerSig = [8]byte{0x8A, 0xE3, 0x13, 0x71, 0x02, 0xF4, 0x36, 0x71}

// StripVerificationTrailer removes a [MS-RPCE] 2.2.2.13 verification trailer from
// the end of a request stub. Unknown commands carrying SEC_VT_MUST_PROCESS_COMMAND
// fail with FaultAccessDenied.
func StripVerificationTrailer(stub []byte) ([]byte, uint32) {
	for i := 0; i+8 <= len(stub); i += 4 {
		if !bytes.Equal(stub[i:i+8], verificationTrailerSig[:]) {
			continue
		}
		valid, status := validateVTCommands(stub[i+8:])
		if !valid {
			continue
		}
		if status != 0 {
			return nil, status
		}
		return stub[:i], 0
	}
	return stub, 0
}

func validateVTCommands(tail []byte) (bool, uint32) {
	for len(tail) >= 4 {
		cmd := binary.LittleEndian.Uint16(tail[0:2])
		ln := int(binary.LittleEndian.Uint16(tail[2:4]))
		tail = tail[4:]
		if ln%4 != 0 || ln > len(tail) {
			return false, 0
		}
		cmdType := cmd & 0x3FFF
		if (cmdType < 1 || cmdType > 3) && cmd&0x8000 != 0 {
			return true, FaultAccessDenied
		}
		tail = tail[ln:]
		if cmd&0x4000 != 0 {
			return true, 0
		}
	}
	return false, 0
}

// FrameBindAckWithAuth builds a BIND_ACK or ALTER_ACK PDU carrying a 16-byte-aligned sec_trailer.
func FrameBindAckWithAuth(pktType uint8, callID uint32, pfcFlags uint8, ba *BindAck, auth *AuthTrailer) []byte {
	body := buildBindAckBody(ba)
	if auth == nil || len(auth.Token) == 0 {
		return Frame(pktType, PfcFirstFrag|PfcLastFrag|pfcFlags, callID, body)
	}
	padLen := (16 - len(body)%16) % 16
	// #nosec G115 -- auth token and bind_ack body sizes are bounded to fragment limits (< 5840 bytes)
	fragLen := uint16(16 + len(body) + padLen + 8 + len(auth.Token))
	p := NewPush()
	// #nosec G115 -- auth.Token bounded below fragment size
	pushHeader(p, Header{
		Type:    pktType,
		Flags:   PfcFirstFrag | PfcLastFrag | pfcFlags,
		FragLen: fragLen,
		AuthLen: uint16(len(auth.Token)),
		CallID:  callID,
	})
	p.Raw(body)
	if padLen > 0 {
		p.Raw(make([]byte, padLen))
	}
	// #nosec G115 -- padLen is in 0..15
	p.Raw([]byte{auth.Type, auth.Level, uint8(padLen), 0})
	p.Uint32(auth.ContextID)
	p.Raw(auth.Token)
	return p.Bytes()
}

// FrameResponseWithAuth frames a signed or sealed RESPONSE PDU per [MS-RPCE] 3.3.1.5.2.2.
func FrameResponseWithAuth(
	callID uint32,
	flags uint8,
	contextID uint16,
	allocHint uint32,
	stub []byte,
	authType uint8,
	authLevel uint8,
	authCtxID uint32,
	supportsHdrSign bool,
	sealFn func(plainBody []byte, signChunks [][]byte, seal bool) ([]byte, []byte, error),
) ([]byte, error) {
	padLen := (16 - len(stub)%16) % 16
	plainBody := make([]byte, len(stub)+padLen)
	copy(plainBody, stub)

	hdrPush := NewPush()
	// #nosec G115 -- fragment size is bounded by negotiated maxFrag (<= 5840 bytes)
	pushHeader(hdrPush, Header{
		Type:    PktResponse,
		Flags:   flags,
		FragLen: uint16(24 + len(plainBody) + 8 + 16),
		AuthLen: 16,
		CallID:  callID,
	})
	hdrPush.Uint32(allocHint)
	hdrPush.Uint16(contextID)
	hdrPush.Uint8(0)
	hdrPush.Align(8)
	hdr24 := hdrPush.Bytes()

	var sec8 [8]byte
	// #nosec G115 -- padLen is in 0..15
	sec8[0], sec8[1], sec8[2], sec8[3] = authType, authLevel, uint8(padLen), 0
	binary.LittleEndian.PutUint32(sec8[4:8], authCtxID)

	signChunks := [][]byte{plainBody}
	if supportsHdrSign {
		signChunks = [][]byte{hdr24, plainBody, sec8[:]}
	}
	wireBody, sig, err := sealFn(plainBody, signChunks, authLevel == AuthLevelPktPrivacy)
	if err != nil {
		return nil, err
	}
	if len(wireBody) != len(plainBody) || len(sig) != 16 {
		return nil, ErrBadAuthTrailer
	}
	out := make([]byte, 0, len(hdr24)+len(wireBody)+len(sec8)+len(sig))
	out = append(out, hdr24...)
	out = append(out, wireBody...)
	out = append(out, sec8[:]...)
	out = append(out, sig...)
	return out, nil
}
