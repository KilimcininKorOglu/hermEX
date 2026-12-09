package rpchttp

import (
	"strings"

	"hermex/internal/ndr"
	"hermex/internal/ntlm"
)

type rpcSecState struct {
	authType          uint8
	level             uint8
	ctxID             uint32
	isSPNEGO          bool
	supportsHdrSign   bool
	authenticated     bool
	failed            bool
	ctx               *ntlm.ServerContext
}

func supportedRPCAuth(authType, level uint8) bool {
	if authType != ndr.AuthTypeNTLMSSP && authType != ndr.AuthTypeGSSNegot {
		return false
	}
	return level == ndr.AuthLevelConnect || level == ndr.AuthLevelPktIntg || level == ndr.AuthLevelPktPrivacy
}

func (d *Dispatcher) finishBindAuth(sess *Session, pdu *ndr.PDU, ackType uint8, ba *ndr.BindAck) [][]byte {
	tr := pdu.Auth
	if tr == nil || len(tr.Token) == 0 {
		return [][]byte{ndr.Frame(ackType, ndr.PfcFirstFrag|ndr.PfcLastFrag, pdu.Header.CallID, ndrFrameBindAckBody(ba))}
	}
	if !supportedRPCAuth(tr.Type, tr.Level) {
		return [][]byte{ndr.FrameBindNak(pdu.Header.CallID, ndr.BindNakReasonNotSpecified)}
	}
	inner, isSPNEGO := ntlm.UnwrapSPNEGO(tr.Token)
	if len(inner) == 0 {
		return [][]byte{ndr.FrameBindNak(pdu.Header.CallID, ndr.BindNakReasonNotSpecified)}
	}
	if ackType == ndr.PktAlterAck && sess.rpcSec != nil && sess.rpcSec.ctx != nil && !sess.rpcSec.authenticated {
		return d.finishAlterAuthenticate(sess, pdu.Header.CallID, ba, tr, inner, isSPNEGO)
	}
	return d.startBindNegotiate(sess, pdu, ackType, ba, tr, inner, isSPNEGO)
}

func ndrFrameBindAckBody(ba *ndr.BindAck) []byte {
	// Extract the body from FrameBindAck cleanly without duplicating layout.
	full := ndr.FrameBindAck(0, ba)
	return full[16:]
}

func (d *Dispatcher) startBindNegotiate(sess *Session, pdu *ndr.PDU, ackType uint8, ba *ndr.BindAck, tr *ndr.AuthTrailer, inner []byte, isSPNEGO bool) [][]byte {
	srv := &ntlm.ServerContext{}
	target := d.ntlmTargetName()
	challenge, err := srv.Negotiate(inner, target, target, target)
	if err != nil {
		return [][]byte{ndr.FrameBindNak(pdu.Header.CallID, ndr.BindNakReasonNotSpecified)}
	}
	hdrSign := (pdu.Header.Flags&ndr.PfcSupportHeaderSign != 0) && tr.Level >= ndr.AuthLevelPktIntg
	sess.rpcSec = &rpcSecState{
		authType:        tr.Type,
		level:           tr.Level,
		ctxID:           tr.ContextID,
		isSPNEGO:        isSPNEGO,
		supportsHdrSign: hdrSign,
		ctx:             srv,
	}
	tok, ok := wrapRPCServerToken(challenge, isSPNEGO)
	if !ok {
		return [][]byte{ndr.FrameBindNak(pdu.Header.CallID, ndr.BindNakReasonNotSpecified)}
	}
	var flags uint8
	if hdrSign {
		flags |= ndr.PfcSupportHeaderSign
	}
	return [][]byte{ndr.FrameBindAckWithAuth(ackType, pdu.Header.CallID, flags, ba, &ndr.AuthTrailer{
		Type:      tr.Type,
		Level:     tr.Level,
		ContextID: tr.ContextID,
		Token:     tok,
	})}
}

func (d *Dispatcher) finishAlterAuthenticate(sess *Session, callID uint32, ba *ndr.BindAck, tr *ndr.AuthTrailer, inner []byte, isSPNEGO bool) [][]byte {
	if err := d.completeNTLMAuth(sess, inner); err != nil {
		return [][]byte{ndr.FrameBindNak(callID, ndr.BindNakReasonNotSpecified)}
	}
	var outTok []byte
	if isSPNEGO {
		tok, err := ntlm.WrapSPNEGOAcceptComplete()
		if err != nil {
			return [][]byte{ndr.FrameBindNak(callID, ndr.BindNakReasonNotSpecified)}
		}
		outTok = tok
	}
	var flags uint8
	if sess.rpcSec.supportsHdrSign {
		flags |= ndr.PfcSupportHeaderSign
	}
	return [][]byte{ndr.FrameBindAckWithAuth(ndr.PktAlterAck, callID, flags, ba, &ndr.AuthTrailer{
		Type:      tr.Type,
		Level:     tr.Level,
		ContextID: tr.ContextID,
		Token:     outTok,
	})}
}

func wrapRPCServerToken(challenge []byte, isSPNEGO bool) ([]byte, bool) {
	if !isSPNEGO {
		return challenge, true
	}
	tok, err := ntlm.WrapSPNEGOChallenge(challenge)
	return tok, err == nil
}

func (d *Dispatcher) ntlmTargetName() string {
	if d.serverName != "" {
		return d.serverName
	}
	return "hermEX"
}

func (d *Dispatcher) handleAuth3(sess *Session, pdu *ndr.PDU) [][]byte {
	if sess.rpcSec == nil || sess.rpcSec.ctx == nil || pdu.Auth == nil {
		return [][]byte{ndr.FrameFault(pdu.Header.CallID, 0, ndr.FaultAccessDenied)}
	}
	if pdu.Auth.ContextID != sess.rpcSec.ctxID || pdu.Auth.Level != sess.rpcSec.level {
		sess.rpcSec.failed = true
		return [][]byte{ndr.FrameFault(pdu.Header.CallID, 0, ndr.FaultAccessDenied)}
	}
	inner, unwrappedOK := ntlm.UnwrapSPNEGO(pdu.Auth.Token)
	if len(inner) == 0 && !unwrappedOK {
		inner = pdu.Auth.Token
	}
	if err := d.completeNTLMAuth(sess, inner); err != nil {
		sess.rpcSec.failed = true
		return [][]byte{ndr.FrameFault(pdu.Header.CallID, 0, ndr.FaultAccessDenied)}
	}
	return nil
}

func (d *Dispatcher) completeNTLMAuth(sess *Session, type3 []byte) error {
	lookup := func(user, domain string) ([][16]byte, error) {
		if !ntlmIdentityMatchesSession(sess.User, user, domain, d.ntlmTargetName()) {
			return nil, ntlm.ErrAuthFailed
		}
		return d.candidateNTHashes(sess)
	}
	if username, err := sess.rpcSec.ctx.Authenticate(type3, lookup); err != nil || username == "" {
		return ntlm.ErrAuthFailed
	}
	sess.rpcSec.authenticated = true
	return nil
}

func (d *Dispatcher) candidateNTHashes(sess *Session) ([][16]byte, error) {
	var out [][16]byte
	sess.secMu.Lock()
	if sess.ephemeralNTHash != nil {
		out = append(out, *sess.ephemeralNTHash)
	}
	sess.secMu.Unlock()
	if d.ntHashes != nil && sess.User != "" {
		dbHashes, err := d.ntHashes.NTHashes(sess.User)
		if err != nil {
			return nil, err
		}
		out = append(out, dbHashes...)
	}
	return out, nil
}

func ntlmIdentityMatchesSession(sessUser, ntlmUser, ntlmDomain, targetServer string) bool {
	sNorm := strings.ToLower(strings.TrimSpace(sessUser))
	uNorm := strings.ToLower(strings.TrimSpace(ntlmUser))
	if sNorm == "" || uNorm == "" {
		return false
	}
	if strings.Contains(uNorm, "@") {
		return uNorm == sNorm
	}
	return ntlmShortUserMatchesDomain(sNorm, uNorm, strings.ToLower(strings.TrimSpace(ntlmDomain)), targetServer)
}

func ntlmShortUserMatchesDomain(sNorm, uNorm, dNorm, targetServer string) bool {
	sLocal, sDom, ok := strings.Cut(sNorm, "@")
	if !ok || uNorm != sLocal {
		return false
	}
	shortDom, extra, hasDot := strings.Cut(sDom, ".")
	if extra == "" && hasDot {
		return false
	}
	return dNorm == "" || dNorm == sDom || dNorm == shortDom || strings.EqualFold(dNorm, targetServer)
}

func (d *Dispatcher) unprotectRequest(sess *Session, pdu *ndr.PDU) ([]byte, uint32) {
	sec := sess.rpcSec
	if sec == nil {
		return stripRequestVT(pdu.Request.Stub)
	}
	if !sec.authenticated || sec.failed {
		return nil, ndr.FaultAccessDenied
	}
	if sec.level < ndr.AuthLevelPktIntg {
		return stripRequestVT(pdu.Request.Stub)
	}
	return d.unsealSignedRequest(sec, pdu)
}

func (d *Dispatcher) unsealSignedRequest(sec *rpcSecState, pdu *ndr.PDU) ([]byte, uint32) {
	if pdu.Auth == nil || pdu.Auth.ContextID != sec.ctxID || pdu.Auth.Level != sec.level {
		sec.failed = true
		return nil, ndr.FaultAccessDenied
	}
	plainBody, err := sec.ctx.UnsealAndVerify(pdu.BodyRaw, pdu.Auth.Token, sec.level == ndr.AuthLevelPktPrivacy, func(plain []byte) [][]byte {
		if sec.supportsHdrSign {
			return [][]byte{pdu.HeaderRaw, plain, pdu.SecTrailerRaw}
		}
		return [][]byte{plain}
	})
	if err != nil || int(pdu.Auth.PadLen) > len(plainBody) {
		sec.failed = true
		return nil, ndr.FaultAccessDenied
	}
	return stripRequestVT(plainBody[:len(plainBody)-int(pdu.Auth.PadLen)])
}

func stripRequestVT(stub []byte) ([]byte, uint32) {
	clean, status := ndr.StripVerificationTrailer(stub)
	if status != 0 {
		return nil, status
	}
	return clean, 0
}

func frameSessionResponses(sess *Session, callID uint32, contextID uint16, stub []byte, maxFrag int) [][]byte {
	sec := sess.rpcSec
	if sec == nil || !sec.authenticated || sec.level < ndr.AuthLevelPktIntg {
		return fragmentResponse(callID, contextID, stub, maxFrag)
	}
	// #nosec G115 -- stub lengths fit within bounded RPC message limits
	total := uint32(len(stub))
	chunk := max(maxFrag-64, 16)
	chunk &^= 15
	sealChunk := func(plainBody []byte, signChunks [][]byte, seal bool) ([]byte, []byte, error) {
		return sec.ctx.SealAndSign(plainBody, signChunks, seal)
	}
	if len(stub) == 0 {
		pdu, err := ndr.FrameResponseWithAuth(callID, ndr.PfcFirstFrag|ndr.PfcLastFrag, contextID, 0, nil, sec.authType, sec.level, sec.ctxID, sec.supportsHdrSign, sealChunk)
		if err != nil {
			return [][]byte{ndr.FrameFault(callID, contextID, ndr.FaultProtoError)}
		}
		return [][]byte{pdu}
	}
	var out [][]byte
	for off := 0; off < len(stub); off += chunk {
		end := min(off+chunk, len(stub))
		flags := fragmentFlags(off, end, len(stub))
		pdu, err := ndr.FrameResponseWithAuth(callID, flags, contextID, total, stub[off:end], sec.authType, sec.level, sec.ctxID, sec.supportsHdrSign, sealChunk)
		if err != nil {
			return [][]byte{ndr.FrameFault(callID, contextID, ndr.FaultProtoError)}
		}
		out = append(out, pdu)
	}
	return out
}

func fragmentFlags(off, end, total int) uint8 {
	var flags uint8
	if off == 0 {
		flags |= ndr.PfcFirstFrag
	}
	if end == total {
		flags |= ndr.PfcLastFrag
	}
	return flags
}
