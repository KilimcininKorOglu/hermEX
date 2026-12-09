package ntlm

import (
	"bytes"
	"encoding/asn1"
)

var (
	oidSPNEGO  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	oidNTLMSSP = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
)

type spnegoNegTokenInitWrap struct {
	Mech        asn1.ObjectIdentifier
	NegTokenIni asn1.RawValue `asn1:"explicit,tag:0"`
}

type spnegoNegTokenInit struct {
	MechTypes   []asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	ReqFlags    asn1.BitString          `asn1:"optional,explicit,tag:1"`
	MechToken   []byte                  `asn1:"optional,explicit,tag:2"`
	MechListMIC []byte                  `asn1:"optional,explicit,tag:3"`
}

type spnegoNegTokenResp struct {
	NegState      asn1.Enumerated       `asn1:"optional,explicit,tag:0"`
	SupportedMech asn1.ObjectIdentifier `asn1:"optional,explicit,tag:1"`
	ResponseToken []byte                `asn1:"optional,explicit,tag:2"`
	MechListMIC   []byte                `asn1:"optional,explicit,tag:3"`
}

// UnwrapSPNEGO extracts an embedded NTLMSSP message when tok is a SPNEGO
// NegTokenInit or NegTokenResp. For raw NTLMSSP tokens it returns (tok, false).
func UnwrapSPNEGO(tok []byte) ([]byte, bool) {
	if len(tok) >= 8 && bytes.Equal(tok[:8], ntlmSignature[:]) {
		return tok, false
	}
	if inner, ok := unwrapNegTokenInit(tok); ok {
		return inner, true
	}
	if inner, ok := unwrapNegTokenResp(tok); ok {
		return inner, true
	}
	return nil, false
}

func unwrapNegTokenInit(tok []byte) ([]byte, bool) {
	if len(tok) == 0 || tok[0] != 0x60 {
		return nil, false
	}
	var wrap spnegoNegTokenInitWrap
	rest, err := asn1.UnmarshalWithParams(tok, &wrap, "application,tag:0")
	if err != nil || len(rest) != 0 || !wrap.Mech.Equal(oidSPNEGO) {
		return nil, false
	}
	var ini spnegoNegTokenInit
	restIni, err := asn1.Unmarshal(wrap.NegTokenIni.Bytes, &ini)
	if err != nil || len(restIni) != 0 {
		return nil, false
	}
	if len(ini.MechToken) >= 8 && bytes.Equal(ini.MechToken[:8], ntlmSignature[:]) {
		return ini.MechToken, true
	}
	return nil, false
}

func unwrapNegTokenResp(tok []byte) ([]byte, bool) {
	var resp spnegoNegTokenResp
	rest, err := asn1.UnmarshalWithParams(tok, &resp, "explicit,tag:1")
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	if len(resp.ResponseToken) >= 8 && bytes.Equal(resp.ResponseToken[:8], ntlmSignature[:]) {
		return resp.ResponseToken, true
	}
	return nil, false
}

// WrapSPNEGOChallenge wraps an NTLM CHALLENGE_MESSAGE inside a SPNEGO
// NegTokenResp (negState = accept-incomplete).
func WrapSPNEGOChallenge(challenge []byte) ([]byte, error) {
	resp := spnegoNegTokenResp{
		NegState:      1, // accept-incomplete
		SupportedMech: oidNTLMSSP,
		ResponseToken: challenge,
	}
	body, err := asn1.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: body})
}

// WrapSPNEGOAcceptComplete encodes a SPNEGO NegTokenResp with negState = accept-completed (0)
// for finishing authentication on ALTER_CONTEXT_RESP.
func WrapSPNEGOAcceptComplete() ([]byte, error) {
	body, err := asn1.Marshal(spnegoNegTokenResp{NegState: 0})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: body})
}
