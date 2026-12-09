package ntlm

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMD4RFC1320Vectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"},
	}
	for i := range cases {
		tc := cases[i]
		got := MD4Sum([]byte(tc.in))
		if hex.EncodeToString(got[:]) != tc.want {
			t.Fatalf("MD4(%q) = %x, want %s", tc.in, got, tc.want)
		}
	}
}

func TestMSNLMP424Vectors(t *testing.T) {
	ntHash := NTHash("Password")
	respKey := ComputeNTOWFv2(ntHash, "User", "Domain")
	if got := hex.EncodeToString(respKey[:]); got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2 = %s, want 0c868a403bfd7a93a3001ef22ef02e3f", got)
	}

	var sessKey [16]byte
	copy(sessKey[:], mustHex(t, "c5dad2544fc9799094ce1ce90bc9d03e"))
	baseKey := mustHex(t, "8de40ccadbc14a82f15cb0ad0de95ca3")
	plainSess := rc4Oneshot(baseKey, sessKey[:])

	ctx := ServerContext{state: 2, flags: Flag128 | FlagKeyExch | FlagExtendedSessionSec | FlagSign | FlagSeal}
	var rndKey [16]byte
	copy(rndKey[:], plainSess)
	ctx.clientSign = deriveSubKey(rndKey, "session key to client-to-server signing key magic constant\x00")
	cSeal := sealSubKey(rndKey, "session key to client-to-server sealing key magic constant\x00", ctx.flags)
	if hex.EncodeToString(ctx.clientSign[:]) != "4788dc861b4782f35d43fd98fe1a2d39" {
		t.Fatalf("ClientSignKey = %x", ctx.clientSign)
	}
	if hex.EncodeToString(cSeal) != "59f600973cc4960a25480a7c196e4c58" {
		t.Fatalf("ClientSealKey = %x", cSeal)
	}

	ctx.clientSeal = newRC4Stream(cSeal)
	sealed := mustHex(t, "54e50165bf1936dc996020c1811b0f06fb5f")
	sig := mustHex(t, "010000007fb38ec5c55d497600000000")
	plain, err := ctx.UnsealAndVerify(sealed, sig, true, func(p []byte) [][]byte { return [][]byte{p} })
	if err != nil {
		t.Fatalf("UnsealAndVerify: %v", err)
	}
	if want := EncodeUTF16LE("Plaintext"); !bytes.Equal(plain, want) {
		t.Fatalf("plaintext = %x, want %x", plain, want)
	}
}

func buildTestType1(flags uint32) []byte {
	b := append([]byte(nil), ntlmSignature[:]...)
	b = binary.LittleEndian.AppendUint32(b, msgTypeNegotiate)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = appendSecBufDesc(b, 0, 0)
	b = appendSecBufDesc(b, 0, 0)
	return append(b, defaultVer[:]...)
}

func buildTestType3(t *testing.T, type1, type2 []byte, user, domain, password string, flags uint32) ([]byte, *rc4Stream, [16]byte, *rc4Stream, [16]byte) {
	t.Helper()
	var challenge [8]byte
	copy(challenge[:], type2[24:32])
	tiLen := int(binary.LittleEndian.Uint16(type2[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(type2[44:48]))
	tInfo := addMICFlagAV(type2[tiOff : tiOff+tiLen])

	temp := make([]byte, 0, 28+len(tInfo)+4)
	temp = append(temp, 1, 1, 0, 0, 0, 0, 0, 0)
	temp = append(temp, make([]byte, 8)...)
	temp = append(temp, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, tInfo...)
	temp = append(temp, 0, 0, 0, 0)

	respKey := ComputeNTOWFv2(NTHash(password), user, domain)
	proof := hmacMD5(respKey[:], challenge[:], temp)
	ntResp := append(proof[:], temp...)
	baseKey := hmacMD5(respKey[:], proof[:])
	exportKey := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	encSess := rc4Oneshot(baseKey[:], exportKey[:])

	domB, usrB := EncodeUTF16LE(domain), EncodeUTF16LE(user)
	off := uint32(88)
	msg := make([]byte, 0, 256)
	msg = append(msg, ntlmSignature[:]...)
	msg = binary.LittleEndian.AppendUint32(msg, msgTypeAuthenticate)
	msg = appendSecBufDesc(msg, 0, off)
	msg = appendSecBufDesc(msg, len(ntResp), off)
	off += uint32(len(ntResp))
	msg = appendSecBufDesc(msg, len(domB), off)
	off += uint32(len(domB))
	msg = appendSecBufDesc(msg, len(usrB), off)
	off += uint32(len(usrB))
	msg = appendSecBufDesc(msg, 0, off)
	msg = appendSecBufDesc(msg, len(encSess), off)
	msg = binary.LittleEndian.AppendUint32(msg, flags)
	msg = append(msg, defaultVer[:]...)
	msg = append(msg, make([]byte, 16)...)
	msg = append(msg, ntResp...)
	msg = append(msg, domB...)
	msg = append(msg, usrB...)
	msg = append(msg, encSess...)
	mic := hmacMD5(exportKey[:], type1, type2, msg)
	copy(msg[72:88], mic[:])

	cSign := deriveSubKey(exportKey, "session key to client-to-server signing key magic constant\x00")
	cSeal := newRC4Stream(sealSubKey(exportKey, "session key to client-to-server sealing key magic constant\x00", flags))
	sSign := deriveSubKey(exportKey, "session key to server-to-client signing key magic constant\x00")
	sSeal := newRC4Stream(sealSubKey(exportKey, "session key to server-to-client sealing key magic constant\x00", flags))
	return msg, cSeal, cSign, sSeal, sSign
}

func addMICFlagAV(src []byte) []byte {
	var out []byte
	for len(src) >= 4 {
		id := binary.LittleEndian.Uint16(src[0:2])
		ln := int(binary.LittleEndian.Uint16(src[2:4]))
		if id == avEOL {
			var fv [4]byte
			binary.LittleEndian.PutUint32(fv[:], avFlagMIC)
			out = appendAVPair(out, avFlags, fv[:])
			return appendAVPair(out, avEOL, nil)
		}
		out = append(out, src[:4+ln]...)
		src = src[4+ln:]
	}
	return appendAVPair(out, avEOL, nil)
}

func TestServerHandshakeAndSealVerify(t *testing.T) {
	flags := FlagUnicode | FlagRequestTarget | FlagSign | FlagSeal | FlagNTLM | FlagAlwaysSign | FlagExtendedSessionSec | FlagVersion | Flag128 | FlagKeyExch | Flag56
	srv := &ServerContext{}
	t1 := buildTestType1(flags)
	t2, err := srv.Negotiate(t1, "HERMEX", "hermex.test", "mail.hermex.test")
	if err != nil {
		t.Fatalf("Negotiate: %v", err)
	}
	t3, cSeal, cSign, sSeal, sSign := buildTestType3(t, t1, t2, "alice@hermex.test", "HERMEX", "SecretPass!1", srv.Flags())

	wrongUser, err := srv.Authenticate(t3, func(user, domain string) ([][16]byte, error) {
		return [][16]byte{NTHash("WrongPass")}, nil
	})
	if err == nil || wrongUser != "" {
		t.Fatalf("Authenticate succeeded with wrong password: user=%q err=%v", wrongUser, err)
	}

	gotUser, err := srv.Authenticate(t3, func(user, domain string) ([][16]byte, error) {
		return [][16]byte{NTHash("SecretPass!1")}, nil
	})
	if err != nil || gotUser != "alice@hermex.test" || !srv.Authenticated() {
		t.Fatalf("Authenticate = (%q, %v), auth=%v", gotUser, err, srv.Authenticated())
	}

	verifySealRoundTrip(t, srv, cSeal, cSign, sSeal, sSign)
}

func verifySealRoundTrip(t *testing.T, srv *ServerContext, cSeal *rc4Stream, cSign [16]byte, sSeal *rc4Stream, sSign [16]byte) {
	t.Helper()
	msg := []byte("hello RPC body")
	sealed := append([]byte(nil), msg...)
	cSeal.xorKeyStream(sealed, msg)
	sig := makeSignature(srv.Flags(), cSign, cSeal, 0, [][]byte{msg})
	got, err := srv.UnsealAndVerify(sealed, sig, true, func(p []byte) [][]byte { return [][]byte{p} })
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("UnsealAndVerify = (%q, %v)", got, err)
	}
	if replayPlain, err := srv.UnsealAndVerify(sealed, sig, true, func(p []byte) [][]byte { return [][]byte{p} }); err == nil {
		t.Fatalf("replayed packet accepted: %x", replayPlain)
	}

	reply := []byte("reply RPC body")
	sSealed, sSig, err := srv.SealAndSign(reply, [][]byte{reply}, true)
	if err != nil {
		t.Fatalf("SealAndSign: %v", err)
	}
	cPlain := make([]byte, len(sSealed))
	sSeal.xorKeyStream(cPlain, sSealed)
	if err := verifySignature(srv.Flags(), sSign, sSeal, 0, [][]byte{cPlain}, sSig); err != nil {
		t.Fatalf("client verify server reply: %v", err)
	}
}

func buildTestSPNEGOInit(t *testing.T, mechTok []byte) []byte {
	t.Helper()
	initBody, err := asn1.Marshal(spnegoNegTokenInit{
		MechTypes: []asn1.ObjectIdentifier{oidNTLMSSP},
		MechToken: mechTok,
	})
	if err != nil {
		t.Fatalf("marshal NegTokenInit: %v", err)
	}
	mechBytes, err := asn1.Marshal(oidSPNEGO)
	if err != nil {
		t.Fatalf("marshal SPNEGO OID: %v", err)
	}
	negTokCtx0, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: initBody})
	if err != nil {
		t.Fatalf("marshal [0] NegTokenInit: %v", err)
	}
	initTok, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassApplication,
		Tag:        0,
		IsCompound: true,
		Bytes:      append(mechBytes, negTokCtx0...),
	})
	if err != nil {
		t.Fatalf("marshal application wrap: %v", err)
	}
	return initTok
}

func TestSPNEGOWrapUnwrap(t *testing.T) {
	t1 := buildTestType1(FlagUnicode | FlagNTLM | FlagExtendedSessionSec)
	initTok := buildTestSPNEGOInit(t, t1)
	inner, isSPNEGO := UnwrapSPNEGO(initTok)
	if !isSPNEGO || !bytes.Equal(inner, t1) {
		t.Fatalf("UnwrapSPNEGO(NegTokenInit) = (%x, %v), want (%x, true)", inner, isSPNEGO, t1)
	}
	raw, isSPNEGO := UnwrapSPNEGO(t1)
	if isSPNEGO || !bytes.Equal(raw, t1) {
		t.Fatalf("UnwrapSPNEGO(raw) = (%x, %v), want raw false", raw, isSPNEGO)
	}

	srv := &ServerContext{}
	t2, err := srv.Negotiate(inner, "HERMEX", "hermex.test", "mail.hermex.test")
	if err != nil {
		t.Fatalf("Negotiate: %v", err)
	}
	wrappedT2, err := WrapSPNEGOChallenge(t2)
	if err != nil {
		t.Fatalf("WrapSPNEGOChallenge: %v", err)
	}
	unwrappedT2, isSPNEGO := UnwrapSPNEGO(wrappedT2)
	if !isSPNEGO || !bytes.Equal(unwrappedT2, t2) {
		t.Fatalf("UnwrapSPNEGO(NegTokenResp) = (%x, %v)", unwrappedT2, isSPNEGO)
	}
}
