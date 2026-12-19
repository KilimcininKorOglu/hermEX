package ntlm

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- NTLMv2 authentication and session security mandate MD5 per [MS-NLMP]
	"crypto/subtle"
	"encoding/binary"
	"strings"
)

func hmacMD5(key []byte, parts ...[]byte) [16]byte {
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

// ComputeNTOWFv2 calculates NTOWFv2(Password, User, UserDom) ([MS-NLMP] 3.3.2).
func ComputeNTOWFv2(ntHash [16]byte, user, domain string) [16]byte {
	id := EncodeUTF16LE(strings.ToUpper(user) + domain)
	return hmacMD5(ntHash[:], id)
}

func matchNTLMv2Hashes(hashes [][16]byte, user, domain string, challenge [8]byte, ntResp []byte) ([16]byte, bool) {
	proof := ntResp[:16]
	blob := ntResp[16:]
	var matchedBase [16]byte
	matched := false
	for i := range hashes {
		respKey := ComputeNTOWFv2(hashes[i], user, domain)
		wantProof := hmacMD5(respKey[:], challenge[:], blob)
		if subtle.ConstantTimeCompare(proof, wantProof[:]) == 1 && !matched {
			matchedBase = hmacMD5(respKey[:], proof)
			matched = true
		}
	}
	return matchedBase, matched
}

func deriveExportedKey(flags uint32, baseKey [16]byte, encSessKey []byte) ([16]byte, bool) {
	if flags&FlagKeyExch == 0 {
		return baseKey, true
	}
	if len(encSessKey) != 16 {
		return [16]byte{}, false
	}
	var out [16]byte
	copy(out[:], rc4Oneshot(baseKey[:], encSessKey))
	return out, true
}

func verifyType3MIC(negotiate, challengeMsg, type3 []byte, auth authenticateFields, sessionKey [16]byte) error {
	if !auth.hasMIC {
		return nil
	}
	zeroed := append([]byte(nil), type3...)
	copy(zeroed[auth.micOffset:auth.micOffset+16], make([]byte, 16))
	want := hmacMD5(sessionKey[:], negotiate, challengeMsg, zeroed)
	if subtle.ConstantTimeCompare(auth.mic[:], want[:]) != 1 {
		return ErrAuthFailed
	}
	return nil
}

func deriveSubKey(sessionKey [16]byte, magic string) [16]byte {
	// #nosec G401 -- NTLMv2 SIGNKEY/SEALKEY derivation uses MD5 per [MS-NLMP] 3.4.5
	return md5.Sum(append(append([]byte(nil), sessionKey[:]...), magic...))
}

func sealSubKey(sessionKey [16]byte, magic string, flags uint32) []byte {
	trimmed := sessionKey[:]
	if flags&Flag128 == 0 {
		if flags&Flag56 != 0 {
			trimmed = sessionKey[:7]
		} else {
			trimmed = sessionKey[:5]
		}
	}
	// #nosec G401 -- NTLMv2 SEALKEY derivation uses MD5 per [MS-NLMP] 3.4.5.3
	sum := md5.Sum(append(append([]byte(nil), trimmed...), magic...))
	return sum[:]
}

func makeSignature(flags uint32, signKey [16]byte, sealStream *rc4Stream, seq uint32, signChunks [][]byte) []byte {
	var seqBuf [4]byte
	binary.LittleEndian.PutUint32(seqBuf[:], seq)
	mac := hmac.New(md5.New, signKey[:])
	if _, err := mac.Write(seqBuf[:]); err != nil {
		panic(err)
	}
	for i := range signChunks {
		if _, err := mac.Write(signChunks[i]); err != nil {
			panic(err)
		}
	}
	checksum := mac.Sum(nil)[:8]
	if flags&FlagKeyExch != 0 && sealStream != nil {
		sealed := make([]byte, 8)
		sealStream.xorKeyStream(sealed, checksum)
		checksum = sealed
	}
	sig := make([]byte, 16)
	binary.LittleEndian.PutUint32(sig[0:4], sigVersion1)
	copy(sig[4:12], checksum)
	copy(sig[12:16], seqBuf[:])
	return sig
}

func verifySignature(flags uint32, signKey [16]byte, sealStream *rc4Stream, wantSeq uint32, signChunks [][]byte, sig []byte) error {
	if len(sig) != 16 {
		return ErrBadSignature
	}
	if binary.LittleEndian.Uint32(sig[0:4]) != sigVersion1 {
		return ErrBadSignature
	}
	if binary.LittleEndian.Uint32(sig[12:16]) != wantSeq {
		return ErrBadSignature
	}
	wantSig := makeSignature(flags, signKey, sealStream, wantSeq, signChunks)
	if subtle.ConstantTimeCompare(sig, wantSig) != 1 {
		return ErrBadSignature
	}
	return nil
}
