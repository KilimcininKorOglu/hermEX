package ntlm

import (
	"bytes"
	"encoding/binary"
	"time"
)

type authenticateFields struct {
	ntResp     []byte
	domain     string
	user       string
	encSessKey []byte
	flags      uint32
	hasMIC     bool
	mic        [16]byte
	micOffset  int
}

func parseNegotiate(msg []byte) (uint32, error) {
	if len(msg) < 16 || !bytes.Equal(msg[:8], ntlmSignature[:]) {
		return 0, ErrBadMessage
	}
	if binary.LittleEndian.Uint32(msg[8:12]) != msgTypeNegotiate {
		return 0, ErrBadMessage
	}
	return binary.LittleEndian.Uint32(msg[12:16]), nil
}

func selectChallengeFlags(clientFlags uint32) uint32 {
	out := FlagNTLM | FlagExtendedSessionSec | FlagTargetInfo | FlagTargetTypeServer | FlagVersion | FlagAlwaysSign
	if clientFlags&FlagUnicode != 0 {
		out |= FlagUnicode
	} else {
		out |= FlagOEM
	}
	candidates := []uint32{FlagRequestTarget, FlagSign, FlagSeal, FlagKeyExch, Flag128, Flag56}
	for i := range candidates {
		if clientFlags&candidates[i] != 0 {
			out |= candidates[i]
		}
	}
	if out&FlagRequestTarget != 0 {
		out |= FlagTargetTypeServer
	}
	return out
}

func buildTargetInfo(targetName, dnsDomain, dnsComputer string, ts uint64) []byte {
	var buf []byte
	buf = appendAVString(buf, avNbComputer, targetName)
	buf = appendAVString(buf, avNbDomain, targetName)
	buf = appendAVString(buf, avDNSComputer, dnsComputer)
	buf = appendAVString(buf, avDNSDomain, dnsDomain)
	var tsRaw [8]byte
	binary.LittleEndian.PutUint64(tsRaw[:], ts)
	buf = appendAVPair(buf, avTimestamp, tsRaw[:])
	return appendAVPair(buf, avEOL, nil)
}

func appendAVString(dst []byte, id uint16, s string) []byte {
	if s == "" {
		return dst
	}
	return appendAVPair(dst, id, EncodeUTF16LE(s))
}

func appendAVPair(dst []byte, id uint16, val []byte) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, id)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(val))) // #nosec G115 -- AV_PAIR string lengths are short host/domain identifiers
	return append(dst, val...)
}

func windowsTimestampNow() uint64 {
	const winEpochOffset = int64(116444736000000000)
	return uint64(time.Now().UTC().UnixNano()/100 + winEpochOffset) // #nosec G115 -- modern Unix epoch is positive
}

func buildChallengeMessage(flags uint32, challenge [8]byte, targetName string, targetInfo []byte) []byte {
	const headerLen = 56
	var tgtBytes []byte
	if flags&FlagRequestTarget != 0 {
		tgtBytes = encodeChallengeString(flags, targetName)
	}
	tgtOff := uint32(headerLen)
	infoOff := tgtOff + uint32(len(tgtBytes)) // #nosec G115 -- target name length is small host name
	out := make([]byte, 0, headerLen+len(tgtBytes)+len(targetInfo))
	out = append(out, ntlmSignature[:]...)
	out = binary.LittleEndian.AppendUint32(out, msgTypeChallenge)
	out = appendSecBufDesc(out, len(tgtBytes), tgtOff)
	out = binary.LittleEndian.AppendUint32(out, flags)
	out = append(out, challenge[:]...)
	out = append(out, 0, 0, 0, 0, 0, 0, 0, 0) // Reserved
	out = appendSecBufDesc(out, len(targetInfo), infoOff)
	out = append(out, defaultVer[:]...)
	out = append(out, tgtBytes...)
	return append(out, targetInfo...)
}

func encodeChallengeString(flags uint32, s string) []byte {
	if flags&FlagUnicode != 0 {
		return EncodeUTF16LE(s)
	}
	return []byte(s)
}

func appendSecBufDesc(dst []byte, ln int, off uint32) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, uint16(ln)) // #nosec G115 -- NTLM buffer field lengths are bounded below 64 KiB
	dst = binary.LittleEndian.AppendUint16(dst, uint16(ln)) // #nosec G115 -- NTLM buffer field lengths are bounded below 64 KiB
	return binary.LittleEndian.AppendUint32(dst, off)
}

func parseAuthenticate(msg []byte) (authenticateFields, error) {
	var out authenticateFields
	if len(msg) < 64 || !bytes.Equal(msg[:8], ntlmSignature[:]) {
		return out, ErrBadMessage
	}
	if binary.LittleEndian.Uint32(msg[8:12]) != msgTypeAuthenticate {
		return out, ErrBadMessage
	}
	ntRaw, ok1 := readSecBuf(msg, 20)
	domRaw, ok2 := readSecBuf(msg, 28)
	usrRaw, ok3 := readSecBuf(msg, 36)
	sessRaw, ok4 := readSecBuf(msg, 52)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return out, ErrBadMessage
	}
	out.flags = binary.LittleEndian.Uint32(msg[60:64])
	out.ntResp = ntRaw
	out.encSessKey = sessRaw
	out.domain = decodeAuthString(out.flags, domRaw)
	out.user = decodeAuthString(out.flags, usrRaw)
	if clientChallengeHasMIC(ntRaw) && minAuthPayloadOffset(msg) >= 88 {
		out.hasMIC = true
		out.micOffset = 72
		copy(out.mic[:], msg[72:88])
	}
	return out, nil
}

func readSecBuf(msg []byte, descOff int) ([]byte, bool) {
	ln := int(binary.LittleEndian.Uint16(msg[descOff:]))
	off := int(binary.LittleEndian.Uint32(msg[descOff+4:]))
	if ln == 0 {
		return nil, true
	}
	if off < 64 || off > len(msg) || ln > len(msg)-off {
		return nil, false
	}
	return msg[off : off+ln], true
}

func decodeAuthString(flags uint32, b []byte) string {
	if flags&FlagUnicode != 0 {
		return DecodeUTF16LE(b)
	}
	return string(b)
}

func minAuthPayloadOffset(msg []byte) int {
	minOff := len(msg)
	descs := []int{12, 20, 28, 36, 44, 52}
	for i := range descs {
		desc := descs[i]
		ln := int(binary.LittleEndian.Uint16(msg[desc:]))
		off := int(binary.LittleEndian.Uint32(msg[desc+4:]))
		if ln > 0 && off < minOff {
			minOff = off
		}
	}
	return minOff
}

func clientChallengeHasMIC(ntResp []byte) bool {
	if len(ntResp) < 44 {
		return false
	}
	av := ntResp[44:]
	for len(av) >= 4 {
		id := binary.LittleEndian.Uint16(av[0:2])
		ln := int(binary.LittleEndian.Uint16(av[2:4]))
		if len(av) < 4+ln {
			return false
		}
		if id == avEOL {
			return false
		}
		if id == avFlags && ln >= 4 {
			flags := binary.LittleEndian.Uint32(av[4:8])
			return flags&avFlagMIC != 0
		}
		av = av[4+ln:]
	}
	return false
}
