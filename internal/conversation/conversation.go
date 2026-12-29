// Package conversation derives the stable conversation identity that groups a
// mail thread, shared by every protocol that exposes a conversation view
// (ActiveSync ConversationId/Index, EWS FindConversation/GetConversationItems).
// Keeping one derivation means the same message always resolves to the same
// conversation id regardless of the protocol a client uses.
package conversation

import (
	"crypto/rand"
	// #nosec G501 -- MD5 derives a fixed 16-byte conversation id, the GUID width; it authenticates nothing
	"crypto/md5"
	stdmime "mime"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mime"
)

// ID derives a stable 16-byte conversation id for a message from its wire form.
// The MD5 is an id derivation (a fixed 16-byte digest, the GUID width), not a
// security hash.
func ID(raw []byte) []byte {
	h := mime.ParseStructure(raw).Header()
	return IDFromParts(h.Get("References"), h.Get("In-Reply-To"), h.Get("Message-Id"), h.Get("Subject"))
}

// IDFromParts derives the same id as ID from a message's threading fields once
// they are already in hand, so a caller holding the stored PR_INTERNET_REFERENCES,
// PR_IN_REPLY_TO_ID and PR_INTERNET_MESSAGE_ID properties can group a mailbox
// without reading every message's wire form back. Both entry points run the one
// derivation below, so a message resolves to the same id whichever of them the
// protocol reaches it through.
func IDFromParts(references, inReplyTo, messageID, subject string) []byte {
	// #nosec G401 -- MD5 derives a fixed 16-byte conversation id, the GUID width; it authenticates nothing
	sum := md5.Sum([]byte(rootKey(references, inReplyTo, messageID, subject)))
	return sum[:]
}

// Resolve returns a message's conversation id: the stored PidTagConversationId
// when the message carries one, which import took from its Thread-Index header
// when it had one, else the id derived from its threading fields. Every protocol
// resolves the id here, so MAPI, ActiveSync and EWS name a message's conversation
// by the same id.
func Resolve(stored []byte, references, inReplyTo, messageID, subject string) []byte {
	if len(stored) == 16 {
		return stored
	}
	return IDFromParts(references, inReplyTo, messageID, subject)
}

// Index builds the 22-byte PidTagConversationIndex header (MS-OXOMSG 2.2.1.3): a
// reserved 0x01 byte, the delivery time as the high 40 bits of a FILETIME written
// big-endian, and the 16-byte conversation GUID. Reply-chain child blocks are not
// reconstructed (hermEX stores no chain), so a root index is emitted per message.
func Index(convID []byte, when time.Time) []byte {
	ft := mapi.UnixToNTTime(when) >> 24 // the high 40 bits of the FILETIME
	idx := make([]byte, 0, 22)
	idx = append(idx, 0x01)
	// #nosec G115 -- a deliberate big-endian split of the wider value
	idx = append(idx, byte(ft>>32), byte(ft>>24), byte(ft>>16), byte(ft>>8), byte(ft))
	idx = append(idx, convID...)
	return idx
}

// ChildIndex appends one 5-byte response block to parentIndex for a reply
// posted at when (MS-OXOMSG 2.2.1.3 / MS-OXOPOST 3.1.4.4). If parentIndex is
// shorter than the 22-byte header, a fresh header is synthesized first.
func ChildIndex(parentIndex []byte, when time.Time) []byte {
	base := parentIndex
	if len(base) < 22 {
		base = Index(IDFromParts("", "", "", ""), when)
	}
	headerFT := (uint64(base[1])<<56 | uint64(base[2])<<48 | uint64(base[3])<<40 | uint64(base[4])<<32 | uint64(base[5])<<24)
	curFT := mapi.UnixToNTTime(when)
	var delta uint64
	if curFT > headerFT {
		delta = curFT - headerFT
	}
	timeDelta := encodeDeltaBlock(delta)
	var rnd [1]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		// #nosec G115 -- intentionally takes low 8 bits of timestamp for conversation random byte
		rnd[0] = byte(when.UnixNano())
	}
	seq := ((len(base) - 22) / 5) & 0x0f
	// #nosec G115 -- seq is bounded 0..15 by &0x0f and rnd[0] high nibble fits in 4 bits
	tail := (rnd[0] & 0xf0) | byte(seq)
	out := make([]byte, len(base)+5)
	copy(out, base)
	out[len(base)] = byte(timeDelta >> 24)
	// #nosec G115 -- serializes 24-bit big-endian timeDelta bytes per [MS-OXOMSG]
	out[len(base)+1] = byte(timeDelta >> 16)
	// #nosec G115 -- serializes 24-bit big-endian timeDelta bytes per [MS-OXOMSG]
	out[len(base)+2] = byte(timeDelta >> 8)
	// #nosec G115 -- serializes 24-bit big-endian timeDelta bytes per [MS-OXOMSG]
	out[len(base)+3] = byte(timeDelta)
	out[len(base)+4] = tail
	return out
}

func encodeDeltaBlock(delta uint64) uint32 {
	low := delta >> 18
	if low <= 0x7fffffff {
		// #nosec G115 -- bounded to 31 bits by guard above
		return uint32(low)
	}
	high := (delta >> 23) & 0x7fffffff
	// #nosec G115 -- masked to 31 bits and sets DeltaCode MSB
	return uint32(0x80000000 | high)
}

// rootKey resolves a message's thread root: the first (oldest) Message-ID in
// References, else In-Reply-To, else the message's own Message-ID, else the
// normalized subject. Every reply in a thread carries the same root in References,
// so the whole thread resolves to one key.
//
// The subject is RFC 2047 decoded before it is normalized. A caller reading the
// wire form holds the header verbatim while a caller reading the stored subject
// property holds it already decoded, and both must reach the same key for the same
// message.
func rootKey(references, inReplyTo, messageID, subject string) string {
	if refs := strings.Fields(references); len(refs) > 0 {
		return refs[0]
	}
	if irt := strings.TrimSpace(inReplyTo); irt != "" {
		return irt
	}
	if mid := strings.TrimSpace(messageID); mid != "" {
		return mid
	}
	return "subject:" + NormalizeSubject(decodeHeaderWord(subject))
}

// decodeHeaderWord decodes RFC 2047 encoded-words in a header value, leaving
// plain text unchanged.
func decodeHeaderWord(s string) string {
	if d, err := (&stdmime.WordDecoder{}).DecodeHeader(s); err == nil {
		return d
	}
	return s
}

// NormalizeSubject lowercases a subject and strips leading reply and forward
// prefixes so a thread without References still groups by its base topic.
func NormalizeSubject(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for {
		switch {
		case strings.HasPrefix(s, "re:"):
			s = strings.TrimSpace(s[3:])
		case strings.HasPrefix(s, "fwd:"):
			s = strings.TrimSpace(s[4:])
		case strings.HasPrefix(s, "fw:"):
			s = strings.TrimSpace(s[3:])
		default:
			return s
		}
	}
}
