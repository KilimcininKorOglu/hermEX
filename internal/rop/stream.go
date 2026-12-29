package rop

import (
	"errors"
	"unicode/utf16"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

// errNoStreamProp marks a property that is absent on the object a stream was
// opened over.
var errNoStreamProp = errors.New("rop: stream property not present")

// maxStreamSize caps a single in-memory ROP stream buffer. RopSetStreamSize and
// RopSeekStream take a client uint64 length or offset and grow the buffer to it, so
// without a cap one request reserves multiple gigabytes (an OOM) and a size at or
// above 2^63 wraps int() negative and panics make(). The cap is far above any real
// property or attachment stream.
const maxStreamSize = 1 << 30 // 1 GiB

// streamBuffer holds the shared byte storage for a stream and its clones.
type streamBuffer struct {
	data   []byte
	dirty  bool
	parent *object
	tag    mapi.PropTag
}

// streamState is an open property stream handle referencing a shared buffer and
// maintaining its own seek cursor.
type streamState struct {
	buf      *streamBuffer
	pos      int
	writable bool
}

// stream open-mode write intent: any bit of MAPI_BEST_ACCESS (0x03), ReadWrite
// (0x01), Create (0x02), or BestAccess (0x03), requests write access.
const streamWriteMode uint8 = 0x03

// SeekStream origins ([MS-OXCPRPT] 2.2.2.18 / STREAM_SEEK_*).
const (
	streamSeekSet uint8 = 0 // from the beginning
	streamSeekCur uint8 = 1 // from the current position
	streamSeekEnd uint8 = 2 // from the end
)

// streamBytes renders a property value as its stream byte form: binary verbatim,
// a Unicode string as UTF-16LE, a string8 as its code-page bytes.
func streamBytes(typ mapi.PropType, v any) []byte {
	switch typ {
	case mapi.PtBinary, mapi.PtObject:
		if b, ok := v.([]byte); ok {
			return b
		}
	case mapi.PtUnicode:
		if str, ok := v.(string); ok {
			b := make([]byte, 0, len(str)*2)
			for _, u := range utf16.Encode([]rune(str)) {
				// #nosec G115 -- a deliberate little-endian split of the wider value
				b = append(b, byte(u), byte(u>>8))
			}
			return b
		}
	case mapi.PtString8:
		if str, ok := v.(string); ok {
			return []byte(str)
		}
	}
	return nil
}

// streamData reads the bytes a stream exposes for the property tag on the parent
// object, a message property (via the store) or an opened attachment's
// property bag (e.g. PrAttachDataBin).
func (s *Session) streamData(parent *object, tag mapi.PropTag) ([]byte, error) {
	if parent.kind == kindEmbedded {
		if parent.embedded == nil || parent.embedded.msg == nil {
			return nil, errNoStreamProp
		}
		return streamFrom(parent.embedded.msg.Props, tag)
	}
	if parent.kind == kindAttachment {
		return streamFrom(parent.attachProps, tag)
	}
	if parent.kind == kindAttachWrite && parent.attachW != nil {
		return streamAttachWrite(parent, tag)
	}
	return streamDataFromStore(parent, tag)
}

func streamDataFromStore(parent *object, tag mapi.PropTag) ([]byte, error) {
	if parent.store == nil {
		return nil, errNoStreamProp
	}
	var (
		props mapi.PropertyValues
		err   error
	)
	switch parent.kind {
	case kindMessage:
		props, err = parent.store.GetMessageProperties(parent.messageID, tag)
	case kindFolder:
		props, err = parent.store.GetFolderProperties(parent.folderID, tag)
	case kindLogon:
		if isProtectedStoreProp(tag) {
			return nil, errNoStreamProp
		}
		props, err = parent.store.GetStoreProperties(tag)
	default:
		return nil, errNoStreamProp
	}
	if err != nil {
		return nil, err
	}
	return streamFrom(props, tag)
}

// streamFrom reads one property out of a bag as stream bytes, reporting
// errNoStreamProp when the bag does not carry it.
func streamFrom(props mapi.PropertyValues, tag mapi.PropTag) ([]byte, error) {
	v, ok := props.Get(tag)
	if !ok {
		return nil, errNoStreamProp
	}
	return streamBytes(tag.Type(), v), nil
}

// streamAttachWrite reads a created attachment being filled. Its buffered write
// bag comes first, so a read-mode stream sees the client's own writes before
// SaveChangesAttachment (read-your-writes on a compose attachment). After the
// save the buffer is flushed, to the in-memory compose attachment, or to the
// store row for a persisted one, so both are consulted for a read on a saved
// write handle.
func streamAttachWrite(parent *object, tag mapi.PropTag) ([]byte, error) {
	aw := parent.attachW
	if v, ok := aw.pending.Get(tag); ok {
		return streamBytes(tag.Type(), v), nil
	}
	if aw.inMem != nil {
		if v, ok := aw.inMem.props.Get(tag); ok {
			return streamBytes(tag.Type(), v), nil
		}
	}
	if aw.attachmentID == 0 || parent.store == nil {
		return nil, errNoStreamProp
	}
	props, err := parent.store.GetAttachmentProperties(aw.attachmentID, tag)
	if err != nil {
		return nil, err
	}
	return streamFrom(props, tag)
}

// ropOpenStream handles RopOpenStream ([MS-OXCPRPT] 2.2.2.14): it snapshots the
// property's bytes into a stream object and returns the stream size. A write
// open-mode over a writable parent (a created attachment, or a message being
// composed or edited) opens a writable stream seeded with the property's current
// bytes; a read open-mode, or any mode over a read-only parent, opens a read-only
// snapshot.
func (s *Session) ropOpenStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, e1 := p.Uint8() // OutputHandleIndex
	proptag, e2 := p.Uint32()
	mode, e3 := p.Uint8() // OpenModeFlags
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	parent := s.get(handleAt(handles, hindex))
	if parent == nil {
		writeErr(out, ropOpenStream, ohindex, ecError)
		return true
	}
	tag := mapi.PropTag(proptag)

	var st *streamState
	var initLen int
	if mode&streamWriteMode != 0 && isStreamWritable(parent) {
		if !s.authorizeStreamWrite(out, parent, tag, ohindex) {
			return true
		}
		initData := s.writeStreamInitial(parent, tag)
		initLen = len(initData)
		st = &streamState{
			buf:      &streamBuffer{data: initData, parent: parent, tag: tag},
			writable: true,
		}
	} else {
		data, err := s.streamData(parent, tag)
		if err != nil {
			writeErr(out, ropOpenStream, ohindex, ecNotFound)
			return true
		}
		initLen = len(data)
		st = &streamState{buf: &streamBuffer{data: data}}
	}
	h := s.alloc(&object{kind: kindStream, stream: st})
	setHandle(handles, ohindex, h)

	out.Uint8(ropOpenStream)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- a Go slice length; the buffer it measures is bounded by maxStreamSize
	out.Uint32(uint32(initLen)) // StreamSize
	return true
}

// isStreamWritable reports whether a property stream opened over the object can be
// written: a created attachment buffers into its pending bag, and a message being
// composed or edited (or an embedded message being composed) buffers into its
// property bag. A read-only opened attachment has no write buffer.
func (s *Session) authorizeStreamWrite(out *ext.Push, parent *object, tag mapi.PropTag, ohindex uint8) bool {
	switch parent.kind {
	case kindMessage:
		return !s.denyMessageWrite(out, ropOpenStream, ohindex, parent.store, parent.folderID, parent.messageID, mapi.FrightsEditAny, mapi.FrightsEditOwned)
	case kindFolder:
		return !s.denyWrite(out, ropOpenStream, ohindex, parent.store, parent.folderID, mapi.FrightsOwner)
	case kindLogon:
		if _, delegate := s.delegateCallers[parent.store]; parent.store == nil || parent.store.IsPublic() || delegate || isProtectedStoreProp(tag) {
			writeErr(out, ropOpenStream, ohindex, ecAccessDenied)
			return false
		}
		return true
	default:
		return true
	}
}

func isStreamWritable(o *object) bool {
	switch o.kind {
	case kindAttachWrite, kindMessage, kindNewMessage, kindEmbedded, kindFolder, kindLogon:
		return true
	}
	return false
}

// writeStreamInitial returns the property's current bytes to seed a writable
// stream, read from the parent's write buffer (so a re-open sees buffered edits)
// and, for an opened message, falling back to the persisted value. An absent
// property seeds an empty stream.
func (s *Session) writeStreamInitial(parent *object, tag mapi.PropTag) []byte {
	if raw, ok := pendingStreamBytes(parent, tag); ok {
		return raw
	}
	if parent.kind == kindMessage || parent.kind == kindFolder || parent.kind == kindLogon {
		if data, err := s.streamData(parent, tag); err == nil {
			return data
		}
	}
	return nil
}

func pendingStreamBytes(parent *object, tag mapi.PropTag) ([]byte, bool) {
	var bag mapi.PropertyValues
	switch parent.kind {
	case kindAttachWrite:
		bag = parent.attachW.pending
	case kindMessage:
		bag = parent.pendingProps
	case kindNewMessage:
		bag = parent.newMsg.props
	case kindEmbedded:
		bag = parent.embedded.msg.Props
	default:
		return nil, false
	}
	v, ok := bag.Get(tag)
	if !ok {
		return nil, false
	}
	return streamBytes(tag.Type(), v), true
}

// ropReadStream handles RopReadStream ([MS-OXCPRPT] 2.2.2.16): it returns the
// next chunk from the stream cursor. The request ByteCount is a 16-bit count
// unless it is the 0xBABE sentinel, in which case a 32-bit MaxByteCount follows.
// The response is a 16-bit-prefixed binary, so a single read yields at most
// 0xFFFF bytes.
func (s *Session) ropReadStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	byteCount, e1 := p.Uint16()
	if e1 != nil {
		return false
	}
	want := int(byteCount)
	if byteCount == 0xBABE {
		mbc, e2 := p.Uint32()
		if e2 != nil {
			return false
		}
		want = int(mbc)
	}
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropReadStream, hindex, ecError)
		return true
	}
	st := obj.stream
	data := st.buf.data
	if st.pos >= len(data) {
		writeBody(out, ropReadStream, hindex, func(b *ext.Push) error { return b.BinShort(nil) })
		return true
	}
	n := min(want, len(data)-st.pos, 0xFFFF)
	chunk := data[st.pos : st.pos+n]
	st.pos += n

	writeBody(out, ropReadStream, hindex, func(b *ext.Push) error { return b.BinShort(chunk) }) // p_bin_s: u16 cb + data
	return true
}

func (s *Session) ropWriteStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	return s.handleWriteStream(p, out, handles, hindex, ropWriteStream, false)
}

func (s *Session) ropWriteStreamExtended(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	return s.handleWriteStream(p, out, handles, hindex, ropWriteStreamExtended, true)
}

func (s *Session) handleWriteStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex, ropID uint8, extended bool) bool {
	data, e1 := p.BinShort()
	if e1 != nil {
		return false
	}
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropID, hindex, ecError)
		return true
	}
	st := obj.stream
	if !st.writable {
		writeErr(out, ropID, hindex, ecAccessDenied)
		return true
	}
	if errCode := writeStreamAt(st, data); errCode != ecSuccess {
		writeErr(out, ropID, hindex, errCode)
		return true
	}
	out.Uint8(ropID)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	if extended {
		// #nosec G115 -- read with BinShort 16-bit prefix
		out.Uint32(uint32(len(data)))
	} else {
		// #nosec G115 -- read with BinShort 16-bit prefix
		out.Uint16(uint16(len(data)))
	}
	return true
}

func writeStreamAt(st *streamState, data []byte) uint32 {
	// #nosec G115 -- st.pos and maxStreamSize are non-negative bounds
	if uint64(st.pos)+uint64(len(data)) > uint64(maxStreamSize) {
		return ecTooBig
	}
	end := st.pos + len(data)
	if end > len(st.buf.data) {
		growStreamBuffer(st.buf, end)
	}
	copy(st.buf.data[st.pos:], data)
	st.pos += len(data)
	st.buf.dirty = true
	return ecSuccess
}

func growStreamBuffer(buf *streamBuffer, need int) {
	if need <= cap(buf.data) {
		prevLen := len(buf.data)
		buf.data = buf.data[:need]
		clear(buf.data[prevLen:need])
		return
	}
	newCap := min(max(need, len(buf.data)*2), maxStreamSize)
	grown := make([]byte, need, newCap)
	copy(grown, buf.data)
	buf.data = grown
}

func (s *Session) ropCommitStream(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropCommitStream, hindex, ecError)
		return true
	}
	if st := obj.stream; st.writable {
		if !s.commitStream(st) {
			writeErr(out, ropCommitStream, hindex, ecError)
			return true
		}
	}
	out.Uint8(ropCommitStream)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

func (s *Session) commitStream(st *streamState) bool {
	buf := st.buf
	val := streamValue(buf.tag.Type(), buf.data)
	switch buf.parent.kind {
	case kindAttachWrite:
		buf.parent.attachW.pending.Set(buf.tag, val)
	case kindMessage:
		buf.parent.pendingProps.Set(buf.tag, val)
		buf.parent.touched = true
	case kindNewMessage:
		buf.parent.newMsg.props.Set(buf.tag, val)
	case kindEmbedded:
		buf.parent.embedded.msg.Props.Set(buf.tag, val)
	case kindFolder:
		return buf.parent.store != nil && buf.parent.store.SetFolderProperties(buf.parent.folderID, mapi.PropertyValues{{Tag: buf.tag, Value: val}}) == nil
	case kindLogon:
		return !isProtectedStoreProp(buf.tag) && buf.parent.store != nil && buf.parent.store.SetStoreProperties(mapi.PropertyValues{{Tag: buf.tag, Value: val}}) == nil
	default:
		return false
	}
	buf.dirty = false
	return true
}

// streamValue converts a stream's bytes back to the value form of its property
// type, the inverse of streamBytes: a Unicode string from UTF-16LE, a string8
// from its code-page bytes, binary verbatim.
func streamValue(typ mapi.PropType, data []byte) any {
	switch typ {
	case mapi.PtUnicode:
		u16s := make([]uint16, 0, len(data)/2)
		for i := 0; i+1 < len(data); i += 2 {
			u16s = append(u16s, uint16(data[i])|uint16(data[i+1])<<8)
		}
		return string(utf16.Decode(u16s))
	case mapi.PtString8:
		return string(data)
	default: // PtBinary, PtObject
		return data
	}
}

// ropSeekStream handles RopSeekStream ([MS-OXCPRPT] 2.2.2.18): it moves the stream
// cursor to Offset (a signed count) from the chosen origin and returns the new
// position. Seeking past the end zero-extends a writable stream; a read-only stream
// clamps to the end. A negative resulting position or an unknown origin is refused.
// seekBase resolves a seek origin to the position it counts from. valid is
// false for an origin the stream does not define.
func (st *streamState) seekBase(origin uint8) (int64, bool) {
	switch origin {
	case streamSeekSet:
		return 0, true
	case streamSeekCur:
		return int64(st.pos), true
	case streamSeekEnd:
		return int64(len(st.buf.data)), true
	}
	return 0, false
}

// seekTo moves the cursor and returns where it landed. A writable stream grows
// to reach a position past its end (the bytes in between read as zero); a
// read-only one clamps to the end instead.
func (st *streamState) seekTo(newpos int64) int64 {
	if newpos > int64(len(st.buf.data)) {
		if st.writable {
			growStreamBuffer(st.buf, int(newpos))
		} else {
			newpos = int64(len(st.buf.data))
		}
	}
	st.pos = int(newpos)
	return newpos
}

func (s *Session) ropSeekStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	origin, e1 := p.Uint8()
	offRaw, e2 := p.Uint64()
	if e1 != nil || e2 != nil {
		return false
	}
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropSeekStream, hindex, ecError)
		return true
	}
	st := obj.stream
	base, valid := st.seekBase(origin)
	if !valid {
		writeErr(out, ropSeekStream, hindex, ecInvalidParam)
		return true
	}
	// #nosec G115 -- signed/unsigned 64-bit view of offset per MS-OXCPRPT
	newpos := base + int64(offRaw)
	if newpos < 0 || newpos > maxStreamSize {
		writeErr(out, ropSeekStream, hindex, ecInvalidParam)
		return true
	}
	newpos = st.seekTo(newpos)

	out.Uint8(ropSeekStream)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- range checked into [0, maxStreamSize]
	out.Uint64(uint64(newpos)) // NewPosition
	return true
}

// ropSetStreamSize handles RopSetStreamSize ([MS-OXCPRPT] 2.2.2.20): it sets the
// stream length, zero-filling on growth and truncating on shrink.
func (s *Session) ropSetStreamSize(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	size, e1 := p.Uint64()
	if e1 != nil {
		return false
	}
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropSetStreamSize, hindex, ecError)
		return true
	}
	st := obj.stream
	if !st.writable {
		writeErr(out, ropSetStreamSize, hindex, ecAccessDenied)
		return true
	}
	if size > maxStreamSize {
		writeErr(out, ropSetStreamSize, hindex, ecInvalidParam)
		return true
	}
	n := int(size)
	if n > len(st.buf.data) {
		growStreamBuffer(st.buf, n)
	} else {
		st.buf.data = st.buf.data[:n]
	}
	if st.pos > n {
		st.pos = n
	}
	st.buf.dirty = true

	out.Uint8(ropSetStreamSize)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	return true
}

// ropGetStreamSize handles RopGetStreamSize ([MS-OXCPRPT] 2.2.2.21): it returns the
// stream's current length.
func (s *Session) ropGetStreamSize(_ *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.kind != kindStream || obj.stream == nil || obj.stream.buf == nil {
		writeErr(out, ropGetStreamSize, hindex, ecError)
		return true
	}
	out.Uint8(ropGetStreamSize)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	// #nosec G115 -- bounded by maxStreamSize
	out.Uint32(uint32(len(obj.stream.buf.data)))
	return true
}

// ropCopyToStream handles RopCopyToStream ([MS-OXCROPS] 2.2.9.9 / [MS-OXCPRPT] 3.2.5.19).
func (s *Session) ropCopyToStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	dhindex, e1 := p.Uint8()
	byteCount, e2 := p.Uint64()
	if e1 != nil || e2 != nil {
		return false
	}
	dstHandle := handleAt(handles, dhindex)
	dst := s.get(dstHandle)
	if dstHandle == 0xFFFFFFFF || dst == nil {
		writeCopyToStreamNullDst(out, hindex, dhindex)
		return true
	}
	src := s.get(handleAt(handles, hindex))
	if !isStreamObj(src) || !isStreamObj(dst) {
		writeCopyToStreamResult(out, hindex, ecError, 0, 0)
		return true
	}
	if !dst.stream.writable {
		writeCopyToStreamResult(out, hindex, ecAccessDenied, 0, 0)
		return true
	}
	readCount, writeCount, ec := copyStreamBytes(src.stream, dst.stream, byteCount)
	writeCopyToStreamResult(out, hindex, ec, readCount, writeCount)
	return true
}

func isStreamObj(o *object) bool {
	return o != nil && o.kind == kindStream && o.stream != nil && o.stream.buf != nil
}

func copyStreamBytes(src, dst *streamState, byteCount uint64) (uint64, uint64, uint32) {
	avail := uint64(0)
	if src.pos < len(src.buf.data) {
		// #nosec G115 -- src.pos < len(src.buf.data) guarantees non-negative diff
		avail = uint64(len(src.buf.data) - src.pos)
	}
	n := min(byteCount, avail)
	// #nosec G115 -- dst.pos and maxStreamSize are non-negative bounds
	if uint64(dst.pos)+n > uint64(maxStreamSize) {
		return 0, 0, ecTooBig
	}
	if n == 0 {
		return 0, 0, ecSuccess
	}
	chunk := append([]byte(nil), src.buf.data[src.pos:src.pos+int(n)]...) // #nosec G115 -- n <= avail <= maxStreamSize
	if ec := writeStreamAt(dst, chunk); ec != ecSuccess {
		return 0, 0, ec
	}
	src.pos += int(n) // #nosec G115 -- n <= avail <= maxStreamSize
	return n, n, ecSuccess
}

func writeCopyToStreamResult(out *ext.Push, hindex uint8, ec uint32, readCount, writtenCount uint64) {
	out.Uint8(ropCopyToStream)
	out.Uint8(hindex)
	out.Uint32(ec)
	out.Uint64(readCount)
	out.Uint64(writtenCount)
}

func writeCopyToStreamNullDst(out *ext.Push, hindex, dhindex uint8) {
	out.Uint8(ropCopyToStream)
	out.Uint8(hindex)
	out.Uint32(ecDstNullObject)
	out.Uint32(uint32(dhindex))
	out.Uint64(0)
	out.Uint64(0)
}

// ropCloneStream handles RopCloneStream ([MS-OXCROPS] 2.2.9.13 / [MS-OXCPRPT] 3.2.5.24).
func (s *Session) ropCloneStream(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	ohindex, err := p.Uint8()
	if err != nil {
		return false
	}
	src := s.get(handleAt(handles, hindex))
	if !isStreamObj(src) {
		writeErr(out, ropCloneStream, ohindex, ecError)
		return true
	}
	clone := &streamState{
		buf:      src.stream.buf,
		pos:      src.stream.pos,
		writable: src.stream.writable,
	}
	h := s.alloc(&object{kind: kindStream, stream: clone})
	setHandle(handles, ohindex, h)
	out.Uint8(ropCloneStream)
	out.Uint8(ohindex)
	out.Uint32(ecSuccess)
	return true
}
