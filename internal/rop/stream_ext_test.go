package rop

import (
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

func buildWriteStreamExt(inIdx uint8, data []byte) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropWriteStreamExtended)
	b.Uint8(0)
	b.Uint8(inIdx)
	mustBuild(b.BinShort(data))
	return b.Bytes()
}

func buildCopyToStream(srcIdx, dstIdx uint8, byteCount uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropCopyToStream)
	b.Uint8(0)
	b.Uint8(srcIdx)
	b.Uint8(dstIdx)
	b.Uint64(byteCount)
	return b.Bytes()
}

func buildCloneStream(inIdx, outIdx uint8) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropCloneStream)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(outIdx)
	return b.Bytes()
}

func buildDestPutBufferExt(inIdx uint8, data []byte) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropFastTransferDestPutBufferExtended)
	b.Uint8(0)
	b.Uint8(inIdx)
	mustBuild(b.BinShort(data))
	return b.Bytes()
}

func openNewDraftWithWritableStream(t *testing.T, sess *Session, logonH uint32) (msgH, streamH uint32) {
	t.Helper()
	outboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDOutbox))
	h := dispatchOK(t, sess, buildCreateMessage(0, 1, outboxEID), ropCreateMessage, "CreateMessage", logonH, 0xFFFFFFFF)
	msgH = h[1]
	sh := dispatchOK(t, sess, buildOpenStream(0, 1, uint32(mapi.PrBody.WithType(mapi.PtString8)), streamWriteMode),
		ropOpenStream, "OpenStream(RW)", msgH, 0xFFFFFFFF)
	return msgH, sh[1]
}

func TestWriteStreamExtendedCopyAndClone(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "alice@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	msgH, srcH := openNewDraftWithWritableStream(t, sess, logonH)

	// RopWriteStreamExtended writes payload and answers a 10-byte response with 32-bit WrittenSize.
	payload := []byte("hello-extended-stream")
	wResp := dispatchOn(sess, buildWriteStreamExt(0, payload), srcH)
	if len(wResp) != 10 {
		t.Fatalf("WriteStreamExtended len = %d, want 10", len(wResp))
	}
	wp := ext.NewPull(wResp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, wp, "RopId"), ropWriteStreamExtended, "RopId")
	mustU8(t, wp, "hindex")
	wantEqual(t, mustU32(t, wp, "ec"), ecSuccess, "WriteStreamExtended ec")
	wantEqual(t, mustU32(t, wp, "WrittenSize"), uint32(len(payload)), "WrittenSize")

	// RopCloneStream shares the buffer with independent cursor.
	ch := dispatchOK(t, sess, buildCloneStream(0, 1), ropCloneStream, "CloneStream", srcH, 0xFFFFFFFF)
	cloneH := ch[1]
	dispatchOK(t, sess, buildSeekStream(0, streamSeekSet, 6), ropSeekStream, "SeekClone(6)", cloneH)
	gotClone := readStreamChunk(t, sess, cloneH, 8, 0)
	if string(gotClone) != "extended" {
		t.Fatalf("cloned stream read = %q, want %q", gotClone, "extended")
	}

	// CopyToStream with null dest returns 26-byte ecDstNullObject ([MS-OXCROPS] 2.2.9.9.2).
	nullResp := dispatchOn(sess, buildCopyToStream(0, 1, 100), srcH, 0xFFFFFFFF)
	if len(nullResp) != 26 {
		t.Fatalf("CopyToStream(null dst) len = %d, want 26", len(nullResp))
	}
	np := ext.NewPull(nullResp, ext.FlagUTF16)
	mustU8(t, np, "RopId")
	mustU8(t, np, "hindex")
	wantEqual(t, mustU32(t, np, "ec"), ecDstNullObject, "CopyToStream null ec")
	wantEqual(t, mustU32(t, np, "DestinationHandleIndex"), uint32(1), "DestinationHandleIndex")

	verifyCopyStreamTransferAndGuards(t, sess, logonH, msgH, srcH)
}

func verifyCopyStreamTransferAndGuards(t *testing.T, sess *Session, logonH, msgH, srcH uint32) {
	t.Helper()
	dispatchOK(t, sess, buildSeekStream(0, streamSeekSet, 0), ropSeekStream, "SeekSrc(0)", srcH)
	dstH := dispatchOK(t, sess, buildOpenStream(0, 1, uint32(mapi.PrSubject.WithType(mapi.PtString8)), streamWriteMode),
		ropOpenStream, "OpenDstStream", msgH, 0xFFFFFFFF)[1]

	cResp := dispatchOn(sess, buildCopyToStream(0, 1, 5), srcH, dstH)
	if len(cResp) != 22 {
		t.Fatalf("CopyToStream len = %d, want 22", len(cResp))
	}
	cp := ext.NewPull(cResp, ext.FlagUTF16)
	mustU8(t, cp, "RopId")
	mustU8(t, cp, "hindex")
	wantEqual(t, mustU32(t, cp, "ec"), ecSuccess, "CopyToStream ec")
	wantEqual(t, mustU64(t, cp, "ReadByteCount"), uint64(5), "ReadByteCount")
	wantEqual(t, mustU64(t, cp, "WrittenByteCount"), uint64(5), "WrittenByteCount")

	dispatchOK(t, sess, buildSeekStream(0, streamSeekSet, 0), ropSeekStream, "SeekDst(0)", dstH)
	copied := readStreamChunk(t, sess, dstH, 10, 0)
	if string(copied) != "hello" {
		t.Fatalf("copied dst bytes = %q, want %q", copied, "hello")
	}

	// Open a seeded inbox message in read-only stream mode (0x00) to test ecAccessDenied guards.
	inboxMsgH := openSeededInboxMsg(t, sess, logonH)
	roH := dispatchOK(t, sess, buildOpenStream(0, 1, uint32(mapi.PrSubject), 0x00),
		ropOpenStream, "OpenRO", inboxMsgH, 0xFFFFFFFF)[1]
	wantEC(t, dispatchOn(sess, buildWriteStreamExt(0, []byte("x")), roH), ropWriteStreamExtended, ecAccessDenied, "WriteStreamExt RO")
	wantEC(t, dispatchOn(sess, buildCopyToStream(0, 1, 1), srcH, roH), ropCopyToStream, ecAccessDenied, "CopyToStream RO")

	// Oversized seek + write hits ecTooBig.
	dispatchOK(t, sess, buildSeekStream(0, streamSeekSet, uint64(maxStreamSize)), ropSeekStream, "SeekEndMax", dstH)
	wantEC(t, dispatchOn(sess, buildWriteStreamExt(0, []byte("1")), dstH), ropWriteStreamExtended, ecTooBig, "WriteStreamExt ecTooBig")
}

func openSeededInboxMsg(t *testing.T, sess *Session, logonH uint32) uint32 {
	t.Helper()
	mid := seedInboxMessage(t, sess.MailboxDir(), "ReadOnlyTarget")
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	msgEID := uint64(mapi.MakeEIDEx(1, uint64(mid))) // #nosec G115 -- non-negative store id
	return dispatchOK(t, sess, buildOpenMessage(0, 1, inboxEID, msgEID), ropOpenMessage, "OpenSeededMsg", logonH, 0xFFFFFFFF)[1]
}

func TestFastTransferDestPutBufferExtended(t *testing.T) {
	dir := provisionedDir(t)
	seedInboxMessage(t, dir, "anchor")
	sess := NewSession(dir, nil, "")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	folderH := dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenInbox", logonH, 0xFFFFFFFF)[1]
	colH := dispatchOK(t, sess, buildOpenCollector(1, 2, 1), ropSyncOpenCollector, "OpenCollector", logonH, folderH, 0xFFFFFFFF)[2]

	key := homeSourceKey(t, dir, 0x9100)
	hdr := mapi.PropertyValues{
		{Tag: mapi.PrSourceKey, Value: key},
		{Tag: mapi.PrLastModificationTime, Value: mapi.UnixToNTTime(time.Now())},
		{Tag: mapi.PrChangeKey, Value: key},
		{Tag: mapi.PrPredecessorChangeList, Value: []byte{}},
	}
	h, imp := mustDispatchOK(t, sess, buildImportMessageChange(2, 3, 0, hdr), []uint32{logonH, folderH, colH, 0xFFFFFFFF}, ropSyncImportMessageChange)
	wantEqual(t, mustU64(t, imp, "MessageId"), uint64(0), "ImportMessageChange MessageId")
	msgH := h[3]
	fastH := dispatchOK(t, sess, buildDestConfigure(3, 4, fastCopyTo), ropFastTransferDestConfigure, "DestCfg", logonH, folderH, colH, msgH, 0xFFFFFFFF)[4]

	// Empty buffer is invalid.
	wantEC(t, dispatchOn(sess, buildDestPutBufferExt(0, nil), fastH),
		ropFastTransferDestPutBufferExtended, ecInvalidParam, "PutBufferExtended empty")

	body := messageContentBody("IPM.Note", "PutBufferExt Subject")
	resp := dispatchOn(sess, buildDestPutBufferExt(0, body), fastH)
	if len(resp) != 19 {
		t.Fatalf("PutBufferExtended response len = %d, want 19", len(resp))
	}
	p := ext.NewPull(resp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropFastTransferDestPutBufferExtended, "RopId")
	mustU8(t, p, "hindex")
	wantEqual(t, mustU32(t, p, "ec"), ecSuccess, "PutBufferExtended ec")
	mustU16(t, p, "TransferStatus")
	mustU32(t, p, "InProgressCount")
	wantEqual(t, mustU32(t, p, "TotalStepCount"), uint32(1), "TotalStepCount")
	mustU8(t, p, "Reserved")
	wantEqual(t, mustU16(t, p, "BufferUsedSize"), uint16(len(body)), "BufferUsedSize")

	dispatchOK(t, sess, buildSaveChangesMessage(0, 0), ropSaveChangesMessage, "SaveUploaded", msgH)
}
