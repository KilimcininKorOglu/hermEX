package pst

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func openPSTTestStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "pststore"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("close store: %v", cerr)
		}
	})
	return st
}

func TestPSTCryptoAndCRC(t *testing.T) {
	if got := ComputeCRC([]byte("123456789")); got == 0 {
		t.Fatal("ComputeCRC returned 0")
	}
	if ComputeSig(0x00004400, 0x00000004) == 0 {
		t.Fatal("ComputeSig returned 0 for distinct IB/BID")
	}
	orig := make([]byte, 512)
	for i := range orig {
		orig[i] = byte(i * 37)
	}
	for _, method := range []byte{CryptMethodNone, CryptMethodPermute, CryptMethodCyclic} {
		work := bytes.Clone(orig)
		EncodeBlock(method, 0x00000044, work)
		if method != CryptMethodNone && bytes.Equal(work, orig) {
			t.Fatalf("method %#x failed to scramble payload", method)
		}
		DecodeBlock(method, 0x00000044, work)
		if !bytes.Equal(work, orig) {
			t.Fatalf("method %#x decode mismatch", method)
		}
	}
}

func seedRichMailAndAttachment(t *testing.T, st *objectstore.Store) {
	t.Helper()
	ts := time.Unix(1700000500, 0).UTC()
	payload := bytes.Repeat([]byte{0x5A, 0xA5, 0x11, 0x22}, 5120) // 20 KiB > XBLOCK threshold
	msg := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Note"},
			{Tag: mapi.PrSubject, Value: "PST Roundtrip Mail Türkçe"},
			{Tag: mapi.PrInternetMessageID, Value: "<pst-mail1@hermex.test>"},
			{Tag: mapi.PrSenderName, Value: "Alice Kaya"},
			{Tag: mapi.PrSenderEmailAddress, Value: "alice@hermex.test"},
			{Tag: mapi.PrSenderAddrType, Value: "SMTP"},
			{Tag: mapi.PrBody, Value: "Plain body content"},
			{Tag: mapi.PrHTML, Value: []byte("<p>HTML content</p>")},
			{Tag: mapi.PrClientSubmitTime, Value: mapi.UnixToNTTime(ts)},
			{Tag: mapi.PrMessageDeliveryTime, Value: mapi.UnixToNTTime(ts)},
		},
		Recipients: []mapi.PropertyValues{
			{
				{Tag: mapi.PrRecipientType, Value: int32(1)},
				{Tag: mapi.PrDisplayName, Value: "Bob Demir"},
				{Tag: mapi.PrEmailAddress, Value: "bob@hermex.test"},
				{Tag: mapi.PrAddrType, Value: "SMTP"},
			},
		},
		Attachments: []oxcmail.Attachment{
			{
				Props: mapi.PropertyValues{
					{Tag: mapi.PrAttachMethod, Value: int32(1)},
					{Tag: mapi.PrAttachLongFilename, Value: "large.bin"},
					{Tag: mapi.PrAttachMimeTag, Value: "application/octet-stream"},
					{Tag: mapi.PrAttachDataBin, Value: payload},
				},
			},
		},
	}
	if _, err := st.ImportMAPIMessage(int64(mapi.PrivateFIDInbox), msg, ts, objectstore.FlagSeen); err != nil {
		t.Fatalf("seed inbox mail: %v", err)
	}
	subFID, err := st.EnsureMigrationFolder([]string{"Projects", "2026"}, "", mapi.ContainerClassNote)
	if err != nil {
		t.Fatalf("ensure subfolder: %v", err)
	}
	if _, err := st.AppendMessage(subFID, []byte("From: c@t.test\r\nTo: a@t.test\r\nSubject: Nested Sub\r\nMessage-ID: <nested@t.test>\r\n\r\nHi\r\n"), ts, 0); err != nil {
		t.Fatalf("append sub msg: %v", err)
	}
}

func seedPIMItems(t *testing.T, st *objectstore.Store) {
	t.Helper()
	ts := time.Unix(1700000500, 0).UTC()
	names := []mapi.PropertyName{
		mapi.NameEmail1Address,
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameAppointmentLocation,
		mapi.NameTaskStatus,
		mapi.NameNoteColor,
	}
	ids, err := st.GetNamedPropIDs(true, names)
	if err != nil || len(ids) != len(names) {
		t.Fatalf("GetNamedPropIDs: ids=%v err=%v", ids, err)
	}
	items := []struct {
		fid int64
		msg *oxcmail.Message
	}{
		{
			int64(mapi.PrivateFIDContacts),
			&oxcmail.Message{Props: mapi.PropertyValues{
				{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
				{Tag: mapi.PrSubject, Value: "Contact One"},
				{Tag: mapi.PrDisplayName, Value: "Contact One"},
				{Tag: mapi.MakeTag(ids[0], mapi.PtUnicode), Value: "contact1@ext.test"},
			}},
		},
		{
			int64(mapi.PrivateFIDCalendar),
			&oxcmail.Message{Props: mapi.PropertyValues{
				{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
				{Tag: mapi.PrSubject, Value: "Design Sync"},
				{Tag: mapi.MakeTag(ids[1], mapi.PtSysTime), Value: mapi.UnixToNTTime(ts)},
				{Tag: mapi.MakeTag(ids[2], mapi.PtSysTime), Value: mapi.UnixToNTTime(ts.Add(time.Hour))},
				{Tag: mapi.MakeTag(ids[3], mapi.PtUnicode), Value: "Boardroom"},
			}},
		},
		{
			int64(mapi.PrivateFIDTasks),
			&oxcmail.Message{Props: mapi.PropertyValues{
				{Tag: mapi.PrMessageClass, Value: "IPM.Task"},
				{Tag: mapi.PrSubject, Value: "Finish PST"},
				{Tag: mapi.MakeTag(ids[4], mapi.PtLong), Value: int32(1)},
			}},
		},
		{
			int64(mapi.PrivateFIDNotes),
			&oxcmail.Message{Props: mapi.PropertyValues{
				{Tag: mapi.PrMessageClass, Value: "IPM.StickyNote"},
				{Tag: mapi.PrSubject, Value: "Note Subject"},
				{Tag: mapi.PrBody, Value: "Remember PST tests"},
				{Tag: mapi.MakeTag(ids[5], mapi.PtLong), Value: int32(3)},
			}},
		},
	}
	for _, it := range items {
		if _, err := st.ImportMAPIMessage(it.fid, it.msg, ts, 0); err != nil {
			t.Fatalf("seed PIM %d: %v", it.fid, err)
		}
	}
}

func exportPSTTempFile(t *testing.T, st *objectstore.Store, crypt byte) (*os.File, int64) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out-*.pst")
	if err != nil {
		t.Fatalf("create temp pst: %v", err)
	}
	t.Cleanup(func() {
		if cerr := f.Close(); cerr != nil {
			t.Logf("close temp pst: %v", cerr)
		}
	})
	if _, err := ExportMailboxWithCrypt(st, f, crypt); err != nil {
		t.Fatalf("ExportMailboxWithCrypt(%#x): %v", crypt, err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat pst: %v", err)
	}
	return f, info.Size()
}

func verifyImportedMailAndAttachment(t *testing.T, dst *objectstore.Store) {
	t.Helper()
	msgs, err := dst.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 || !strings.Contains(msgs[0].Subject, "PST Roundtrip Mail") {
		t.Fatalf("dst Inbox msgs=%+v err=%v", msgs, err)
	}
	msg, err := dst.OpenMessage(msgs[0].ID)
	if err != nil || len(msg.Attachments) != 1 {
		t.Fatalf("OpenMessage err=%v atts=%d", err, len(msg.Attachments))
	}
	rawAtt, ok := msg.Attachments[0].Props.Get(mapi.PrAttachDataBin)
	attBytes, okB := rawAtt.([]byte)
	want := bytes.Repeat([]byte{0x5A, 0xA5, 0x11, 0x22}, 5120)
	if !ok || !okB || !bytes.Equal(attBytes, want) {
		t.Fatalf("attachment ok=%v/%v len=%d, want %d", ok, okB, len(attBytes), len(want))
	}
	verifyImportedSubfolder(t, dst)
}

func verifyImportedSubfolder(t *testing.T, dst *objectstore.Store) {
	t.Helper()
	subFID, ok, err := dst.ResolveFolderPath("Projects/2026")
	if err != nil || !ok {
		t.Fatalf("Projects/2026 missing: ok=%v err=%v", ok, err)
	}
	subMsgs, err := dst.ListMessages(subFID)
	if err != nil || len(subMsgs) != 1 {
		t.Fatalf("subMsgs=%+v err=%v", subMsgs, err)
	}
}

func verifyImportedPIMAndNamedProps(t *testing.T, dst *objectstore.Store) {
	t.Helper()
	okContact, err := dst.ContactHasAddress("contact1@ext.test")
	if err != nil || !okContact {
		t.Fatalf("imported Contact email not resolved: ok=%v err=%v", okContact, err)
	}
	for _, tc := range []struct {
		fid  int64
		name string
	}{
		{int64(mapi.PrivateFIDCalendar), "Calendar"},
		{int64(mapi.PrivateFIDTasks), "Tasks"},
		{int64(mapi.PrivateFIDNotes), "Notes"},
	} {
		objs, lErr := dst.ListFolderObjects(tc.fid)
		if lErr != nil || len(objs) != 1 {
			t.Fatalf("%s count=%d err=%v, want 1", tc.name, len(objs), lErr)
		}
	}
}

func assertPSTImportDryRun(t *testing.T, dst *objectstore.Store, f *os.File, size int64) {
	t.Helper()
	dry, err := ImportMailbox(dst, f, size, ImportOptions{DryRun: true})
	if err != nil || dry.Copied == 0 {
		t.Fatalf("DryRun stats=%+v err=%v", dry, err)
	}
	if ids, lErr := dst.ListMessageIDs(int64(mapi.PrivateFIDInbox)); lErr != nil || len(ids) != 0 {
		t.Fatalf("DryRun mutated dst inbox: %v %v", ids, lErr)
	}
}

func runPSTCryptRoundTrip(t *testing.T, src *objectstore.Store, crypt byte) {
	t.Helper()
	f, size := exportPSTTempFile(t, src, crypt)
	dst := openPSTTestStore(t)
	assertPSTImportDryRun(t, dst, f, size)

	imp1, err := ImportMailbox(dst, f, size, ImportOptions{})
	if err != nil || imp1.Copied != 6 || imp1.Failed != 0 {
		t.Fatalf("Import 1 stats=%+v err=%v", imp1, err)
	}
	verifyImportedMailAndAttachment(t, dst)
	verifyImportedPIMAndNamedProps(t, dst)
	imp2, err := ImportMailbox(dst, f, size, ImportOptions{})
	if err != nil || imp2.Copied != 0 || imp2.Skipped != 6 {
		t.Fatalf("Idempotent Import 2 = %+v err=%v, want Copied=0 Skipped=6", imp2, err)
	}
}

func TestPSTMailboxExportImportMailAndPIMRoundTrip(t *testing.T) {
	src := openPSTTestStore(t)
	seedRichMailAndAttachment(t, src)
	seedPIMItems(t, src)

	for _, crypt := range []byte{CryptMethodPermute, CryptMethodCyclic} {
		runPSTCryptRoundTrip(t, src, crypt)
	}
}

func TestPSTHostileCorruptAndInvalidHeaders(t *testing.T) {
	dst := openPSTTestStore(t)
	badInputs := [][]byte{
		{},
		[]byte("not a pst"),
		make([]byte, 600), // zero magic
	}
	for i, raw := range badInputs {
		if _, err := ImportMailbox(dst, bytes.NewReader(raw), int64(len(raw)), ImportOptions{}); err == nil {
			t.Errorf("case %d invalid PST accepted", i)
		}
	}

	// Corrupt CRC in an otherwise valid Unicode PST header.
	src := openPSTTestStore(t)
	seedRichMailAndAttachment(t, src)
	f, size := exportPSTTempFile(t, src, CryptMethodNone)
	buf := make([]byte, size)
	if _, err := f.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	binary.LittleEndian.PutUint32(buf[4:8], binary.LittleEndian.Uint32(buf[4:8])^0xDEAD0001)
	if _, err := ImportMailbox(dst, bytes.NewReader(buf), size, ImportOptions{}); err == nil {
		t.Fatal("corrupt header CRC accepted")
	}
}

func appendU16(b []byte, v uint16) []byte {
	return binary.LittleEndian.AppendUint16(b, v)
}

func appendU32(b []byte, v uint32) []byte {
	return binary.LittleEndian.AppendUint32(b, v)
}

func makeANSIBlock(bid uint32, ib uint64, crypt byte, raw []byte) []byte {
	padded := ((len(raw) + 12 + 63) / 64) * 64
	if padded < 64 {
		padded = 64
	}
	blk := make([]byte, padded)
	copy(blk, raw)
	EncodeBlock(crypt, uint64(bid), blk[:len(raw)])
	tOff := len(blk) - 12
	binary.LittleEndian.PutUint16(blk[tOff:tOff+2], uint16(len(raw)))
	binary.LittleEndian.PutUint16(blk[tOff+2:tOff+4], ComputeSig(ib, uint64(bid)))
	binary.LittleEndian.PutUint32(blk[tOff+4:tOff+8], bid)
	binary.LittleEndian.PutUint32(blk[tOff+8:tOff+12], ComputeCRC(blk[:len(raw)]))
	return blk
}

func makeANSIBTPage(ptype byte, bid uint32, ib uint64, cbEnt byte, entries []byte) []byte {
	page := make([]byte, 512)
	copy(page[:496], entries)
	page[496] = byte(len(entries) / int(cbEnt))
	page[497] = byte(496 / int(cbEnt))
	page[498] = cbEnt
	page[499] = 0
	page[500] = ptype
	page[501] = ptype
	binary.LittleEndian.PutUint16(page[502:504], ComputeSig(ib, uint64(bid)))
	binary.LittleEndian.PutUint32(page[504:508], bid)
	binary.LittleEndian.PutUint32(page[508:512], ComputeCRC(page[:500]))
	return page
}

type testPCProp struct {
	id   uint16
	typ  uint16
	val  uint32
	data []byte
}

func encodeTestPC(props []testPCProp) []byte {
	offs := []uint16{12, 20}
	cur := uint16(20 + 8*len(props))
	var propBytes []byte
	for _, p := range props {
		if len(p.data) > 0 {
			offs = append(offs, cur)
			propBytes = append(propBytes, p.data...)
			cur += uint16(len(p.data))
		}
	}
	offs = append(offs, cur)
	if cur%2 != 0 {
		propBytes = append(propBytes, 0)
		cur++
	}
	var heap []byte
	heap = appendU16(heap, cur)
	heap = append(heap, 0xEC, 0xBC)
	heap = appendU32(heap, 0x20)
	heap = appendU32(heap, 0)
	heap = append(heap, 0xB5, 2, 6, 0)
	heap = appendU32(heap, 0x40)
	heap = encodeTestPCRows(heap, props)
	heap = append(heap, propBytes...)
	heap = appendU16(heap, uint16(len(offs)-1))
	heap = appendU16(heap, 0)
	for _, o := range offs {
		heap = appendU16(heap, o)
	}
	return heap
}

func encodeTestPCRows(heap []byte, props []testPCProp) []byte {
	valIdx := uint32(3)
	for _, p := range props {
		heap = appendU16(heap, p.id)
		heap = appendU16(heap, p.typ)
		if len(p.data) > 0 {
			heap = appendU32(heap, valIdx<<5)
			valIdx++
		} else {
			heap = appendU32(heap, p.val)
		}
	}
	return heap
}

func buildTestANSIPST() []byte {
	recKey := bytes.Repeat([]byte{0x42}, 16)
	subtreeEID := make([]byte, 24)
	copy(subtreeEID[4:20], recKey)
	binary.LittleEndian.PutUint32(subtreeEID[20:24], 0x2122)

	blocks := []struct {
		bid uint32
		raw []byte
	}{
		{0x04, encodeTestPC([]testPCProp{
			{id: 0x0FF9, typ: 0x0102, data: recKey},
			{id: 0x35E0, typ: 0x0102, data: subtreeEID},
		})},
		{0x08, encodeTestPC([]testPCProp{{id: 0x3001, typ: 0x001E, data: []byte("Top of Personal Folders")}})},
		{0x0C, encodeTestPC([]testPCProp{{id: 0x3001, typ: 0x001E, data: []byte("Inbox")}})},
		{0x10, encodeTestPC([]testPCProp{
			{id: 0x001A, typ: 0x001E, data: []byte("IPM.Note")},
			{id: 0x0037, typ: 0x001E, data: []byte("ANSI Subject")},
			{id: 0x1000, typ: 0x001E, data: []byte("ANSI Body Text")},
			{id: 0x1035, typ: 0x001E, data: []byte("<ansi1@hermex.test>")},
		})},
	}
	raw := make([]byte, 512)
	var bbtEntries []byte
	for _, blk := range blocks {
		ib := uint64(len(raw))
		raw = append(raw, makeANSIBlock(blk.bid, ib, CryptMethodPermute, blk.raw)...)
		bbtEntries = appendU32(bbtEntries, blk.bid)
		bbtEntries = appendU32(bbtEntries, uint32(ib))
		bbtEntries = appendU16(bbtEntries, uint16(len(blk.raw)))
		bbtEntries = appendU16(bbtEntries, 2)
	}
	var nbtEntries []byte
	for _, n := range [][4]uint32{
		{0x0021, 0x04, 0, 0},
		{0x2122, 0x08, 0, 0x0021},
		{0x2142, 0x0C, 0, 0x2122},
		{0x00200004, 0x10, 0, 0x2142},
	} {
		nbtEntries = appendU32(appendU32(appendU32(appendU32(nbtEntries, n[0]), n[1]), n[2]), n[3])
	}
	ibBBT := uint64(len(raw))
	raw = append(raw, makeANSIBTPage(0x80, 0x101, ibBBT, 12, bbtEntries)...)
	ibNBT := uint64(len(raw))
	raw = append(raw, makeANSIBTPage(0x81, 0x102, ibNBT, 16, nbtEntries)...)
	stampANSIHeader(raw, ibNBT, ibBBT)
	return raw
}

func stampANSIHeader(raw []byte, ibNBT, ibBBT uint64) {
	copy(raw[0:4], []byte("!BDN"))
	copy(raw[8:10], []byte("SM"))
	binary.LittleEndian.PutUint16(raw[10:12], 14)
	binary.LittleEndian.PutUint16(raw[12:14], 19)
	raw[14], raw[15] = 1, 1
	binary.LittleEndian.PutUint32(raw[0x18:0x1C], 0x14)
	binary.LittleEndian.PutUint32(raw[0x1C:0x20], 0x103)
	binary.LittleEndian.PutUint32(raw[0xA4+4:0xA4+8], uint32(len(raw)))
	binary.LittleEndian.PutUint32(raw[0xA4+20:0xA4+24], 0x102)
	binary.LittleEndian.PutUint32(raw[0xA4+24:0xA4+28], uint32(ibNBT))
	binary.LittleEndian.PutUint32(raw[0xA4+28:0xA4+32], 0x101)
	binary.LittleEndian.PutUint32(raw[0xA4+32:0xA4+36], uint32(ibBBT))
	raw[0xA4+36] = 2
	for i := 0xCC; i < 0x1CC; i++ {
		raw[i] = 0xFF
	}
	raw[0x1CC] = 0x80
	raw[0x1CD] = CryptMethodPermute
	binary.LittleEndian.PutUint32(raw[4:8], ComputeCRC(raw[8:8+471]))
}

func TestPSTANSIRead(t *testing.T) {
	raw := buildTestANSIPST()
	dst := openPSTTestStore(t)
	res, err := ImportMailbox(dst, bytes.NewReader(raw), int64(len(raw)), ImportOptions{})
	if err != nil || res.Copied != 1 {
		t.Fatalf("ANSI ImportMailbox res=%+v err=%v", res, err)
	}
	msgs, err := dst.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 || !strings.Contains(msgs[0].Subject, "ANSI Subject") {
		t.Fatalf("ANSI imported Inbox msgs=%+v err=%v", msgs, err)
	}
}
