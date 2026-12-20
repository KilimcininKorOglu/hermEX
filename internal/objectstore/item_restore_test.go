package objectstore

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func seedRestoreSourceStore(t *testing.T, dir string) (mailID, calID, customFID int64) {
	t.Helper()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open source store: %v", err)
	}
	defer closeLoggedTest(t, st)

	// Allocate an unrelated named property first so target store propids differ.
	noise := []mapi.PropertyName{{Kind: mapi.MnidString, GUID: mapi.PsInternetHeaders, Name: "X-Noise-Shift"}}
	if _, err := st.GetNamedPropIDs(true, noise); err != nil {
		t.Fatalf("allocate noise named prop: %v", err)
	}

	rawMail := "From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Quarterly Report\r\n" +
		"Message-ID: <restore-msg-1@example.com>\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain\r\n\r\nHello restore body\r\n" +
		"--b1\r\nContent-Type: text/plain; name=\"note.txt\"\r\nContent-Disposition: attachment; filename=\"note.txt\"\r\n\r\nattachment payload\r\n--b1--\r\n"
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(rawMail), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), FlagSeen|FlagFlagged)
	if err != nil {
		t.Fatalf("append mail: %v", err)
	}
	mailID = info.ID
	calID = seedCalendarItem(t, st)
	customFID = seedCustomSubfolderMail(t, st)
	return mailID, calID, customFID
}

func seedCalendarItem(t *testing.T, st *Store) int64 {
	t.Helper()
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{
		mapi.NameAppointmentStartWhole,
		mapi.NameAppointmentEndWhole,
		mapi.NameAppointmentLocation,
		mapi.NameGlobalObjectId,
	})
	if err != nil || len(ids) != 4 {
		t.Fatalf("resolve cal named props: ids=%v err=%v", ids, err)
	}
	start := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: "Board Review"},
		{Tag: mapi.MakeTag(ids[0], mapi.PtSysTime), Value: mapi.UnixToNTTime(start)},
		{Tag: mapi.MakeTag(ids[1], mapi.PtSysTime), Value: mapi.UnixToNTTime(end)},
		{Tag: mapi.MakeTag(ids[2], mapi.PtUnicode), Value: "Room 42"},
		{Tag: mapi.MakeTag(ids[3], mapi.PtBinary), Value: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	if err != nil {
		t.Fatalf("create calendar item: %v", err)
	}
	return id
}

func seedCustomSubfolderMail(t *testing.T, st *Store) int64 {
	t.Helper()
	fid, err := st.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatalf("create Projects folder: %v", err)
	}
	subID, err := st.CreateFolder(&fid, "Alpha")
	if err != nil {
		t.Fatalf("create Alpha subfolder: %v", err)
	}
	if _, err := st.AppendMessage(subID, []byte("Subject: Alpha Spec\r\nMessage-ID: <alpha-1@example.com>\r\n\r\nSpec body\r\n"), time.Now().UTC(), 0); err != nil {
		t.Fatalf("append alpha mail: %v", err)
	}
	return fid
}

func closeLoggedTest(t *testing.T, st *Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}

func TestItemRestoreBundleMailCalendarDedupAndNamedRemap(t *testing.T) {
	srcDir := filepath.Join(t.TempDir(), "src")
	dstDir := filepath.Join(t.TempDir(), "dst")
	mailID, calID, customFID := seedRestoreSourceStore(t, srcDir)

	src, err := OpenExisting(srcDir)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	defer closeLoggedTest(t, src)

	bundle, folderBundle := exportTestBundles(t, src, mailID, calID, customFID)
	verifyImportRecoveryAndDedup(t, dstDir, bundle, folderBundle)
}

func exportTestBundles(t *testing.T, src *Store, mailID, calID, customFID int64) (ItemRestoreBundle, ItemRestoreBundle) {
	t.Helper()
	assertSourceBrowse(t, src)
	bundle, err := src.ExportRestoreBundleForItems([]int64{mailID, calID})
	if err != nil || len(bundle.Items) != 2 {
		t.Fatalf("ExportRestoreBundleForItems: len=%d err=%v", len(bundle.Items), err)
	}
	folderBundle, err := src.ExportRestoreBundleForFolder(customFID, true)
	if err != nil || len(folderBundle.Items) != 1 || len(folderBundle.Folders) != 2 {
		t.Fatalf("ExportRestoreBundleForFolder: folders=%d items=%d err=%v", len(folderBundle.Folders), len(folderBundle.Items), err)
	}
	return bundle, folderBundle
}

func assertSourceBrowse(t *testing.T, src *Store) {
	t.Helper()
	folders, err := src.InspectBackupFolders()
	if err != nil || len(folders) == 0 {
		t.Fatalf("InspectBackupFolders: len=%d err=%v", len(folders), err)
	}
	calItems, err := src.ListBackupItems(int64(mapi.PrivateFIDCalendar), "calendar", "Board", 50)
	if err != nil || len(calItems) != 1 || calItems[0].Location != "Room 42" {
		t.Fatalf("ListBackupItems calendar = %+v err=%v", calItems, err)
	}
}

func verifyImportRecoveryAndDedup(t *testing.T, dstDir string, bundle, folderBundle ItemRestoreBundle) {
	t.Helper()
	dst, err := Open(dstDir)
	if err != nil {
		t.Fatalf("open dst: %v", err)
	}
	defer closeLoggedTest(t, dst)

	if _, err := dst.ImportRestoreBundle(bundle, ItemRestoreOptions{DestinationMode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid destination_mode")
	}
	out1, err := dst.ImportRestoreBundle(bundle, ItemRestoreOptions{
		DestinationMode: RestoreDestRecoveryFolder, DestinationFolder: "Recovered Set", SkipDuplicates: true,
	})
	if err != nil || out1.RestoredCount != 2 || out1.FailedCount != 0 {
		t.Fatalf("first import: %+v err=%v", out1, err)
	}
	out2, err := dst.ImportRestoreBundle(bundle, ItemRestoreOptions{
		DestinationMode: RestoreDestRecoveryFolder, DestinationFolder: "Recovered Set", SkipDuplicates: true,
	})
	if err != nil || out2.RestoredCount != 0 || out2.SkippedCount != 2 {
		t.Fatalf("duplicate skip import: %+v err=%v", out2, err)
	}
	verifyRestoredCalendarNamedProps(t, dst)
	verifyRestoredMail(t, dst)
	verifyRestoredFolder(t, dst, folderBundle)
}

func verifyRestoredCalendarNamedProps(t *testing.T, dst *Store) {
	t.Helper()
	calParent := int64(mapi.PrivateFIDCalendar)
	recCalFID := mustFindFolder(t, dst, &calParent, "Recovered Set")
	props, err := dst.GetFolderProperties(recCalFID, mapi.PrContainerClass)
	if err != nil {
		t.Fatalf("get recovered cal class: %v", err)
	}
	if cls := propStringVal(props, mapi.PrContainerClass); cls != mapi.ContainerClassAppointment {
		t.Fatalf("recovered calendar container class = %q, want %q", cls, mapi.ContainerClassAppointment)
	}
	items, err := dst.ListBackupItems(recCalFID, "calendar", "", 10)
	if err != nil || len(items) != 1 || items[0].Location != "Room 42" || items[0].StartUnix == 0 {
		t.Fatalf("restored calendar item mismatch: %+v err=%v", items, err)
	}
	origOut, err := dst.ImportRestoreBundle(ItemRestoreBundle{Items: nil}, ItemRestoreOptions{DestinationMode: RestoreDestOriginalFolder})
	if err != nil || origOut.RestoredCount != 0 {
		t.Fatalf("empty original restore: %+v err=%v", origOut, err)
	}
}

func mustFindFolder(t *testing.T, dst *Store, parent *int64, name string) int64 {
	t.Helper()
	fid, ok, err := dst.FolderByName(parent, name)
	if err != nil || !ok {
		t.Fatalf("folder %q missing: ok=%v err=%v", name, ok, err)
	}
	return fid
}

func verifyRestoredMail(t *testing.T, dst *Store) {
	t.Helper()
	recMailFID := mustFindFolder(t, dst, nil, "Recovered Set")
	msgs, err := dst.ListMessages(recMailFID)
	if err != nil || len(msgs) != 1 || !msgs[0].HasAttachments {
		t.Fatalf("restored mail list mismatch: %+v err=%v", msgs, err)
	}
	raw, err := dst.GetMessageRaw(recMailFID, msgs[0].UID)
	wantB64 := []byte(base64.StdEncoding.EncodeToString([]byte("attachment payload")))
	if err != nil || !bytes.Contains(raw, wantB64) {
		t.Fatalf("restored mail attachment missing: err=%v len=%d", err, len(raw))
	}
	assertRestoredAttachBytes(t, dst, msgs[0].ID, []byte("attachment payload"))
	bItems, err := dst.ListBackupItems(recMailFID, "mail", "", 10)
	if err != nil || len(bItems) != 1 || !bItems[0].HasAttachments {
		t.Fatalf("ListBackupItems HasAttachments mismatch: %+v err=%v", bItems, err)
	}
}

func assertRestoredAttachBytes(t *testing.T, dst *Store, mid int64, want []byte) {
	t.Helper()
	obj, err := dst.OpenMessage(mid)
	if err != nil || len(obj.Attachments) != 1 {
		t.Fatalf("restored mail attachments len mismatch: err=%v", err)
	}
	attData, ok := obj.Attachments[0].Props.Get(mapi.PrAttachDataBin)
	if !ok || !bytes.Equal(attData.([]byte), want) {
		t.Fatalf("restored attachment bytes mismatch: ok=%v", ok)
	}
}

func verifyRestoredFolder(t *testing.T, dst *Store, folderBundle ItemRestoreBundle) {
	t.Helper()
	fOut, err := dst.ImportRestoreBundle(folderBundle, ItemRestoreOptions{
		DestinationMode: RestoreDestOriginalFolder, SkipDuplicates: true,
	})
	if err != nil || fOut.RestoredCount != 1 {
		t.Fatalf("folder restore original: %+v err=%v", fOut, err)
	}
	projFID := mustFindFolder(t, dst, nil, "Projects")
	alphaFID := mustFindFolder(t, dst, &projFID, "Alpha")
	alphaMsgs, err := dst.ListMessages(alphaFID)
	if err != nil || len(alphaMsgs) != 1 || alphaMsgs[0].Subject != "Alpha Spec" {
		t.Fatalf("restored alpha mail mismatch: %+v err=%v", alphaMsgs, err)
	}
}

func TestItemRestoreRejectsHostileInputs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer closeLoggedTest(t, st)

	if _, err := st.ExportRestoreBundleForItems(nil); err == nil {
		t.Fatal("expected error for empty messageIDs")
	}
	if _, err := st.ExportRestoreBundleForFolder(999999, false); err == nil {
		t.Fatal("expected error for unknown folder")
	}
	if _, err := st.ListBackupItems(999999, "", "", 10); err == nil {
		t.Fatal("expected error for browsing unknown folder")
	}
}
