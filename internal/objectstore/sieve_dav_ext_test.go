package objectstore

import (
	"bytes"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

func TestSieveDuplicatesLifecycleAndRefresh(t *testing.T) {
	st := openSieveTestStore(t)
	now := time.Unix(1700000000, 0).UTC()

	dup, err := st.IsSieveDuplicate("h1", "<id-1@example.com>", now)
	mustSieveNoErr(t, "initial IsSieveDuplicate", err)
	if dup {
		t.Fatal("expected no duplicate initially")
	}

	err = st.RecordSieveDuplicates([]SieveDuplicateRecord{
		{Handle: "h1", UniqueID: "<id-1@example.com>", ExpiresAt: now.Add(60 * time.Second)},
		{Handle: "h1", UniqueID: "<id-expired@example.com>", ExpiresAt: now.Add(-1 * time.Second)},
	}, now)
	mustSieveNoErr(t, "RecordSieveDuplicates", err)

	assertDupState(t, st, "h1", "<id-1@example.com>", now.Add(10*time.Second), true)
	assertDupState(t, st, "h1", "<ID-1@example.com>", now.Add(10*time.Second), false)
	assertDupState(t, st, "other", "<id-1@example.com>", now.Add(10*time.Second), false)
	assertDupState(t, st, "h1", "<id-1@example.com>", now.Add(61*time.Second), false)

	err = st.RecordSieveDuplicates([]SieveDuplicateRecord{
		{Handle: "h1", UniqueID: "<id-1@example.com>", ExpiresAt: now.Add(120 * time.Second), RefreshOnHit: true},
	}, now.Add(30*time.Second))
	mustSieveNoErr(t, "RecordSieveDuplicates refresh", err)
	assertDupState(t, st, "h1", "<id-1@example.com>", now.Add(90*time.Second), true)
}

func assertDupState(t *testing.T, st *Store, handle, uid string, at time.Time, want bool) {
	t.Helper()
	got, err := st.IsSieveDuplicate(handle, uid, at)
	mustSieveNoErr(t, "IsSieveDuplicate", err)
	if got != want {
		t.Fatalf("IsSieveDuplicate(%q, %q, %v) = %v, want %v", handle, uid, at, got, want)
	}
}

func TestIMAPMetadataCRUDCopyAndFolderDelete(t *testing.T) {
	st := openSieveTestStore(t)
	fid, err := st.CreateFolder(nil, "Annotated")
	mustSieveNoErr(t, "CreateFolder", err)

	val := "my-script"
	mustSieveNoErr(t, "SetIMAPMetadata", st.SetIMAPMetadata(fid, "/SHARED/IMAPSIEVE/SCRIPT", &val))

	got, found, err := st.GetIMAPMetadata(fid, "/shared/imapsieve/script")
	mustSieveNoErr(t, "GetIMAPMetadata", err)
	if !found || got != "my-script" {
		t.Fatalf("GetIMAPMetadata = (%q, %v), want (my-script, true)", got, found)
	}

	comment := "notes"
	mustSieveNoErr(t, "SetIMAPMetadata comment", st.SetIMAPMetadata(fid, "/private/comment", &comment))
	list, err := st.ListIMAPMetadata(fid, "")
	mustSieveNoErr(t, "ListIMAPMetadata", err)
	if len(list) != 2 {
		t.Fatalf("ListIMAPMetadata len = %d, want 2", len(list))
	}

	dstFID, err := st.CreateFolder(nil, "AnnotatedCopy")
	mustSieveNoErr(t, "CreateFolder dst", err)
	mustSieveNoErr(t, "CopyIMAPMetadata", st.CopyIMAPMetadata(fid, dstFID))
	copied, found, err := st.GetIMAPMetadata(dstFID, "/shared/imapsieve/script")
	mustSieveNoErr(t, "GetIMAPMetadata copied", err)
	if !found || copied != "my-script" {
		t.Fatalf("copied metadata = (%q, %v)", copied, found)
	}

	mustSieveNoErr(t, "DeleteFolder", st.DeleteFolder(fid))
	afterDel, err := st.ListIMAPMetadata(fid, "")
	mustSieveNoErr(t, "ListIMAPMetadata after DeleteFolder", err)
	if len(afterDel) != 0 {
		t.Fatalf("expected metadata cleanup after DeleteFolder, got %d entries", len(afterDel))
	}
}

func TestCalendarAvailabilityClearedByWorkHours(t *testing.T) {
	st := openSeededStore(t)
	mustSieveNoErr(t, "SetCalendarAvailability", st.SetCalendarAvailability("<C:calendar-availability xmlns:C=\"urn:ietf:params:xml:ns:caldav\">BEGIN:VCALENDAR</C:calendar-availability>"))
	raw, found, err := st.GetCalendarAvailability()
	mustSieveNoErr(t, "GetCalendarAvailability", err)
	if !found || raw == "" {
		t.Fatalf("expected stored calendar availability, found=%v", found)
	}

	err = st.SetWorkHours(oxcfg.DefaultWorkHours())
	mustSieveNoErr(t, "SetWorkHours", err)
	gotAfter, foundAfter, err := st.GetCalendarAvailability()
	mustSieveNoErr(t, "GetCalendarAvailability after SetWorkHours", err)
	if foundAfter || gotAfter != "" {
		t.Fatal("expected SetWorkHours to invalidate cached DAV calendar-availability")
	}
}

func mustSetupManagedAttachEvent(t *testing.T, st *Store) int64 {
	t.Helper()
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Appointment")
	props.Set(mapi.PrSubject, "Design Review")
	msgID, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), &oxcmail.Message{Props: props})
	mustSieveNoErr(t, "CreateMessage", err)

	// Add an internal MAPI recurrence exception attachment that must be ignored.
	var excProps mapi.PropertyValues
	excProps.Set(mapi.PrAttachMethod, int32(mapi.AttachEmbeddedMsg))
	excProps.Set(mapi.PrAttachmentHidden, true)
	excProps.Set(mapi.PrAttachmentFlags, int32(mapi.AttachmentFlagException))
	attID, attachNum, err := st.CreateAttachment(msgID, excProps)
	mustSieveNoErr(t, "CreateAttachment exception", err)
	if attID <= 0 {
		t.Fatalf("unexpected exception attach id=%d num=%d", attID, attachNum)
	}
	return msgID
}

func mustVerifyManagedUpdate(t *testing.T, st *Store, msgID int64, info1 ManagedAttachmentInfo, cnAfterCreate uint64) (ManagedAttachmentInfo, uint64) {
	t.Helper()
	payload2 := []byte("updated notes")
	info2, cnAfterUpdate, err := st.UpdateManagedAttachment(msgID, info1.ManagedID, "notes.txt", "text/plain", payload2)
	mustSieveNoErr(t, "UpdateManagedAttachment", err)
	if info2.ManagedID == "" || info2.ManagedID == info1.ManagedID || cnAfterUpdate <= cnAfterCreate {
		t.Fatalf("expected rotated ManagedID and higher CN, got old=%q new=%q", info1.ManagedID, info2.ManagedID)
	}
	foundInfo, data, delMsg, found, err := st.FindManagedAttachment(info2.ManagedID)
	mustSieveNoErr(t, "FindManagedAttachment", err)
	if !found || delMsg || !bytes.Equal(data, payload2) || foundInfo.Filename != "notes.txt" {
		t.Fatalf("FindManagedAttachment mismatch: found=%v del=%v info=%+v", found, delMsg, foundInfo)
	}
	return info2, cnAfterUpdate
}

func mustVerifyManagedDelete(t *testing.T, st *Store, msgID int64, info2 ManagedAttachmentInfo, cnAfterUpdate uint64) {
	t.Helper()
	cnAfterDelete, err := st.DeleteManagedAttachment(msgID, info2.ManagedID)
	mustSieveNoErr(t, "DeleteManagedAttachment", err)
	if cnAfterDelete <= cnAfterUpdate {
		t.Fatalf("expected higher CN after delete: %d <= %d", cnAfterDelete, cnAfterUpdate)
	}
	foundInfoDel, dataDel, delMsgAfter, foundAfterDel, err := st.FindManagedAttachment(info2.ManagedID)
	mustSieveNoErr(t, "FindManagedAttachment after delete", err)
	if foundAfterDel || delMsgAfter || len(dataDel) > 0 || foundInfoDel.ManagedID != "" {
		t.Fatalf("expected deleted attachment to not be found, got %+v", foundInfoDel)
	}
}

func mustVerifyManagedUpdateDelete(t *testing.T, st *Store, msgID int64, info1 ManagedAttachmentInfo, cnAfterCreate uint64) {
	t.Helper()
	info2, cnAfterUpdate := mustVerifyManagedUpdate(t, st, msgID, info1, cnAfterCreate)
	mustVerifyManagedDelete(t, st, msgID, info2, cnAfterUpdate)
}

func TestManagedAttachmentLifecycleAndExceptionIsolation(t *testing.T) {
	st := openSeededStore(t)
	msgID := mustSetupManagedAttachEvent(t, st)
	cnBefore, err := st.MessageChangeNumber(msgID)
	mustSieveNoErr(t, "MessageChangeNumber before", err)

	info1, cnAfterCreate, err := st.CreateManagedAttachment(msgID, "agenda.pdf", "application/pdf", "", []byte("%PDF-1.4\nhello\n"))
	mustSieveNoErr(t, "CreateManagedAttachment", err)
	if info1.ManagedID == "" || cnAfterCreate <= cnBefore {
		t.Fatalf("unexpected create result: %+v cnBefore=%d cnAfter=%d", info1, cnBefore, cnAfterCreate)
	}

	list, err := st.ListCalendarAttachments(msgID)
	mustSieveNoErr(t, "ListCalendarAttachments", err)
	if len(list) != 1 || list[0].ManagedID != info1.ManagedID || list[0].Filename != "agenda.pdf" {
		t.Fatalf("unexpected attachment list (exception leaked?): %+v", list)
	}
	mustVerifyManagedUpdateDelete(t, st, msgID, info1, cnAfterCreate)
}
