package objectstore

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
)

func openTestPublicStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenPublic(t.TempDir())
	if err != nil {
		t.Fatalf("OpenPublic: %v", err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close public store: %v", cErr)
		}
	})
	return st
}

func mustCreatePublicFolder(t *testing.T, st *Store, parent *int64, name string) int64 {
	t.Helper()
	fid, err := st.CreateFolder(parent, name)
	if err != nil {
		t.Fatalf("CreateFolder(%q): %v", name, err)
	}
	return fid
}

func mustPostMeta(t *testing.T, st *Store, id int64) PostThreadInfo {
	t.Helper()
	meta, err := st.MessagePostMeta(id)
	if err != nil {
		t.Fatalf("MessagePostMeta(%d): %v", id, err)
	}
	return meta
}

func TestAppendAndUpdatePostPreservesCreatorAndClass(t *testing.T) {
	st := openTestPublicStore(t)
	fid := mustCreatePublicFolder(t, st, nil, "Announcements")
	raw := []byte("From: Alice <alice@hermex.test>\r\nSubject: Sprint Update\r\nMessage-ID: <post-1@hermex.test>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nInitial post body.\r\n")
	info, err := st.AppendPost(fid, raw, time.Unix(1720000000, 0).UTC(), 0, PostMeta{CreatorEmail: "Alice@hermex.test"})
	if err != nil {
		t.Fatalf("AppendPost: %v", err)
	}
	assertInitialPostProps(t, st, info.ID)

	editedRaw := []byte("From: Bob <bob@hermex.test>\r\nSubject: Sprint Update v2\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Edited body</p>\r\n")
	updated, err := st.UpdatePost(fid, info.UID, editedRaw, "Bob@hermex.test")
	if err != nil {
		t.Fatalf("UpdatePost: %v", err)
	}
	if updated.UID <= info.UID {
		t.Fatalf("updated UID = %d, expected > %d", updated.UID, info.UID)
	}
	assertUpdatedPostProps(t, st, fid, updated)
}

func assertInitialPostProps(t *testing.T, st *Store, id int64) {
	t.Helper()
	meta := mustPostMeta(t, st, id)
	if meta.MessageClass != "IPM.Post" || meta.Creator != "alice@hermex.test" || len(meta.ConvIndex) < 22 {
		t.Fatalf("initial post metadata mismatch: %+v", meta)
	}
	props, err := st.GetMessageProperties(id, mapi.PrIconIndex)
	if err != nil {
		t.Fatalf("GetMessageProperties: %v", err)
	}
	vIcon, hasIcon := props.Get(mapi.PrIconIndex)
	if !hasIcon || vIcon != int32(1) {
		t.Fatalf("PrIconIndex = %v (has=%v), want 1", vIcon, hasIcon)
	}
}

func assertUpdatedPostProps(t *testing.T, st *Store, fid int64, updated MessageInfo) {
	t.Helper()
	afterMeta := mustPostMeta(t, st, updated.ID)
	if afterMeta.Creator != "alice@hermex.test" || afterMeta.MessageClass != "IPM.Post" {
		t.Fatalf("metadata after update mismatch: %+v", afterMeta)
	}
	afterProps, err := st.GetMessageProperties(updated.ID, mapi.PrLastModifierName)
	if err != nil {
		t.Fatalf("GetMessageProperties after update: %v", err)
	}
	mod, ok := stringProp(afterProps, mapi.PrLastModifierName)
	if !ok || mod != "bob@hermex.test" {
		t.Fatalf("PrLastModifierName = %q (ok=%v), want bob@hermex.test", mod, ok)
	}
	servedRaw, err := st.GetMessageRaw(fid, updated.UID)
	if err != nil || !strings.Contains(string(servedRaw), "Edited body") {
		t.Fatalf("GetMessageRaw updated err=%v body=%s", err, string(servedRaw))
	}
}

func TestReplyAndMoveCopyPostThreadingAndOwnership(t *testing.T) {
	st := openTestPublicStore(t)
	srcFID := mustCreatePublicFolder(t, st, nil, "SourceBoard")
	dstFID := mustCreatePublicFolder(t, st, nil, "DestBoard")
	t0 := time.Unix(1720001000, 0).UTC()
	parentRaw := []byte("From: Alice <alice@hermex.test>\r\nSubject: Topic A\r\nMessage-ID: <root@hermex.test>\r\nContent-Type: text/plain\r\n\r\nRoot\r\n")
	parentInfo, err := st.AppendPost(srcFID, parentRaw, t0, 0, PostMeta{CreatorEmail: "alice@hermex.test"})
	if err != nil {
		t.Fatalf("AppendPost root: %v", err)
	}
	parentMeta := mustPostMeta(t, st, parentInfo.ID)
	childIdx := conversation.ChildIndex(parentMeta.ConvIndex, t0.Add(time.Minute))
	replyRaw := []byte("From: Bob <bob@hermex.test>\r\nSubject: Re: Topic A\r\nIn-Reply-To: <root@hermex.test>\r\nReferences: <root@hermex.test>\r\nContent-Type: text/plain\r\n\r\nReply\r\n")
	replyInfo, err := st.AppendPost(srcFID, replyRaw, t0.Add(time.Minute), 0, PostMeta{
		CreatorEmail: "bob@hermex.test",
		ConvTopic:    parentMeta.ConvTopic,
		ConvIndex:    childIdx,
	})
	if err != nil {
		t.Fatalf("AppendPost reply: %v", err)
	}
	replyMeta := mustPostMeta(t, st, replyInfo.ID)
	if !bytes.Equal(replyMeta.ConvIndex, childIdx) || len(replyMeta.ConvIndex) != 27 {
		t.Fatalf("reply ConvIndex len=%d, want 27", len(replyMeta.ConvIndex))
	}
	assertCopyPreservesPost(t, st, srcFID, replyInfo.UID, dstFID)
	assertOwnershipRights(t)
}

func assertCopyPreservesPost(t *testing.T, st *Store, srcFID int64, uid uint32, dstFID int64) {
	t.Helper()
	copied, err := st.CopyMessage(srcFID, uid, dstFID)
	if err != nil {
		t.Fatalf("CopyMessage: %v", err)
	}
	copiedMeta := mustPostMeta(t, st, copied.ID)
	if copiedMeta.Creator != "bob@hermex.test" || copiedMeta.MessageClass != "IPM.Post" {
		t.Fatalf("copied post lost metadata: %+v", copiedMeta)
	}
}

func assertOwnershipRights(t *testing.T) {
	t.Helper()
	if !CanEditMessage(mapi.RightsAuthor, "bob@hermex.test", "bob@hermex.test") ||
		CanEditMessage(mapi.RightsAuthor, "alice@hermex.test", "bob@hermex.test") ||
		!CanEditMessage(mapi.RightsEditor, "alice@hermex.test", "bob@hermex.test") {
		t.Fatal("CanEditMessage ownership check failed")
	}
	if !CanDeleteMessage(mapi.RightsNoneditingAuthor, "bob@hermex.test", "bob@hermex.test") ||
		CanDeleteMessage(mapi.RightsNoneditingAuthor, "alice@hermex.test", "bob@hermex.test") {
		t.Fatal("CanDeleteMessage ownership check failed")
	}
}

func TestCopyPermissionsAndHasOtherOwner(t *testing.T) {
	st := openTestPublicStore(t)
	parentFID := mustCreatePublicFolder(t, st, nil, "Parent")
	subFID := mustCreatePublicFolder(t, st, &parentFID, "Child")
	mustModifyPerms(t, st, parentFID, []PermissionChange{
		{Op: PermAdd, MemberID: mapi.MemberIDDefault, Rights: mapi.RightsReviewer},
		{Op: PermAdd, Username: "alice@hermex.test", Rights: mapi.RightsOwner},
	})
	if err := st.CopyPermissions(parentFID, subFID); err != nil {
		t.Fatalf("CopyPermissions: %v", err)
	}
	subPerms := mustListPerms(t, st, subFID, 2)
	if HasOtherOwner(subPerms, subPerms[1].MemberID) {
		t.Fatalf("expected no other owner besides alice in %+v", subPerms)
	}
	mustModifyPerms(t, st, subFID, []PermissionChange{
		{Op: PermAdd, Username: "bob@hermex.test", Rights: mapi.RightsOwner},
	})
	subPerms = mustListPerms(t, st, subFID, 3)
	if !HasOtherOwner(subPerms, subPerms[1].MemberID) {
		t.Fatalf("expected second owner bob in %+v", subPerms)
	}
}

func mustModifyPerms(t *testing.T, st *Store, fid int64, changes []PermissionChange) {
	t.Helper()
	if err := st.ModifyPermissions(fid, false, changes); err != nil {
		t.Fatalf("ModifyPermissions(%d): %v", fid, err)
	}
}

func mustListPerms(t *testing.T, st *Store, fid int64, wantLen int) []PermissionEntry {
	t.Helper()
	perms, err := st.ListPermissions(fid)
	if err != nil {
		t.Fatalf("ListPermissions(%d): %v", fid, err)
	}
	if len(perms) != wantLen {
		t.Fatalf("perms len = %d, want %d: %+v", len(perms), wantLen, perms)
	}
	return perms
}
