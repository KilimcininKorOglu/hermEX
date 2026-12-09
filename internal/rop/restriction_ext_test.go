package rop

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/ics"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeMListAccounts struct {
	ropRouteResolver
	members map[string][]string
}

func (f fakeMListAccounts) BrowseMListMembers(listAddr string) ([]string, bool, error) {
	m, ok := f.members[strings.ToLower(listAddr)]
	return m, ok, nil
}

func seedExtRestrictionMessage(t *testing.T, dir, subject, attachName string, attachData []byte) int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	raw := []byte("From: alice@hermex.test\r\nSubject: " + subject + "\r\n\r\nhello world\r\n")
	if attachName != "" {
		raw = []byte("From: alice@hermex.test\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhi")
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if attachName != "" {
		ap := mapi.PropertyValues{
			{Tag: mapi.PrAttachFilename, Value: attachName},
			{Tag: mapi.PrAttachDataBin, Value: attachData},
			{Tag: mapi.PrAttachMethod, Value: int32(1)},
		}
		attID, attNum, err := st.CreateAttachment(info.ID, ap)
		if err != nil || attID <= 0 {
			t.Fatalf("CreateAttachment(%d) = (%d, %d, %v)", info.ID, attID, attNum, err)
		}
	}
	return info.ID
}

func TestExtendedRestrictionTypesAndRegexSafety(t *testing.T) {
	dir := provisionedDir(t)
	firstID := seedExtRestrictionMessage(t, dir, "Café Meeting", "notes.txt", []byte("alpha"))
	secondID := seedExtRestrictionMessage(t, dir, "Budget Review", "", nil)

	accts := fakeMListAccounts{
		ropRouteResolver: ropRouteResolver{sameScope: true},
		members:          map[string][]string{"eng@hermex.test": {"alice@hermex.test"}},
	}
	sess := NewSession(dir, accts, "alice@hermex.test")
	defer sess.Close()
	tableH := openInboxContentsTable(t, sess)
	cols := []mapi.PropTag{mapi.PrMid}
	mustDispatchOK(t, sess, buildSetColumns(0, cols), []uint32{tableH}, ropSetColumns)

	// FL_IGNORENONSPACE matches "Café Meeting" when searching "cafe".
	resNonSpace := &mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: fuzzySubString | fuzzyIgnoreCase | fuzzyIgnoreNonSpace,
		PropTag:    mapi.PrSubject,
		PropVal:    mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: "cafe"},
	}}
	mustDispatchOK(t, sess, buildRestrict(0, resNonSpace), []uint32{tableH}, ropRestrict)
	origNS, rows := queryRowsResponse(t, dispatchOn(sess, buildQueryRows(0, 0, 1, 10), tableH), cols)
	if origNS == 0 {
		t.Fatal("unexpected zero bookmark origin")
	}
	assertMIDs(t, rows, firstID)

	// RelopRE matches subject regex while skipping non-matching messages.
	resRE := &mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopRE,
		PropTag: mapi.PrSubject,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: "^Budget\\s+Rev"},
	}}
	mustDispatchOK(t, sess, buildRestrict(0, resRE), []uint32{tableH}, ropRestrict)
	origRE, rows := queryRowsResponse(t, dispatchOn(sess, buildQueryRows(0, 0, 1, 10), tableH), cols)
	if origRE == 0 {
		t.Fatal("unexpected zero bookmark origin")
	}
	assertMIDs(t, rows, secondID)

	// Adversarial oversized regex (>1024 bytes) is refused cleanly with ecNotSupported.
	hugeRE := &mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopRE,
		PropTag: mapi.PrSubject,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: strings.Repeat("a", 1025)},
	}}
	wantEC(t, dispatchOn(sess, buildRestrict(0, hugeRE), tableH), ropRestrict, ecNotSupported, "oversized regex")

	verifySubCountAndMemberRestrictions(t, sess, tableH, cols, firstID)
}

func verifySubCountAndMemberRestrictions(t *testing.T, sess *Session, tableH uint32, cols []mapi.PropTag, firstID int64) {
	t.Helper()
	// ResSub + ResSize checks attachment payload length >= 5.
	subRes := &mapi.Restriction{Type: mapi.ResSub, Value: mapi.SubRestriction{
		SubObject: uint32(mapi.PrMessageAttachments),
		Res: mapi.Restriction{Type: mapi.ResSize, Value: mapi.SizeRestriction{
			Relop: mapi.RelopGE, PropTag: mapi.PrAttachDataBin, Size: 5,
		}},
	}}
	mustDispatchOK(t, sess, buildRestrict(0, subRes), []uint32{tableH}, ropRestrict)
	origSub, rows := queryRowsResponse(t, dispatchOn(sess, buildQueryRows(0, 0, 1, 10), tableH), cols)
	if origSub == 0 {
		t.Fatal("unexpected zero bookmark origin")
	}
	assertMIDs(t, rows, firstID)

	// ResCount(1) wraps ResSub and matches the one message with an attachment >= 5 bytes.
	cntRes := &mapi.Restriction{Type: mapi.ResCount, Value: mapi.CountRestriction{
		Count:  1,
		SubRes: *subRes,
	}}
	mustDispatchOK(t, sess, buildRestrict(0, cntRes), []uint32{tableH}, ropRestrict)
	origCnt, cntRows := queryRowsResponse(t, dispatchOn(sess, buildQueryRows(0, 0, 1, 10), tableH), cols)
	if origCnt == 0 {
		t.Fatal("unexpected zero bookmark origin")
	}
	assertMIDs(t, cntRows, firstID)

	// RelopMemberOfDL resolves org-scoped distribution list membership via MListMemberBrowser.
	dlRes := &mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.RelopMemberOfDL,
		PropTag: mapi.PrSenderEmailAddress,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSenderEmailAddress, Value: "eng@hermex.test"},
	}}
	mustDispatchOK(t, sess, buildRestrict(0, dlRes), []uint32{tableH}, ropRestrict)
	origDL, dlRows := queryRowsResponse(t, dispatchOn(sess, buildQueryRows(0, 0, 1, 10), tableH), cols)
	if origDL == 0 {
		t.Fatal("unexpected zero bookmark origin")
	}
	if len(dlRows) != 2 {
		t.Fatalf("MemberOfDL rows = %d, want 2", len(dlRows))
	}
}

func TestSearchFolderRejectsUnsupportedRestriction(t *testing.T) {
	dir := provisionedDir(t)
	sess, finderH := ownerFinder(t, dir)
	fid, sfH := createSearchFolderROP(t, sess, finderH, "BadSearch")

	badRes := &mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop:   mapi.Relop(0x55),
		PropTag: mapi.PrSubject,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: "x"},
	}}
	req := toROPRequest(ropSetSearchCriteria, 0, setCriteriaBody(t, badRes, folderEIDs(int64(mapi.PrivateFIDInbox)), 0))
	wantEC(t, dispatchOn(sess, req, sfH), ropSetSearchCriteria, ecNotSupported, "SearchCriteria unsupported relop")
	if fid <= 0 {
		t.Fatalf("unexpected search folder id %d", fid)
	}
}

func buildSyncConfigureRestricted(inIdx, outIdx, syncType uint8, syncFlags uint16, r *mapi.Restriction, propTags []mapi.PropTag) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropSynchronizationConfigure)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint8(outIdx)
	b.Uint8(syncType)
	b.Uint8(0)
	b.Uint16(syncFlags)
	if r == nil {
		b.Uint16(0)
	} else {
		rb := ext.NewPush(ext.FlagUTF16)
		mustBuild(rb.Restriction(*r))
		raw := rb.Bytes()
		b.Uint16(uint16(len(raw))) // #nosec G115 -- test restriction fits 16-bit size prefix
		b.Raw(raw)
	}
	b.Uint32(0)
	mustBuild(b.PropTags(propTags))
	return b.Bytes()
}

func TestICSSyncConfigureRestrictionAndPrivateDelegate(t *testing.T) {
	dir := provisionedDir(t)
	firstID := seedInboxMessage(t, dir, "Alpha Match")
	secondID := seedInboxMessage(t, dir, "Beta Skip")

	sess := NewSession(dir, nil, "alice@hermex.test")
	defer sess.Close()
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon", 0xFFFFFFFF)[0]
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	folderH := dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenInbox", logonH, 0xFFFFFFFF)[1]

	matchAlpha := &mapi.Restriction{Type: mapi.ResProperty, Value: mapi.PropertyRestriction{
		Relop: mapi.RelopEQ, PropTag: mapi.PrSubject,
		PropVal: mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: "Alpha Match"},
	}}
	// Hierarchy sync with a non-empty restriction must return ecInvalidParam.
	wantEC(t, dispatchOn(sess, buildSyncConfigureRestricted(0, 1, objectstore.SyncTypeHierarchy, 0, matchAlpha, nil), folderH, 0xFFFFFFFF),
		ropSynchronizationConfigure, ecInvalidParam, "Hierarchy sync with restriction")

	// Initial restricted Contents sync downloads only Alpha Match.
	const icsFlags = objectstore.SyncUnicode | objectstore.SyncNormal | objectstore.SyncReadState | objectstore.SyncOnlySpecifiedProps
	handles := dispatchOK(t, sess, buildSyncConfigureRestricted(0, 1, objectstore.SyncTypeContents, icsFlags, matchAlpha, []mapi.PropTag{mapi.PrSubject}),
		ropSynchronizationConfigure, "ContentsSyncRestricted", folderH, 0xFFFFFFFF)
	subjects := collectSyncSubjects(drainSyncDownload(t, sess, handles, 1))
	if len(subjects) != 1 || subjects[0] != "Alpha Match" {
		t.Fatalf("restricted ICS subjects = %v, want [Alpha Match] (secondID=%d)", subjects, secondID)
	}

	verifyICSNoLongerInScope(t, dir, sess, folderH, firstID, matchAlpha)
	verifyICSDelegateHidesPrivate(t, dir)
}

func collectSyncSubjects(items []ics.Item) []string {
	var subjects []string
	for i := range items {
		prop := items[i].Prop
		if prop != nil && prop.Tag == mapi.PrSubject {
			if v, ok := prop.Value.(string); ok {
				subjects = append(subjects, v)
			}
		}
	}
	return subjects
}

func hasSyncMetaTag(items []ics.Item, tag uint32) bool {
	for i := range items {
		if items[i].Prop != nil && items[i].Prop.Tag == mapi.PropTag(tag) {
			return true
		}
	}
	return false
}

func verifyICSNoLongerInScope(t *testing.T, dir string, sess *Session, folderH uint32, firstID int64, matchAlpha *mapi.Restriction) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = st.ModifyMessageProperties(firstID, mapi.PropertyValues{{Tag: mapi.PrSubject, Value: "Renamed Out Of Scope"}})
	mustClose(t, st)
	if err != nil {
		t.Fatal(err)
	}

	const metaTagIdsetGiven uint32 = 0x40170003
	const icsFlags = objectstore.SyncUnicode | objectstore.SyncNormal | objectstore.SyncReadState | objectstore.SyncOnlySpecifiedProps
	handles := dispatchOK(t, sess, buildSyncConfigureRestricted(0, 1, objectstore.SyncTypeContents, icsFlags, matchAlpha, []mapi.PropTag{mapi.PrSubject}),
		ropSynchronizationConfigure, "ContentsSyncDelta", folderH, 0xFFFFFFFF)
	syncH := handles[1]
	mustDispatchOK(t, sess, buildStateStreamBegin(1, metaTagIdsetGiven), []uint32{folderH, syncH}, ropSyncUploadStateStreamBegin)
	givenBytes := encodeSingleSourceKeyIDSet(t, dir, firstID)
	mustDispatchOK(t, sess, buildStateStreamContinue(1, givenBytes), []uint32{folderH, syncH}, ropSyncUploadStateStreamContinue)
	mustDispatchOK(t, sess, buildStateStreamEnd(1), []uint32{folderH, syncH}, ropSyncUploadStateStreamEnd)

	items := drainSyncDownload(t, sess, []uint32{folderH, syncH}, 1)
	if !hasSyncMetaTag(items, ics.MetaTagIdsetNoLongerInScope) {
		t.Fatalf("restricted ICS delta missing MetaTagIdsetNoLongerInScope after message left scope (items=%s)", fmt.Sprintf("%+v", items))
	}
}

func encodeSingleSourceKeyIDSet(t *testing.T, dir string, msgID int64) []byte {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	m, err := st.ReplicaMapper()
	if err != nil {
		t.Fatal(err)
	}
	set := ics.NewIDSet(ics.FormGUIDLoose, m)
	// #nosec G115 -- msgID is non-negative objectstore id
	if !set.Append(mapi.MakeEIDEx(1, uint64(msgID))) {
		t.Fatalf("Append(%d) failed", msgID)
	}
	raw, err := set.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func verifyICSDelegateHidesPrivate(t *testing.T, ownerDir string) {
	t.Helper()
	st, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	privInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@hermex.test\r\nSubject: TopSecret\r\n\r\nhidden\r\n"), time.Unix(1700000100, 0), 0)
	if err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	if err := st.ModifyMessageProperties(privInfo.ID, mapi.PropertyValues{{Tag: mapi.PrSensitivity, Value: int32(2)}}); err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "bob@hermex.test", Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	}); err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	mustClose(t, st)

	accts := ropRouteResolver{
		sameScope: true,
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: ownerDir, hs: 1},
		},
	}
	bobSess := NewSession(provisionedDir(t), accts, "bob@hermex.test")
	defer bobSess.Close()
	delH := dispatchOK(t, bobSess, delegateLogonRequest(0, 0x01, userDNFor("alice@hermex.test")), ropLogon, "DelLogon", 0xFFFFFFFF)[0]
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	folderH := dispatchOK(t, bobSess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "DelOpenInbox", delH, 0xFFFFFFFF)[1]
	const icsFlags = objectstore.SyncUnicode | objectstore.SyncNormal | objectstore.SyncReadState | objectstore.SyncOnlySpecifiedProps
	handles := dispatchOK(t, bobSess, buildSyncConfigureRestricted(0, 1, objectstore.SyncTypeContents, icsFlags, nil, []mapi.PropTag{mapi.PrSubject}),
		ropSynchronizationConfigure, "DelSync", folderH, 0xFFFFFFFF)
	subjects := collectSyncSubjects(drainSyncDownload(t, bobSess, handles, 1))
	for i := range subjects {
		if subjects[i] == "TopSecret" {
			t.Fatalf("delegate without ViewPrivateItems synced private subject %q via ICS", subjects[i])
		}
	}
}
