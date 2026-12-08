package rop

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type stubArchiveResolver struct {
	byEmail map[string]directory.ArchiveInfo
	byGUID  map[string]directory.ArchiveInfo
}

func (r stubArchiveResolver) GetArchiveInfo(user string) (directory.ArchiveInfo, bool, error) {
	info, ok := r.byEmail[strings.ToLower(user)]
	return info, ok, nil
}

func (r stubArchiveResolver) ResolveArchiveByGUID(guid string) (directory.ArchiveInfo, bool, error) {
	info, ok := r.byGUID[strings.ToLower(guid)]
	return info, ok, nil
}

func newArchiveTestFixture(t *testing.T, quotaKB int64) (aliceDir, aliceArchDir string, resolver stubArchiveResolver) {
	t.Helper()
	aliceDir = provisionedDir(t)
	aliceArchDir = provisionedDir(t)
	aliceInfo := directory.ArchiveInfo{
		Username:    "alice@hermex.test",
		Enabled:     true,
		GUID:        "11111111-2222-3333-4444-555555555555",
		DisplayName: "In-Place Archive - Alice",
		Maildir:     aliceArchDir,
		QuotaKB:     quotaKB,
	}
	bobInfo := directory.ArchiveInfo{
		Username:    "bob@hermex.test",
		Enabled:     true,
		GUID:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		DisplayName: "In-Place Archive - Bob",
		Maildir:     provisionedDir(t),
		QuotaKB:     1024,
	}
	disabledInfo := directory.ArchiveInfo{
		Username: "carol@hermex.test",
		Enabled:  false,
		GUID:     "99999999-8888-7777-6666-555555555555",
		Maildir:  provisionedDir(t),
	}
	resolver = stubArchiveResolver{
		byEmail: map[string]directory.ArchiveInfo{
			"alice@hermex.test": aliceInfo,
			"bob@hermex.test":   bobInfo,
			"carol@hermex.test": disabledInfo,
		},
		byGUID: map[string]directory.ArchiveInfo{
			aliceInfo.GUID:    aliceInfo,
			bobInfo.GUID:      bobInfo,
			disabledInfo.GUID: disabledInfo,
		},
	}
	return aliceDir, aliceArchDir, resolver
}

func archiveLegacyDN(guid string) string {
	return "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=archive-" + guid
}

func archiveSMTPDN(guid, domain string) string {
	return "/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=" + guid + "@" + domain
}

func openStoreInbox(t *testing.T, sess *Session, essdn string) (uint32, uint32) {
	t.Helper()
	logonH := dispatchOK(t, sess, delegateLogonRequest(0, 0x01, essdn), ropLogon, "logon", 0xFFFFFFFF)[0]
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	inboxH := dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenFolder(Inbox)", logonH, 0xFFFFFFFF)[1]
	return logonH, inboxH
}

func countFolderMessages(t *testing.T, dir string, folderID int64) []objectstore.MessageInfo {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting(%s): %v", dir, err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatalf("Close(%s): %v", dir, cerr)
		}
	}()
	msgs, err := st.ListMessages(folderID)
	if err != nil {
		t.Fatalf("ListMessages(%d): %v", folderID, err)
	}
	return msgs
}

func TestArchiveLogonOwnAndAdversarial(t *testing.T) {
	aliceDir, _, resolver := newArchiveTestFixture(t, 1024)
	sess := NewSession(aliceDir, nil, "alice@hermex.test", WithArchiveResolver(resolver))
	defer sess.Close()

	// Own archive by LegacyDN ("archive-<guid>") succeeds with owner flags.
	resp1 := dispatchOn(sess, delegateLogonRequest(0, 0x01, archiveLegacyDN("11111111-2222-3333-4444-555555555555")), 0xFFFFFFFF)
	ec1, flags1 := readLogonResponseFlags(t, resp1)
	if ec1 != ecSuccess || flags1 != ownerResponseFlags {
		t.Fatalf("LegacyDN archive logon = (ec=%#x, flags=%#x), want (0, %#x)", ec1, flags1, ownerResponseFlags)
	}

	// Own archive by SMTP-style GUID DN ("<guid>@domain") also succeeds.
	resp2 := dispatchOn(sess, delegateLogonRequest(0, 0x01, archiveSMTPDN("11111111-2222-3333-4444-555555555555", "hermex.test")), 0xFFFFFFFF)
	ec2, flags2 := readLogonResponseFlags(t, resp2)
	if ec2 != ecSuccess || flags2 != ownerResponseFlags {
		t.Fatalf("SMTP-GUID archive logon = (ec=%#x, flags=%#x), want (0, %#x)", ec2, flags2, ownerResponseFlags)
	}

	// Bob's archive must be denied to Alice with ecAccessDenied.
	respBob := dispatchOn(sess, delegateLogonRequest(0, 0x01, archiveLegacyDN("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")), 0xFFFFFFFF)
	if ecBob := ropResultEC(t, respBob); ecBob != ecAccessDenied {
		t.Fatalf("cross-user archive logon ec = %#x, want ecAccessDenied (%#x)", ecBob, ecAccessDenied)
	}

	// Disabled or unknown archive must return ecUnknownUser.
	respDis := dispatchOn(sess, delegateLogonRequest(0, 0x01, archiveLegacyDN("99999999-8888-7777-6666-555555555555")), 0xFFFFFFFF)
	if ecDis := ropResultEC(t, respDis); ecDis != ecUnknownUser {
		t.Fatalf("disabled archive logon ec = %#x, want ecUnknownUser (%#x)", ecDis, ecUnknownUser)
	}
	respUnk := dispatchOn(sess, delegateLogonRequest(0, 0x01, archiveLegacyDN("00000000-0000-0000-0000-000000000000")), 0xFFFFFFFF)
	if ecUnk := ropResultEC(t, respUnk); ecUnk != ecUnknownUser {
		t.Fatalf("unknown archive logon ec = %#x, want ecUnknownUser (%#x)", ecUnk, ecUnknownUser)
	}
}

func TestArchiveCrossStoreMoveCopyAndRestore(t *testing.T) {
	aliceDir, aliceArchDir, resolver := newArchiveTestFixture(t, 10240)
	msgID := seedFolderMessage(t, aliceDir, int64(mapi.PrivateFIDInbox), "Archive Target Subject")

	sess := NewSession(aliceDir, nil, "alice@hermex.test", WithArchiveResolver(resolver))
	defer sess.Close()

	_, primInboxH := openStoreInbox(t, sess, userDNFor("alice@hermex.test"))
	_, archInboxH := openStoreInbox(t, sess, archiveLegacyDN("11111111-2222-3333-4444-555555555555"))

	// Copy primary Inbox -> Archive Inbox (WantCopy = 1).
	msgEID := uint64(mapi.MakeEIDEx(1, uint64(msgID)))
	copyResp := mustDispatchN(sess, buildMoveCopyMessages(0, 1, 1, msgEID), []uint32{primInboxH, archInboxH})
	p := ropOK(t, copyResp, ropMoveCopyMessages, "copy to archive")
	wantU8(t, p, "PartialCompletion", 0)

	if len(countFolderMessages(t, aliceDir, int64(mapi.PrivateFIDInbox))) != 1 {
		t.Fatal("primary message vanished after copy")
	}
	archMsgs := countFolderMessages(t, aliceArchDir, int64(mapi.PrivateFIDInbox))
	if len(archMsgs) != 1 || archMsgs[0].Subject != "Archive Target Subject" {
		t.Fatalf("archive Inbox after copy = %+v, want 1 copied message", archMsgs)
	}

	// Move primary Inbox -> Archive Inbox (WantCopy = 0) removes from primary.
	moveResp := mustDispatchN(sess, buildMoveCopyMessages(0, 1, 0, msgEID), []uint32{primInboxH, archInboxH})
	pMove := ropOK(t, moveResp, ropMoveCopyMessages, "move to archive")
	wantU8(t, pMove, "PartialCompletion", 0)

	if got := len(countFolderMessages(t, aliceDir, int64(mapi.PrivateFIDInbox))); got != 0 {
		t.Fatalf("primary Inbox count after move = %d, want 0", got)
	}
	archAfter := countFolderMessages(t, aliceArchDir, int64(mapi.PrivateFIDInbox))
	if len(archAfter) != 2 {
		t.Fatalf("archive Inbox count after move = %d, want 2", len(archAfter))
	}

	// Restore one message Archive Inbox -> Primary Inbox (WantCopy = 0).
	restoreEID := uint64(mapi.MakeEIDEx(1, uint64(archAfter[0].ID)))
	restResp := mustDispatchN(sess, buildMoveCopyMessages(0, 1, 0, restoreEID), []uint32{archInboxH, primInboxH})
	pRest := ropOK(t, restResp, ropMoveCopyMessages, "restore from archive")
	wantU8(t, pRest, "PartialCompletion", 0)

	if got := len(countFolderMessages(t, aliceDir, int64(mapi.PrivateFIDInbox))); got != 1 {
		t.Fatalf("primary Inbox count after restore = %d, want 1", got)
	}
	if got := len(countFolderMessages(t, aliceArchDir, int64(mapi.PrivateFIDInbox))); got != 1 {
		t.Fatalf("archive Inbox count after restore = %d, want 1", got)
	}
}

func TestArchiveCrossStoreQuotaExceeded(t *testing.T) {
	// Quota of 1 KiB (1024 bytes): seed 1 message in archive (~900+ bytes) or large body.
	aliceDir, aliceArchDir, resolver := newArchiveTestFixture(t, 1)
	st, err := objectstore.OpenExisting(aliceDir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	bigRaw := "From: a@hermex.test\r\nSubject: Oversize\r\nMessage-ID: <big@hermex.test>\r\n\r\n" + strings.Repeat("X", 2048) + "\r\n"
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(bigRaw), time.Now().UTC(), 0)
	if cerr := st.Close(); cerr != nil {
		t.Fatalf("Close: %v", cerr)
	}
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}

	sess := NewSession(aliceDir, nil, "alice@hermex.test", WithArchiveResolver(resolver))
	defer sess.Close()

	_, primInboxH := openStoreInbox(t, sess, userDNFor("alice@hermex.test"))
	_, archInboxH := openStoreInbox(t, sess, archiveLegacyDN("11111111-2222-3333-4444-555555555555"))

	msgEID := uint64(mapi.MakeEIDEx(1, uint64(info.ID)))
	resp := mustDispatchN(sess, buildMoveCopyMessages(0, 1, 0, msgEID), []uint32{primInboxH, archInboxH})
	if ec := ropResultEC(t, resp); ec != ecQuotaExceeded {
		t.Fatalf("over-quota move to archive ec = %#x, want ecQuotaExceeded (%#x)", ec, ecQuotaExceeded)
	}
	if got := len(countFolderMessages(t, aliceArchDir, int64(mapi.PrivateFIDInbox))); got != 0 {
		t.Fatalf("archive count after quota refusal = %d, want 0", got)
	}
	if got := len(countFolderMessages(t, aliceDir, int64(mapi.PrivateFIDInbox))); got != 1 {
		t.Fatalf("primary count after quota refusal = %d, want 1", got)
	}
}

func TestArchiveDelegateCrossStoreStillUnsupported(t *testing.T) {
	aliceDir, _, resolver := newArchiveTestFixture(t, 10240)
	bossDir := provisionedDir(t)
	grantFolderPermission(t, bossDir, int64(mapi.PrivateFIDInbox), "alice@hermex.test", mapi.RightsOwner)
	msgID := seedFolderMessage(t, bossDir, int64(mapi.PrivateFIDInbox), "Boss Secret")
	accounts := directory.StaticAccounts{
		"boss@hermex.test":  {MailboxPath: bossDir},
		"alice@hermex.test": {MailboxPath: aliceDir},
	}
	sess := NewSession(aliceDir, accounts, "alice@hermex.test", WithArchiveResolver(resolver))
	defer sess.Close()

	_, bossInboxH := openStoreInbox(t, sess, userDNFor("boss@hermex.test"))
	_, archInboxH := openStoreInbox(t, sess, archiveLegacyDN("11111111-2222-3333-4444-555555555555"))

	msgEID := uint64(mapi.MakeEIDEx(1, uint64(msgID)))
	resp := mustDispatchN(sess, buildMoveCopyMessages(0, 1, 1, msgEID), []uint32{bossInboxH, archInboxH})
	if ec := ropResultEC(t, resp); ec != ecNotSupported {
		t.Fatalf("delegate-to-archive move ec = %#x, want ecNotSupported (%#x)", ec, ecNotSupported)
	}
}
