package rop

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type testDomainPaths struct {
	root string
}

func (p testDomainPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, domain)
}

func newPublicFolderFixture(t *testing.T, caller string, oofEnabled bool) (*Session, *publicfolder.Service, string) {
	t.Helper()
	callerDir := provisionedDir(t)
	if oofEnabled {
		st, err := objectstore.Open(callerDir)
		if err != nil {
			t.Fatal(err)
		}
		err = st.UpdateOOFSettings(func(cfg *objectstore.OOFSettings) error {
			cfg.Enabled = true
			cfg.InternalReply = "Out of office"
			cfg.ExternalReply = "Away"
			return nil
		})
		mustClose(t, st)
		if err != nil {
			t.Fatal(err)
		}
	}
	pubRoot := t.TempDir()
	svc := publicfolder.New(testDomainPaths{root: pubRoot})
	domain := directory.AddressDomain(caller)
	if err := svc.Provision(domain); err != nil {
		t.Fatal(err)
	}
	sess := NewSession(callerDir, nil, caller, WithPublicFolders(svc), WithHostname("mail.hermex.test"))
	t.Cleanup(sess.Close)
	return sess, svc, domain
}

func buildPublicLogonReq(hindex, logonFlags uint8, openFlags uint32) []byte {
	rb := ext.NewPush(ext.FlagUTF16)
	rb.Uint8(ropLogon)
	rb.Uint8(0)
	rb.Uint8(hindex)
	rb.Uint8(logonFlags)
	rb.Uint32(openFlags)
	rb.Uint32(0) // StoreState
	rb.Uint16(0) // EssdnSize
	return rb.Bytes()
}

func buildPublicGhostedOrServersReq(ropID, inIdx uint8, folderEID uint64) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropID)
	b.Uint8(0)
	b.Uint8(inIdx)
	b.Uint64(folderEID)
	return b.Bytes()
}

func buildSetMessageReadFlagPub(logonID, inIdx, msgIdx, flags uint8, clientData []byte) []byte {
	b := ext.NewPush(ext.FlagUTF16)
	b.Uint8(ropSetMessageReadFlag)
	b.Uint8(logonID)
	b.Uint8(inIdx)
	b.Uint8(msgIdx)
	b.Uint8(flags)
	if len(clientData) == 24 {
		b.Raw(clientData)
	}
	return b.Bytes()
}

func TestPublicLogonAndFolderInfo(t *testing.T) {
	const alice = "alice@hermex.test"
	sess, svc, domain := newPublicFolderFixture(t, alice, false)

	// Logon without public logon flag opens the tenant's public store (145-byte LOGON_PUB_RESPONSE).
	resp, handles := sess.Dispatch(buildPublicLogonReq(0, 0x00, 0x00000002), []uint32{0xFFFFFFFF})
	if len(resp) != 145 {
		t.Fatalf("LOGON_PUB_RESPONSE len = %d, want 145", len(resp))
	}
	pubH := handles[0]
	verifyPublicLogonPayload(t, resp, pubH)

	// OpenFlagAlternateServer and nil publicFolderSvc must refuse with ecLoginFailure.
	wantEC(t, dispatchOn(sess, buildPublicLogonReq(0, 0x00, openFlagAlternateServer), 0xFFFFFFFF),
		ropLogon, ecLoginFailure, "public logon AlternateServer")
	noPubSess := NewSession(provisionedDir(t), nil, alice)
	defer noPubSess.Close()
	wantEC(t, dispatchOn(noPubSess, buildPublicLogonReq(0, 0x00, 0), 0xFFFFFFFF),
		ropLogon, ecLoginFailure, "public logon without service")

	verifyPublicGhostedAndServers(t, sess, svc, domain, pubH)
}

func verifyPublicLogonPayload(t *testing.T, resp []byte, pubH uint32) {
	t.Helper()
	if pubH == 0xFFFFFFFF {
		t.Fatal("public logon handle unset")
	}
	p := ext.NewPull(resp, ext.FlagUTF16)
	if id := mustU8(t, p, "RopId"); id != ropLogon {
		t.Fatalf("RopId = %#x, want %#x", id, ropLogon)
	}
	mustU8(t, p, "hindex")
	if ec := mustU32(t, p, "ec"); ec != ecSuccess {
		t.Fatalf("ec = %#x, want ecSuccess", ec)
	}
	if lf := mustU8(t, p, "LogonFlags"); lf != 0 {
		t.Fatalf("LogonFlags = %#x, want 0", lf)
	}
	rootEID := mustU64(t, p, "FolderIds[0]")
	ipmEID := mustU64(t, p, "FolderIds[1]")
	nonIpmEID := mustU64(t, p, "FolderIds[2]")
	eformsEID := mustU64(t, p, "FolderIds[3]")
	if mapi.EID(rootEID).GCValue() != mapi.PublicFIDRoot ||
		mapi.EID(ipmEID).GCValue() != mapi.PublicFIDIPMSubtree ||
		mapi.EID(nonIpmEID).GCValue() != mapi.PublicFIDNonIPMSubtree ||
		mapi.EID(eformsEID).GCValue() != mapi.PublicFIDEFormsRegistry {
		t.Fatalf("unexpected public FolderIds: %x %x %x %x", rootEID, ipmEID, nonIpmEID, eformsEID)
	}
}

func verifyPublicGhostedAndServers(t *testing.T, sess *Session, svc *publicfolder.Service, domain string, pubH uint32) {
	t.Helper()
	ipmEID := uint64(mapi.MakeEIDEx(1, mapi.PublicFIDIPMSubtree))
	gResp := dispatchOn(sess, buildPublicGhostedOrServersReq(ropPublicFolderIsGhosted, 0, ipmEID), pubH)
	if len(gResp) != 7 {
		t.Fatalf("RopPublicFolderIsGhosted len = %d, want 7", len(gResp))
	}
	gp := ext.NewPull(gResp, ext.FlagUTF16)
	mustU8(t, gp, "RopId")
	mustU8(t, gp, "hindex")
	wantEqual(t, mustU32(t, gp, "ec"), ecSuccess, "IsGhosted ec")
	wantEqual(t, mustU8(t, gp, "IsGhosted"), uint8(0), "local IsGhosted")

	// Nonexistent public folder returns ecNotFound.
	badEID := uint64(mapi.MakeEIDEx(1, 0xDEAD))
	wantEC(t, dispatchOn(sess, buildPublicGhostedOrServersReq(ropPublicFolderIsGhosted, 0, badEID), pubH),
		ropPublicFolderIsGhosted, ecNotFound, "IsGhosted missing")

	// RopGetOwningServers returns local server ESSDN.
	oResp := dispatchOn(sess, buildPublicGhostedOrServersReq(ropGetOwningServers, 0, ipmEID), pubH)
	op := ext.NewPull(oResp, ext.FlagUTF16)
	mustU8(t, op, "RopId")
	mustU8(t, op, "hindex")
	wantEqual(t, mustU32(t, op, "ec"), ecSuccess, "OwningServers ec")
	wantEqual(t, mustU16(t, op, "OwningServersCount"), uint16(1), "OwningServersCount")
	wantEqual(t, mustU16(t, op, "CheapServersCount"), uint16(1), "CheapServersCount")
	dn, err := op.String8()
	if err != nil || !strings.Contains(dn, "mail.hermex.test") {
		t.Fatalf("OwningServers DN = %q (err=%v), want hostname", dn, err)
	}

	// Private store logon rejects GetOwningServers with ecNotSupported and answers IsGhosted=0.
	privH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "PrivateLogon", 0xFFFFFFFF)[0]
	privInbox := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	wantEC(t, dispatchOn(sess, buildPublicGhostedOrServersReq(ropGetOwningServers, 0, privInbox), privH),
		ropGetOwningServers, ecNotSupported, "private OwningServers")
	pgResp := dispatchOn(sess, buildPublicGhostedOrServersReq(ropPublicFolderIsGhosted, 0, privInbox), privH)
	if len(pgResp) != 7 || pgResp[6] != 0 {
		t.Fatalf("private IsGhosted = %x, want 7-byte local FALSE", pgResp)
	}
	genFID, ferr := svc.CreateFolder(domain, "General")
	if ferr != nil || genFID <= 0 {
		t.Fatalf("CreateFolder(General) = (%d, %v)", genFID, ferr)
	}
}

func TestPublicFolderACLAndPerUserReadState(t *testing.T) {
	const alice = "alice@hermex.test"
	const bob = "bob@hermex.test"
	sessAlice, svc, domain := newPublicFolderFixture(t, alice, false)
	fid, err := svc.CreateFolder(domain, "Team")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant(domain, fid, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: alice, Rights: mapi.RightsPublishingAuthor,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant(domain, fid, objectstore.PermissionChange{
		Op: objectstore.PermAdd, Username: bob, Rights: mapi.FrightsVisible | mapi.FrightsReadAny,
	}); err != nil {
		t.Fatal(err)
	}

	// Alice cannot delete structural IPM_SUBTREE folder.
	ah := dispatchOK(t, sessAlice, buildPublicLogonReq(0, 0x00, 0), ropLogon, "PublicLogonAlice", 0xFFFFFFFF)[0]
	rootH := dispatchOK(t, sessAlice, buildOpenFolder(0, 1, uint64(mapi.MakeEIDEx(1, mapi.PublicFIDRoot))),
		ropOpenFolder, "OpenPublicRoot", ah, 0xFFFFFFFF)[1]
	wantEC(t, dispatchOn(sessAlice, buildDeleteFolder(0, uint64(mapi.MakeEIDEx(1, mapi.PublicFIDIPMSubtree))), rootH),
		ropDeleteFolder, ecAccessDenied, "delete structural folder")

	// Seed a public message directly and test per-user read state isolation.
	pst, err := svc.OpenForDomain(domain)
	if err != nil {
		t.Fatal(err)
	}
	info, err := pst.AppendMessage(fid, []byte("From: a@hermex.test\r\nSubject: Notice\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	mustClose(t, pst)
	if err != nil {
		t.Fatal(err)
	}

	verifyPublicPerUserReadState(t, sessAlice, svc, domain, bob, fid, info.ID, ah)
}

func verifyPublicPerUserReadState(t *testing.T, sessAlice *Session, svc *publicfolder.Service, domain, bob string, fid, msgID int64, ah uint32) {
	t.Helper()
	folderEID := uint64(mapi.MakeEIDEx(1, uint64(fid))) // #nosec G115 -- test id
	msgEID := uint64(mapi.MakeEIDEx(1, uint64(msgID)))  // #nosec G115 -- test id
	fh := dispatchOK(t, sessAlice, buildOpenFolder(0, 1, folderEID), ropOpenFolder, "OpenTeam", ah, 0xFFFFFFFF)[1]
	mh := dispatchOK(t, sessAlice, buildOpenMessage(0, 1, folderEID, msgEID), ropOpenMessage, "OpenPubMsg", fh, 0xFFFFFFFF)[1]

	// Build 24-byte ClientData on public logon RopSetMessageReadFlag (0x11).
	cd := []byte("0123456789ABCDEF01234567")
	resp := dispatchOn(sessAlice, buildSetMessageReadFlagPub(0, 0, 1, rfDefault, cd), fh, mh)
	p := ext.NewPull(resp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropSetMessageReadFlag, "SetMessageReadFlag RopId")
	mustU8(t, p, "hindex")
	wantEqual(t, mustU32(t, p, "ec"), ecSuccess, "SetMessageReadFlag ec")
	wantEqual(t, mustU8(t, p, "ReadStatusChanged"), uint8(1), "ReadStatusChanged")
	wantEqual(t, mustU8(t, p, "LogonId"), uint8(0), "LogonId")
	gotCD, err := p.Raw(24)
	if err != nil || string(gotCD) != string(cd) {
		t.Fatalf("ClientData = %q (err=%v), want %q", gotCD, err, cd)
	}

	// Verify Alice sees Read=true while Bob still sees Read=false.
	aliceSt, err := objectstore.OpenExisting(sessAlice.MailboxDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, aliceSt)
	aliceSet, err := aliceSt.PublicReadSet(domain)
	if err != nil || !aliceSet[msgID] {
		t.Fatalf("alice PublicReadSet = %v (err=%v), want msgID read", aliceSet, err)
	}

	bobSess := NewSession(provisionedDir(t), nil, bob, WithPublicFolders(svc))
	defer bobSess.Close()
	bh := dispatchOK(t, bobSess, buildPublicLogonReq(0, 0x00, 0), ropLogon, "PublicLogonBob", 0xFFFFFFFF)[0]
	bobFh := dispatchOK(t, bobSess, buildOpenFolder(0, 1, folderEID), ropOpenFolder, "BobOpenTeam", bh, 0xFFFFFFFF)[1]
	bobMh := dispatchOK(t, bobSess, buildOpenMessage(0, 1, folderEID, msgEID), ropOpenMessage, "BobOpenPubMsg", bobFh, 0xFFFFFFFF)[1]
	flagCols := []mapi.PropTag{mapi.PrMessageFlags}
	gps := dispatchOn(bobSess, buildGetProps(ropGetPropertiesSpecific, 0, flagCols), bobMh)
	gp := ropOK(t, gps, ropGetPropertiesSpecific, "BobGetMessageFlags")
	props := decodeRow(t, gp, flagCols)
	rawFlags, ok := props.Get(mapi.PrMessageFlags)
	if !ok {
		t.Fatal("missing PrMessageFlags on public message for Bob")
	}
	if flags, ok := rawFlags.(int32); !ok || flags&mapi.MsgFlagRead != 0 {
		t.Fatalf("Bob PrMessageFlags = %v, want unread for Bob despite Alice reading", rawFlags)
	}
	wantEqual(t, domain, "hermex.test", "domain")
}

func TestPrivateLogonOOFResponseBit(t *testing.T) {
	sessOn, svcOn, domOn := newPublicFolderFixture(t, "alice@hermex.test", true)
	if svcOn == nil || domOn == "" {
		t.Fatal("missing public fixture")
	}
	respOn := dispatchOn(sessOn, logonRequest(0, 0x01), 0xFFFFFFFF)
	flagsOn := pullPrivateLogonFlags(t, respOn)
	if flagsOn&responseFlagOOF == 0 {
		t.Fatalf("ResponseFlags with OOF enabled = %#x, want bit %#x set", flagsOn, responseFlagOOF)
	}

	sessOff, svcOff, domOff := newPublicFolderFixture(t, "alice@hermex.test", false)
	if svcOff == nil || domOff == "" {
		t.Fatal("missing public fixture")
	}
	respOff := dispatchOn(sessOff, logonRequest(0, 0x01), 0xFFFFFFFF)
	flagsOff := pullPrivateLogonFlags(t, respOff)
	if flagsOff&responseFlagOOF != 0 {
		t.Fatalf("ResponseFlags with OOF disabled = %#x, want bit %#x clear", flagsOff, responseFlagOOF)
	}
}

func pullPrivateLogonFlags(t *testing.T, resp []byte) uint8 {
	t.Helper()
	p := ext.NewPull(resp, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropLogon, "RopId")
	mustU8(t, p, "hindex")
	wantEqual(t, mustU32(t, p, "ec"), ecSuccess, "ec")
	mustU8(t, p, "LogonFlags")
	for range 13 {
		mustU64(t, p, "FolderId")
	}
	return mustU8(t, p, "ResponseFlags")
}
