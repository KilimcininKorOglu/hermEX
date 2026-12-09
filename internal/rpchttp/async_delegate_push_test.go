package rpchttp

import (
	"encoding/binary"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/notify"
	"hermex/internal/notifyd"
	"hermex/internal/objectstore"
	"hermex/internal/oxmapihttp"
)

const rpcPushTestSecret = "rpc-push-test-secret"

type delegatePushEnv struct {
	ems         *EMSMDB
	async       *AsyncEMSMDB
	delegateDir string
	ownerDir    string
}

func setupDelegatePushEnv(t *testing.T, delegateAddr, ownerAddr string) *delegatePushEnv {
	t.Helper()
	delegateDir := provisionedDir(t)
	ownerDir := provisionedDir(t)

	stOwner, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	err = stOwner.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: delegateAddr, Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	})
	closeStore(t, stOwner)
	if err != nil {
		t.Fatal(err)
	}

	accs := directory.StaticAccounts{
		delegateAddr: {Password: "pass", MailboxPath: delegateDir},
		ownerAddr:    {Password: "pass", MailboxPath: ownerDir},
	}
	ems := NewEMSMDB(accs)
	async := NewAsyncEMSMDB(ems)
	async.cadence = 10 * time.Second
	async.waitInterval = 30 * time.Second

	relaySrv := httptest.NewServer(notifyd.New(rpcPushTestSecret, nil).Handler())
	t.Cleanup(relaySrv.Close)
	consumer := notify.NewConsumer(relaySrv.URL, rpcPushTestSecret, nil)
	t.Cleanup(consumer.Close)
	async.SetWaker(consumer)
	time.Sleep(200 * time.Millisecond)

	pub := notify.NewPublisher(relaySrv.URL, rpcPushTestSecret)
	objectstore.SetChangePublisher(pub.Publish)
	t.Cleanup(func() { objectstore.SetChangePublisher(nil) })

	return &delegatePushEnv{ems: ems, async: async, delegateDir: delegateDir, ownerDir: ownerDir}
}

func TestAsyncWaitExMidWaitDelegatePushWake(t *testing.T) {
	const delegateAddr = "alice@hermex.test"
	const ownerAddr = "bob@hermex.test"
	env := setupDelegatePushEnv(t, delegateAddr, ownerAddr)

	cxh, logonH := connectLogonRegister(t, env.ems, delegateAddr, env.delegateDir)
	if logonH == 0xFFFFFFFF {
		t.Fatal("invalid logon handle")
	}
	acxh := asyncConnect(t, env.ems, delegateAddr, cxh)
	vc := testVconn()
	defer close(vc.closed)

	parkOut, fault := env.async.asyncWaitEx(&Session{User: delegateAddr, vc: vc, curCallID: 0x42, maxFrag: 4096}, buildAsyncWaitExStub(acxh))
	if fault != faultParked || len(parkOut) != 0 {
		t.Fatalf("EcDoAsyncWaitEx park = (out=%d, fault=%#x)", len(parkOut), fault)
	}
	time.Sleep(100 * time.Millisecond)

	rpcDelegateSubscribeInbox(t, env.ems, delegateAddr, ownerAddr, cxh)
	time.Sleep(50 * time.Millisecond)

	stDeliv, err := objectstore.Open(env.ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	delivInfo, err := stDeliv.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: x@hermex.test\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	closeStore(t, stDeliv)
	if err != nil || delivInfo.ID <= 0 {
		t.Fatalf("AppendMessage = (%+v, %v)", delivInfo, err)
	}

	flags, result := parseAsyncWaitExOut(t, readParkedReply(t, vc))
	if flags != flagNotificationPending || result != ecSuccess {
		t.Fatalf("parked async reply = (flags=%#x, result=%#x), want (FLAG_NOTIFICATION_PENDING, ecSuccess)", flags, result)
	}
}

func rpcDelegateLogon(t *testing.T, ems *EMSMDB, user, ownerAddr string, cxh ContextHandle) uint32 {
	t.Helper()
	essdn := "/o=hermex/ou=hermex/cn=Recipients/cn=" + ownerAddr + "\x00"
	logon := []byte{0xFE, 0x01, 0x00, 0x01}
	logon = binary.LittleEndian.AppendUint32(logon, 0)
	logon = binary.LittleEndian.AppendUint32(logon, 0)
	logon = binary.LittleEndian.AppendUint16(logon, uint16(len(essdn))) // #nosec G115 -- short test ESSDN
	logon = append(logon, []byte(essdn)...)
	lresp, fault := ems.Handle(&Session{User: user}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, oxmapihttp.EncodeExecute(logon, []uint32{0xFFFFFFFF})))
	if fault != 0 {
		t.Fatalf("delegate logon fault = %#x", fault)
	}
	lCxh, lrgb, result := parseRpcExt2Out(t, lresp)
	if lCxh.GUID != cxh.GUID || result != ecSuccess {
		t.Fatalf("delegate logon cxh=%v result=%#x", lCxh.GUID, result)
	}
	lrops, lhandles, err := oxmapihttp.DecodeExecute(lrgb)
	if err != nil || len(lrops) == 0 || len(lhandles) < 1 {
		t.Fatalf("delegate logon DecodeExecute err=%v handles=%#x", err, lhandles)
	}
	return lhandles[0]
}

func rpcDelegateSubscribeInbox(t *testing.T, ems *EMSMDB, user, ownerAddr string, cxh ContextHandle) {
	t.Helper()
	delH := rpcDelegateLogon(t, ems, user, ownerAddr, cxh)
	reg := []byte{0x29, 0x01, 0x00, 0x01, 0x04, 0x00, 0x00}
	reg = binary.LittleEndian.AppendUint64(reg, uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox)))
	reg = binary.LittleEndian.AppendUint64(reg, 0)
	rresp, fault2 := ems.Handle(&Session{User: user}, opEcDoRpcExt2, buildRpcExt2Stub(cxh, oxmapihttp.EncodeExecute(reg, []uint32{delH, 0xFFFFFFFF})))
	if fault2 != 0 {
		t.Fatalf("delegate register notify fault = %#x", fault2)
	}
	rCxh, rrgb, rres := parseRpcExt2Out(t, rresp)
	rrops, rhandles, rerr := oxmapihttp.DecodeExecute(rrgb)
	if rCxh.GUID != cxh.GUID || rres != ecSuccess || rerr != nil || len(rrops) == 0 || len(rhandles) < 2 || rhandles[1] == 0xFFFFFFFF {
		t.Fatalf("delegate register notify result=%#x err=%v handles=%#x", rres, rerr, rhandles)
	}
}
