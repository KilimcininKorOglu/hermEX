package mapihttp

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
	"hermex/internal/rop"
)

// pushTestSecret is the relay bearer this test shares between the stub relay,
// its consumer and its publisher: the relay serves nobody without one.
const pushTestSecret = "mapi-push-test-secret"

// TestNotificationWaitWakesViaPush proves the push path end-to-end and across the
// real wire: a delivery made through a separate store handle (a different daemon's
// MTA) publishes to a real relay, whose event the server's consumer routes to the
// parked NotificationWait, returning EventPending well under the poll cadence. The
// cadence is set to 10s, so a timely return can ONLY come from the push wake, not a
// cadence poll. It also exercises the path-key match: the publish keys on the
// store's Dir() and the wait registers sess.MailboxDir(), which must be byte-
// identical for the wake to route.
func TestNotificationWaitWakesViaPush(t *testing.T) {
	mailbox := provisionedDir(t)
	ts, srv := notifyTestServer(t, mailbox)
	srv.notifyWait = 30 * time.Second
	srv.notifyCadence = 10 * time.Second // long: only a push wake can return the wait quickly

	// The full wire chain the daemons use: a real relay, a real consumer subscribed
	// to it, and a real publisher installed as the objectstore change hook.
	relaySrv := httptest.NewServer(notifyd.New(pushTestSecret, nil).Handler())
	defer relaySrv.Close()
	consumer := notify.NewConsumer(relaySrv.URL, pushTestSecret, nil)
	defer consumer.Close()
	srv.SetNotify(consumer)
	time.Sleep(200 * time.Millisecond) // let the consumer's stream establish before any publish

	pub := notify.NewPublisher(relaySrv.URL, pushTestSecret)
	objectstore.SetChangePublisher(pub.Publish)
	t.Cleanup(func() { objectstore.SetChangePublisher(nil) })

	sid := notifyConnect(t, ts)
	sc := srv.sessions.lookup(sid, testUser)
	if sc == nil {
		t.Fatal("session not found after Connect")
	}
	subscribeInbox(t, sc.ropSess)

	// Begin the wait on a quiet mailbox; it registers the mailbox for a push wake.
	flags := make(chan uint32, 1)
	go func() { flags <- notificationWaitFlags(t, ts, sid) }()
	time.Sleep(100 * time.Millisecond) // let the wait begin and register

	// Deliver from a separate store handle, as a separate daemon's MTA would. The
	// objectstore change publisher POSTs to the relay, which wakes the registration.
	st, err := objectstore.Open(mailbox)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@test\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	closeStore(t, st)
	if err != nil {
		t.Fatalf("append: %v", err)
	}

	select {
	case got := <-flags:
		if got != flagNotificationPending {
			t.Errorf("push wake: EventPending = %d, want %d", got, flagNotificationPending)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("NotificationWait did not wake via push within 3s (cadence is 10s, so the push wake failed)")
	}
}

func TestDelegateLogonMidWaitWakesNotificationWaitViaPush(t *testing.T) {
	delegateDir := provisionedDir(t)
	ownerDir := provisionedDir(t)
	const ownerAddr = "owner@hermex.test"

	stOwner, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	err = stOwner.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: testUser, Rights: mapi.FrightsVisible | mapi.FrightsReadAny},
	})
	closeStore(t, stOwner)
	if err != nil {
		t.Fatal(err)
	}

	accs := directory.StaticAccounts{
		testUser:  {Password: testPass, MailboxPath: delegateDir},
		ownerAddr: {Password: testPass, MailboxPath: ownerDir},
	}
	srv := NewServer(accs, accs, "mail.hermex.test", nil)
	srv.notifyWait = 30 * time.Second
	srv.notifyCadence = 10 * time.Second
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	relaySrv := httptest.NewServer(notifyd.New(pushTestSecret, nil).Handler())
	defer relaySrv.Close()
	consumer := notify.NewConsumer(relaySrv.URL, pushTestSecret, nil)
	defer consumer.Close()
	srv.SetNotify(consumer)
	time.Sleep(200 * time.Millisecond)

	pub := notify.NewPublisher(relaySrv.URL, pushTestSecret)
	objectstore.SetChangePublisher(pub.Publish)
	t.Cleanup(func() { objectstore.SetChangePublisher(nil) })

	sid := notifyConnect(t, ts)
	sc := srv.sessions.lookup(sid, testUser)
	if sc == nil {
		t.Fatal("session missing after Connect")
	}
	subscribeInbox(t, sc.ropSess)

	// Park NotificationWait before opening the delegate store.
	flags := make(chan uint32, 1)
	go func() { flags <- notificationWaitFlags(t, ts, sid) }()
	time.Sleep(100 * time.Millisecond)

	openDelegateAndSubscribe(t, sc.ropSess, ownerAddr)
	time.Sleep(50 * time.Millisecond)

	stDeliv, err := objectstore.Open(ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	infoDeliv, err := stDeliv.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: a@hermex.test\r\n\r\nhi\r\n"), time.Unix(1700000000, 0), 0)
	closeStore(t, stDeliv)
	if err != nil || infoDeliv.ID <= 0 {
		t.Fatal(err)
	}

	select {
	case got := <-flags:
		if got != flagNotificationPending {
			t.Errorf("delegate push wake: EventPending = %d, want %d", got, flagNotificationPending)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parked NotificationWait did not dynamically rebind to mid-wait delegate store")
	}
}

func openDelegateAndSubscribe(t *testing.T, sess *rop.Session, ownerAddr string) {
	t.Helper()
	essdn := "/o=hermex/ou=hermex/cn=Recipients/cn=" + ownerAddr + "\x00"
	logon := []byte{0xFE, 0x01, 0x00, 0x01} // LogonId=1, Private
	logon = binary.LittleEndian.AppendUint32(logon, 0)
	logon = binary.LittleEndian.AppendUint32(logon, 0)
	logon = binary.LittleEndian.AppendUint16(logon, uint16(len(essdn))) // #nosec G115 -- short test ESSDN
	logon = append(logon, []byte(essdn)...)
	lrops, h := sess.Dispatch(logon, []uint32{0xFFFFFFFF})
	mustRopOK(t, lrops, 0xFE, "DelegateLogon")

	reg := []byte{0x29, 0x01, 0x00, 0x01, 0x04, 0x00, 0x00}
	reg = binary.LittleEndian.AppendUint64(reg, uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox)))
	reg = binary.LittleEndian.AppendUint64(reg, 0)
	rrops, hs := sess.Dispatch(reg, []uint32{h[0], 0xFFFFFFFF})
	mustRopOK(t, rrops, 0x29, "DelegateRegisterNotify")
	if len(hs) < 2 || hs[1] == 0xFFFFFFFF {
		t.Fatalf("DelegateRegisterNotify handle table = %#x", hs)
	}
}
