package ews

import (
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// notificationResult builds the SOAP envelope a push callback returns, carrying the
// SubscriptionStatus (OK keeps the subscription, Unsubscribe stops it).
func notificationResult(status string) string {
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"` +
		` xmlns:m="` + nsMessages + `"><soap:Body>` +
		`<m:SendNotificationResult><m:SubscriptionStatus>` + status + `</m:SubscriptionStatus>` +
		`</m:SendNotificationResult></soap:Body></soap:Envelope>`
}

// pushSubscribeInner builds a PushSubscriptionRequest watching the whole mailbox for
// CreatedEvent, with the given callback URL and a 1-minute StatusFrequency.
func pushSubscribeInner(callbackURL string) string {
	return `<Subscribe xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<t:PushSubscriptionRequest SubscribeToAllFolders="true">` +
		`<t:EventTypes><t:EventType>CreatedEvent</t:EventType></t:EventTypes>` +
		`<t:StatusFrequency>1</t:StatusFrequency>` +
		`<t:URL>` + callbackURL + `</t:URL>` +
		`</t:PushSubscriptionRequest></Subscribe>`
}

// TestPushSubscribeDelivers proves the push path end-to-end: a Subscribe with a
// PushSubscriptionRequest registers a worker; a delivery plus a relay wake makes the
// worker POST a SendNotification carrying the CreatedEvent to the client's callback
// , without waiting out the StatusFrequency. The callback runs on loopback, so the
// test allows internal callbacks (the SSRF IP block is exercised separately).
func TestPushSubscribeDelivers(t *testing.T) {
	srv, sess, path := subServer(t)
	srv.pushAllowInternal = true // the stub callback is on 127.0.0.1
	waker := &fakeStreamWaker{chans: map[string]chan struct{}{}}
	srv.waker = waker

	got := make(chan string, 4)
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			// A handler goroutine cannot fail the test; hand the reader a body no
			// assertion accepts.
			body = []byte("callback body read failed: " + err.Error())
		}
		got <- string(body)
		if _, werr := io.WriteString(w, notificationResult("OK")); werr != nil {
			http.Error(w, werr.Error(), http.StatusInternalServerError)
		}
	}))
	defer cb.Close()

	subscribe(t, srv, sess, pushSubscribeInner(cb.URL+"/callback"))

	// Deliver a message and fire the wake; the worker must POST a SendNotification.
	seedInbox(t, path, "push me")
	waker.fire(path)

	select {
	case body := <-got:
		if !strings.Contains(body, "SendNotification") {
			t.Errorf("callback body is not a SendNotification: %s", body)
		}
		if !strings.Contains(body, "CreatedEvent") {
			t.Errorf("callback did not carry the CreatedEvent: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the push worker did not POST to the callback within 3s")
	}
}

// TestADeliveredPushRestartsTheTimeout is the load-bearing case for the push path:
// a subscription whose callback keeps taking notifications is in use, so its timeout
// restarts on each delivery. Dropping it on a fixed deadline instead stops the
// client's push with no notice and no error to react to.
func TestADeliveredPushRestartsTheTimeout(t *testing.T) {
	srv, sess, path := subServer(t)
	srv.pushAllowInternal = true
	waker := &fakeStreamWaker{chans: map[string]chan struct{}{}}
	srv.waker = waker

	got := make(chan struct{}, 4)
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, rerr := io.Copy(io.Discard, r.Body); rerr != nil {
			http.Error(w, rerr.Error(), http.StatusInternalServerError)
			return
		}
		if _, werr := io.WriteString(w, notificationResult("OK")); werr != nil {
			http.Error(w, werr.Error(), http.StatusInternalServerError)
			return
		}
		select {
		case got <- struct{}{}:
		default:
		}
	}))
	defer cb.Close()

	id := subscribe(t, srv, sess, pushSubscribeInner(cb.URL+"/cb"))
	// The subscription is older than its timeout before the delivery lands.
	srv.subMu.Lock()
	srv.subs[id].lastAccess = time.Now().Add(-2 * time.Hour)
	srv.subMu.Unlock()

	seedInbox(t, path, "push me")
	waker.fire(path)

	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("the push worker did not POST to the callback within 3s")
	}

	// The callback answered before the worker recorded the delivery, so wait for the
	// refresh rather than reading it the instant the handler ran.
	deadline := time.Now().Add(3 * time.Second)
	for {
		srv.subMu.Lock()
		sub, present := srv.subs[id]
		srv.subMu.Unlock()
		if !present {
			t.Fatal("the subscription was dropped although its callback took the notification")
		}
		if sub.idleSince(time.Now()) <= time.Minute {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("idle for %v after a delivered callback, want the timeout restarted",
				sub.idleSince(time.Now()))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestPushUnsubscribeOnClientRequest proves a callback answering Unsubscribe stops
// the worker and drops the subscription.
func TestPushUnsubscribeOnClientRequest(t *testing.T) {
	srv, sess, path := subServer(t)
	srv.pushAllowInternal = true
	waker := &fakeStreamWaker{chans: map[string]chan struct{}{}}
	srv.waker = waker

	hit := make(chan struct{}, 4)
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, rerr := io.Copy(io.Discard, r.Body); rerr != nil {
			http.Error(w, rerr.Error(), http.StatusInternalServerError)
			return
		}
		if _, werr := io.WriteString(w, notificationResult("Unsubscribe")); werr != nil {
			http.Error(w, werr.Error(), http.StatusInternalServerError)
			return
		}
		select {
		case hit <- struct{}{}:
		default:
		}
	}))
	defer cb.Close()

	id := subscribe(t, srv, sess, pushSubscribeInner(cb.URL+"/cb"))
	seedInbox(t, path, "once")
	waker.fire(path)

	select {
	case <-hit:
	case <-time.After(3 * time.Second):
		t.Fatal("callback never hit")
	}

	// The worker should drop the subscription after the Unsubscribe answer.
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.subMu.Lock()
		_, present := srv.subs[id]
		srv.subMu.Unlock()
		if !present {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("subscription not dropped after the client answered Unsubscribe")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestDeliverPushRefusesInternal proves the dial-time guard refuses a callback that
// resolves to a non-public address when internal callbacks are not allowed, and
// unauthenticated push Subscribe requests are refused cleanly.
func TestDeliverPushRefusesInternal(t *testing.T) {
	var hit atomic.Bool
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
	}))
	defer cb.Close()
	srv := &Server{} // pushAllowInternal is false
	srv.ensurePushClient()
	if _, err := srv.deliverPush(cb.URL+"/cb", []byte("<x/>")); err == nil {
		t.Error("deliverPush to a loopback callback must be refused by the SSRF guard")
	}
	wantEq(t, "loopback callback hit by refused push", hit.Load(), false)

	srv2, _, _ := subServer(t)
	ts := httptest.NewServer(srv2.Handler())
	t.Cleanup(ts.Close)
	unauthResp, unauthOut := soapPost(t, ts, wrapRequest(pushSubscribeInner("https://mail.example/cb")), false)
	wantEq(t, "unauth push Subscribe status", unauthResp.StatusCode, http.StatusUnauthorized)
	wantNotContains(t, "unauth push Subscribe body", unauthOut, "SubscriptionId")
	srv2.subMu.Lock()
	subCount := len(srv2.subs)
	srv2.subMu.Unlock()
	wantEq(t, "subs registered after unauth push Subscribe", subCount, 0)
}

func (f *fakeStreamWaker) has(mailbox string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.chans[mailbox] != nil
}

// TestPushSubscribeRegistersWakeBeforeReturning proves that push subscription
// registration binds the mailbox wake channel synchronously before Subscribe returns
// so immediate post-subscribe deliveries never miss their first wake signal.
func TestPushSubscribeRegistersWakeBeforeReturning(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	srv, sess, path := subServer(t)
	srv.pushAllowInternal = true
	waker := &fakeStreamWaker{chans: map[string]chan struct{}{}}
	srv.waker = waker

	id := srv.registerPushSubscription(sess, true, nil, eventWants{created: true}, "http://127.0.0.1/cb", 1, nil)
	defer srv.removeSubscription(id, sess.user)

	wantEq(t, "waker registered before Subscribe returns", waker.has(path), true)
}
