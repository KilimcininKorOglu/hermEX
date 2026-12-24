package relay

import (
	"context"
	"net"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTestSpoolFile(t *testing.T) *Spool {
	t.Helper()
	sp, err := Open(filepath.Join(t.TempDir(), "spool.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := sp.Close(); cErr != nil {
			t.Errorf("close spool: %v", cErr)
		}
	})
	return sp
}

func TestFutureReleaseHoldQuotaAndLocalDelivery(t *testing.T) {
	// Source: RFC 4865 §4.2(5)-(6) and §6 per-user/system quotas.
	sp := openTestSpoolFile(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	relAt := now.Add(time.Hour)
	err := sp.EnqueueDSNWithOptions("alice@acme.test", "", "", []DSNRecipient{{Addr: "bob@acme.test"}}, []byte("Subject: hi\r\n\r\nbody\r\n"), now, EnqueueOptions{
		FutureReleaseRequest: "for;3600",
		ReleaseAt:            relAt,
		LocalRelease:         true,
	})
	mustNoErrRelay(t, err)
	assertFutureReleaseQuota(t, sp, "alice@acme.test", 1, 1)
	var deliveredLocal int
	w := &Worker{
		Spool: sp,
		DeliverLocal: func(it Item, when time.Time) error {
			assertLocalReleaseItem(t, it, when, relAt)
			deliveredLocal++
			return nil
		},
	}
	assertProcessedCount(t, w, relAt.Add(-time.Second), 0, &deliveredLocal, 0)
	assertProcessedCount(t, w, relAt, 1, &deliveredLocal, 1)
}

func mustNoErrRelay(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertFutureReleaseQuota(t *testing.T, sp *Spool, owner string, wantUser, wantSys int) {
	t.Helper()
	uCount, sCount, err := sp.CountFutureRelease(owner)
	if err != nil || uCount != wantUser || sCount != wantSys {
		t.Fatalf("CountFutureRelease = (%d,%d,err=%v), want (%d,%d,nil)", uCount, sCount, err, wantUser, wantSys)
	}
}

func assertLocalReleaseItem(t *testing.T, it Item, when, relAt time.Time) {
	t.Helper()
	if !it.LocalRelease || it.FutureReleaseRequest != "for;3600" || when.Before(relAt) {
		t.Fatalf("unexpected local release item: %+v at %v", it, when)
	}
}

func assertProcessedCount(t *testing.T, w *Worker, at time.Time, wantSent int, local *int, wantLocal int) {
	t.Helper()
	sent, pErr := w.ProcessDue(context.Background(), at)
	if pErr != nil || sent != wantSent || *local != wantLocal {
		t.Fatalf("ProcessDue(%v): sent=%d local=%d err=%v, want sent=%d local=%d", at, sent, *local, pErr, wantSent, wantLocal)
	}
}

func TestDeliverByExpiryModeRAndModeN(t *testing.T) {
	// Source: RFC 2852 §4.1.3 (5.4.7 for R, 4.4.7 once for N).
	sp := openTestSpoolFile(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(30 * time.Second)
	seedDeliverByItem(t, sp, "r@ext.test", deadline, "R", false, now)
	seedDeliverByItem(t, sp, "n@ext.test", deadline, "N", false, now)
	var bounced, delayed []string
	w := newExpiryWorker(t, sp, &bounced, &delayed)
	_, err := w.ProcessDue(context.Background(), deadline.Add(time.Second))
	mustNoErrRelay(t, err)
	assertExpiryOutcome(t, bounced, delayed)
	// Second pass must NOT repeat mode-N 4.4.7 notification.
	_, err = w.ProcessDue(context.Background(), deadline.Add(10*time.Minute))
	mustNoErrRelay(t, err)
	if len(delayed) != 1 {
		t.Fatalf("mode N emitted duplicate delayed DSN: %v", delayed)
	}
}

func seedDeliverByItem(t *testing.T, sp *Spool, rcpt string, deadline time.Time, mode string, trace bool, now time.Time) {
	t.Helper()
	err := sp.EnqueueDSNWithOptions("alice@acme.test", "", "", []DSNRecipient{{Addr: rcpt}}, []byte("x"), now, EnqueueOptions{
		DeliverByAt:    deadline,
		DeliverByMode:  mode,
		DeliverByTrace: trace,
	})
	mustNoErrRelay(t, err)
}

func newExpiryWorker(t *testing.T, sp *Spool, bounced, delayed *[]string) *Worker {
	t.Helper()
	return &Worker{
		Spool:  sp,
		Router: func(string) ([]string, error) { return []string{"mx.ext.test"}, nil },
		Dialer: func(string) (net.Conn, error) { return nil, &net.DNSError{Err: "temp", IsTemporary: true} },
		OnGiveUp: func(it Item, cause error) error {
			exp, ok := cause.(*DeliverByExpiredError)
			if !ok || exp.Status() != "5.4.7" {
				t.Fatalf("mode R bounce cause = %T %v, want DeliverByExpiredError 5.4.7", cause, cause)
			}
			*bounced = append(*bounced, it.Recipient)
			return nil
		},
		OnDelayed: func(it Item, cause error) error {
			exp, ok := cause.(*DeliverByExpiredError)
			if !ok || exp.Status() != "4.4.7" {
				t.Fatalf("mode N delayed cause = %T %v, want DeliverByExpiredError 4.4.7", cause, cause)
			}
			*delayed = append(*delayed, it.Recipient)
			return nil
		},
	}
}

func assertExpiryOutcome(t *testing.T, bounced, delayed []string) {
	t.Helper()
	if len(bounced) != 1 || bounced[0] != "r@ext.test" || len(delayed) != 1 || delayed[0] != "n@ext.test" {
		t.Fatalf("expiry outcome bounced=%v delayed=%v", bounced, delayed)
	}
}

func TestDeliverByRelayForwardingAndTrace(t *testing.T) {
	// Source: RFC 2852 §4.1.4, §4.1.4.1, and §4.1.4.2.
	sp := openTestSpoolFile(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var gotMail, gotRcpt []string
	mxNoDB := startFakeDeliverByMX(t, "", &mu, &gotMail, &gotRcpt)
	mxWithDB := startFakeDeliverByMX(t, "DELIVERBY 60", &mu, &gotMail, &gotRcpt)

	seedDeliverByItem(t, sp, "r@nodb.test", now.Add(120*time.Second), "R", false, now)
	seedDeliverByItem(t, sp, "n@nodb.test", now.Add(120*time.Second), "N", false, now)
	seedDeliverByItem(t, sp, "ok@db.test", now.Add(120*time.Second), "R", true, now)
	var relayed []string
	var bouncedR int
	w := newRelayForwardWorker(t, sp, now, mxNoDB, mxWithDB, &bouncedR, &relayed)
	sent, err := w.ProcessDue(context.Background(), now)
	if err != nil || sent != 2 || bouncedR != 1 {
		t.Fatalf("sent=%d bouncedR=%d err=%v", sent, bouncedR, err)
	}
	assertRelayWireLogs(t, &mu, gotMail, gotRcpt, relayed)
}

func newRelayForwardWorker(t *testing.T, sp *Spool, now time.Time, mxNoDB, mxWithDB string, bouncedR *int, relayed *[]string) *Worker {
	t.Helper()
	return &Worker{
		Spool: sp,
		Now:   func() time.Time { return now },
		Router: func(dom string) ([]string, error) {
			if dom == "nodb.test" {
				return []string{mxNoDB}, nil
			}
			return []string{mxWithDB}, nil
		},
		Dialer: func(host string) (net.Conn, error) { return net.Dial("tcp", host) },
		OnGiveUp: func(it Item, cause error) error {
			if _, ok := cause.(*DeliverByRelayError); !ok || it.Recipient != "r@nodb.test" {
				t.Fatalf("unexpected bounce: rcpt=%s err=%T %v", it.Recipient, cause, cause)
			}
			*bouncedR++
			return nil
		},
		OnRelayed: func(it Item, host string, hasDB bool) error {
			if host == "" {
				t.Errorf("OnRelayed missing host for %s (hasDB=%t)", it.Recipient, hasDB)
			}
			*relayed = append(*relayed, it.Recipient)
			return nil
		},
	}
}

func assertRelayWireLogs(t *testing.T, mu *sync.Mutex, gotMail, gotRcpt, relayed []string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	joinedMail := strings.Join(gotMail, "\n")
	joinedRcpt := strings.Join(gotRcpt, "\n")
	if !strings.Contains(joinedMail, "BY=120;RT") || !strings.Contains(joinedRcpt, "NOTIFY=FAILURE,DELAY") {
		t.Fatalf("relay cmds mismatch:\nMAIL=%s\nRCPT=%s", joinedMail, joinedRcpt)
	}
	if len(relayed) != 2 {
		t.Fatalf("OnRelayed called %v, want n@nodb.test and ok@db.test", relayed)
	}
}

func startFakeDeliverByMX(t *testing.T, extLine string, mu *sync.Mutex, mailLog, rcptLog *[]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := ln.Close(); cErr != nil {
			t.Errorf("close fake mx: %v", cErr)
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeMXConn(c, extLine, mu, mailLog, rcptLog)
		}
	}()
	return ln.Addr().String()
}

func serveFakeMXConn(c net.Conn, extLine string, mu *sync.Mutex, mailLog, rcptLog *[]string) {
	tp := textproto.NewConn(c)
	defer func() {
		if cErr := tp.Close(); cErr != nil {
			return
		}
	}()
	if err := tp.PrintfLine("220 fake.mx ESMTP"); err != nil {
		return
	}
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		if !handleFakeMXLine(tp, line, extLine, mu, mailLog, rcptLog) {
			return
		}
	}
}

func handleFakeMXLine(tp *textproto.Conn, line, extLine string, mu *sync.Mutex, mailLog, rcptLog *[]string) bool {
	up := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(up, "EHLO"):
		return writeFakeMXEHLO(tp, extLine)
	case strings.HasPrefix(up, "MAIL "):
		appendLocked(mu, mailLog, line)
		return tp.PrintfLine("250 OK") == nil
	case strings.HasPrefix(up, "RCPT "):
		appendLocked(mu, rcptLog, line)
		return tp.PrintfLine("250 OK") == nil
	case up == "DATA":
		return readFakeMXData(tp)
	case up == "QUIT":
		if err := tp.PrintfLine("221 bye"); err != nil {
			return false
		}
		return false
	default:
		return tp.PrintfLine("250 OK") == nil
	}
}

func appendLocked(mu *sync.Mutex, dst *[]string, line string) {
	mu.Lock()
	*dst = append(*dst, line)
	mu.Unlock()
}

func writeFakeMXEHLO(tp *textproto.Conn, extLine string) bool {
	if err := tp.PrintfLine("250-fake.mx"); err != nil {
		return false
	}
	if extLine != "" && tp.PrintfLine("250-%s", extLine) != nil {
		return false
	}
	return tp.PrintfLine("250 DSN") == nil
}

func readFakeMXData(tp *textproto.Conn) bool {
	if tp.PrintfLine("354 go") != nil {
		return false
	}
	if _, err := tp.ReadDotBytes(); err != nil {
		return false
	}
	return tp.PrintfLine("250 OK") == nil
}
