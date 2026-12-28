package relay

import (
	"database/sql"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

func TestSpoolPersistsTraceparentAndWorkerStripsExternalWire(t *testing.T) {
	sp, err := Open(filepath.Join(t.TempDir(), "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Errorf("close spool: %v", cerr)
		}
	}()
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSID = "00f067aa0ba902b7"
	const tp = "00-" + traceID + "-" + parentSID + "-00"
	now := time.Now()
	body := []byte("From: alice@local.test\r\nTo: bob@far.test\r\nTraceparent: " + tp + "\r\nTracestate: secret=1\r\nSubject: Hi\r\n\r\nBody\r\n")
	if err := sp.EnqueueDSNWithOptions("alice@local.test", "", "", []DSNRecipient{{Addr: "bob@far.test"}}, body, now, EnqueueOptions{
		Traceparent: tp,
		Tracestate:  "secret=1",
	}); err != nil {
		t.Fatal(err)
	}
	// Hostile/malformed traceparent is discarded cleanly on enqueue.
	if err := sp.EnqueueDSNWithOptions("alice@local.test", "", "", []DSNRecipient{{Addr: "bad@far.test"}}, []byte("Subject: Bad\r\n\r\nBody\r\n"), now, EnqueueOptions{
		Traceparent: "00-INVALID-00f067aa0ba902b7-01",
		Tracestate:  "bad\r\nInjected: 1",
	}); err != nil {
		t.Fatal(err)
	}
	assertQueueAndWorkerTrace(t, sp, now, traceID, parentSID, tp)
}

func assertQueueAndWorkerTrace(t *testing.T, sp *Spool, now time.Time, traceID, parentSID, tp string) {
	t.Helper()
	assertQueuedTraceparents(t, sp, tp)
	sink := startTraceSinkMX(t)
	var mu sync.Mutex
	var attempts []AttemptTrace
	w := &Worker{
		Spool:  sp,
		Router: func(string) ([]string, error) { return []string{"mx.far.test"}, nil },
		Dialer: func(string) (net.Conn, error) { return net.Dial("tcp", sink.addr) },
		OnAttempt: func(tr AttemptTrace) {
			mu.Lock()
			attempts = append(attempts, tr)
			mu.Unlock()
		},
	}
	sent, pErr := w.ProcessDue(t.Context(), now)
	if pErr != nil || sent != 2 {
		t.Fatalf("ProcessDue = (%d, %v), want (2, nil)", sent, pErr)
	}
	verifyExternalWireAndAttemptSpan(t, sink, &mu, &attempts, traceID, parentSID)
}

func assertQueuedTraceparents(t *testing.T, sp *Spool, tp string) {
	t.Helper()
	entries, err := sp.List()
	if err != nil || len(entries) != 2 {
		t.Fatalf("List() = (%d, %v), want 2", len(entries), err)
	}
	foundValid, foundBad := false, false
	for i := range entries {
		if entries[i].Recipient == "bob@far.test" && entries[i].Traceparent == tp {
			foundValid = true
		}
		if entries[i].Recipient == "bad@far.test" && entries[i].Traceparent == "" {
			foundBad = true
		}
	}
	if !foundValid || !foundBad {
		t.Fatalf("unexpected queue traceparents: %+v", entries)
	}
}

func verifyExternalWireAndAttemptSpan(t *testing.T, sink *traceSinkMX, mu *sync.Mutex, attempts *[]AttemptTrace, traceID, parentSID string) {
	t.Helper()
	for _, msg := range sink.received() {
		if strings.Contains(msg, "Traceparent:") || strings.Contains(msg, "Tracestate:") {
			t.Fatalf("external MX received leaked trace headers: %q", msg)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !hasMatchingAttemptSpan(*attempts, "bob@far.test", traceID, parentSID) {
		t.Fatalf("expected relay AttemptTrace linked to %s/%s, got %+v", traceID, parentSID, *attempts)
	}
}

func hasMatchingAttemptSpan(attempts []AttemptTrace, rcpt, traceID, parentSID string) bool {
	for i := range attempts {
		a := attempts[i]
		if a.Item.Recipient == rcpt && a.TraceID == traceID && a.ParentSpanID == parentSID && a.SpanID != "" && a.SpanID != parentSID {
			return true
		}
	}
	return false
}

type traceSinkMX struct {
	addr string
	mu   sync.Mutex
	msgs []string
}

func (s *traceSinkMX) received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.msgs))
	copy(out, s.msgs)
	return out
}

func startTraceSinkMX(t *testing.T) *traceSinkMX {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := ln.Close(); cErr != nil {
			t.Errorf("close sink mx: %v", cErr)
		}
	})
	sink := &traceSinkMX{addr: ln.Addr().String()}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go sink.serve(c)
		}
	}()
	return sink
}

func (s *traceSinkMX) serve(c net.Conn) {
	tp := textproto.NewConn(c)
	defer func() {
		if cErr := tp.Close(); cErr != nil {
			return
		}
	}()
	if err := tp.PrintfLine("220 sink.mx ESMTP"); err != nil {
		return
	}
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		if !s.handleCmd(tp, line) {
			return
		}
	}
}

func (s *traceSinkMX) handleCmd(tp *textproto.Conn, line string) bool {
	up := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
		return tp.PrintfLine("250-sink.mx\r\n250 8BITMIME") == nil
	case strings.HasPrefix(up, "MAIL "), strings.HasPrefix(up, "RCPT "):
		return tp.PrintfLine("250 OK") == nil
	case up == "DATA":
		return s.readData(tp)
	case up == "QUIT":
		return tp.PrintfLine("221 bye") != nil && false
	default:
		return tp.PrintfLine("250 OK") == nil
	}
}

func (s *traceSinkMX) readData(tp *textproto.Conn) bool {
	if err := tp.PrintfLine("354 go ahead"); err != nil {
		return false
	}
	raw, err := tp.ReadDotBytes()
	if err != nil {
		return false
	}
	s.mu.Lock()
	s.msgs = append(s.msgs, string(raw))
	s.mu.Unlock()
	return tp.PrintfLine("250 queued") == nil
}

func TestMariaDBSpoolTraceparentRoundTrip(t *testing.T) {
	sp := openRelayTraceMariaDB(t)
	const tp = "00-22222222222222222222222222222222-3333333333333333-00"
	now := time.Now()
	if err := sp.EnqueueDSNWithOptions("a@local.test", "", "", []DSNRecipient{{Addr: "b@ext.test"}}, []byte("Subject: MDB\r\n\r\nhi\r\n"), now, EnqueueOptions{
		Traceparent: tp, Tracestate: "pod=0",
	}); err != nil {
		t.Fatal(err)
	}
	assertClaimedMariaDBTraceparent(t, sp, now, tp, "pod=0")
}

func openRelayTraceMariaDB(t *testing.T) *Spool {
	t.Helper()
	dsnStr := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsnStr == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	cfg, err := mysqldriver.ParseDSN(dsnStr)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_relay_traceparent"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if cerr := boot.Close(); cerr != nil {
		t.Errorf("close boot: %v", cerr)
	}
	cfg.DBName = dbName
	sp, err := OpenMariaDB(cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := sp.Close(); cerr != nil {
			t.Errorf("close mariadb spool: %v", cerr)
		}
	})
	return sp
}

func assertClaimedMariaDBTraceparent(t *testing.T, sp *Spool, now time.Time, tp, ts string) {
	t.Helper()
	items, err := sp.Claim(now, 10)
	if err != nil || len(items) == 0 {
		t.Fatalf("Claim = (%d, %v)", len(items), err)
	}
	for i := range items {
		if items[i].Traceparent == tp && items[i].Tracestate == ts {
			if serr := sp.Sent(items[i].RecipientID); serr != nil {
				t.Fatal(serr)
			}
			return
		}
	}
	t.Fatalf("claimed items missing traceparent: %+v", items)
}
