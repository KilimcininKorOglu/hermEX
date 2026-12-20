package relay

import (
	"bufio"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openPriorityTestSpool(t *testing.T) *Spool {
	t.Helper()
	sp, err := Open(filepath.Join(t.TempDir(), "spool.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := sp.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	return sp
}

func TestComputeLaneBudgetsAndRollover(t *testing.T) {
	budgets := ComputeLaneBudgets(10, DefaultLanePolicy())
	if budgets != [3]int{6, 3, 1} {
		t.Fatalf("expected [6 3 1], got %v", budgets)
	}
	small := ComputeLaneBudgets(3, DefaultLanePolicy())
	if small != [3]int{1, 1, 1} {
		t.Fatalf("expected anti-starvation [1 1 1], got %v", small)
	}
}

func seedLaneMessages(t *testing.T, sp *Spool, now time.Time, prefix string, count, priority int) {
	t.Helper()
	for i := range count {
		addr := fmt.Sprintf("%s%d@r.test", prefix, i)
		err := sp.EnqueueDSNWithOptions(prefix+"@a.test", "", "", []DSNRecipient{{Addr: addr}}, []byte(prefix), now, EnqueueOptions{MTPriority: priority})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func assertClaimedLanes(t *testing.T, items []Item, want []string) {
	t.Helper()
	if len(items) != len(want) {
		t.Fatalf("expected %d items, got %d", len(want), len(items))
	}
	for i, w := range want {
		if items[i].PriorityLane != w {
			t.Fatalf("item[%d] lane = %s, want %s", i, items[i].PriorityLane, w)
		}
	}
}

func assertLaneCount(t *testing.T, sp *Spool, lane string, want int) []QueueEntry {
	t.Helper()
	entries, err := sp.ListFiltered(lane)
	if err != nil {
		t.Fatalf("ListFiltered(%s): %v", lane, err)
	}
	if len(entries) != want {
		t.Fatalf("ListFiltered(%s) count = %d, want %d", lane, len(entries), want)
	}
	return entries
}

func TestClaimWithPolicyWeightedAndRollover(t *testing.T) {
	sp := openPriorityTestSpool(t)
	now := time.Now().UTC()
	seedLaneMessages(t, sp, now, "bulk", 5, -6)
	seedLaneMessages(t, sp, now, "otp", 3, 8)
	items, err := sp.ClaimWithPolicy(now, 5, DefaultLanePolicy())
	if err != nil {
		t.Fatal(err)
	}
	assertClaimedLanes(t, items, []string{LaneHigh, LaneHigh, LaneHigh, LaneBulk, LaneBulk})
}

func TestReprioritizeAndListFiltered(t *testing.T) {
	sp := openPriorityTestSpool(t)
	now := time.Now().UTC()
	seedLaneMessages(t, sp, now, "msg", 1, -5)
	bulk := assertLaneCount(t, sp, LaneBulk, 1)
	if err := sp.Reprioritize(bulk[0].RecipientID, 10); err == nil {
		t.Fatal("expected error for priority 10")
	}
	if err := sp.Reprioritize(bulk[0].RecipientID, 7); err != nil {
		t.Fatal(err)
	}
	high := assertLaneCount(t, sp, LaneHigh, 1)
	if high[0].MTPriority != 7 {
		t.Fatalf("expected reprioritized high item (7), got %d", high[0].MTPriority)
	}
	sum, err := sp.QueueStats()
	if err != nil || sum.HighCount != 1 || sum.BulkCount != 0 {
		t.Fatalf("unexpected lane counts: %+v err=%v", sum, err)
	}
}

func TestRetryDelayForLane(t *testing.T) {
	w := &Worker{}
	w.SetRetryPolicy(300*time.Second, 10)
	w.SetLanePolicy(LanePolicy{HighWeight: 60, NormalWeight: 30, BulkWeight: 10, HighBackoff: 30 * time.Second, BulkBackoff: 1200 * time.Second})
	if got := w.retryDelayForLane(LaneHigh, 0); got != 30*time.Second {
		t.Fatalf("high backoff = %v, want 30s", got)
	}
	if got := w.retryDelayForLane(LaneNormal, 0); got != 300*time.Second {
		t.Fatalf("normal backoff = %v, want 300s", got)
	}
	if got := w.retryDelayForLane(LaneBulk, 0); got != 1200*time.Second {
		t.Fatalf("bulk backoff = %v, want 1200s", got)
	}
}

func TestWorkerForwardsMTPriorityWhenAdvertised(t *testing.T) {
	checkPriorityForwarding(t, true, "MT-PRIORITY=6")
	checkPriorityForwarding(t, false, "")
}

func checkPriorityForwarding(t *testing.T, advertise bool, wantToken string) {
	t.Helper()
	gotMail := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := ln.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	go servePriorityStubSMTP(ln, advertise, gotMail)
	sp := openPriorityTestSpool(t)
	if err := sp.EnqueueDSNWithOptions("otp@a.test", "", "", []DSNRecipient{{Addr: "u@r.test"}}, []byte("From: otp@a.test\r\nTo: u@r.test\r\n\r\nhi\r\n"), time.Now(), EnqueueOptions{MTPriority: 6}); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool: sp,
		Router: func(string) ([]string, error) {
			return []string{ln.Addr().String()}, nil
		},
		Dialer: func(host string) (net.Conn, error) {
			return net.Dial("tcp", host)
		},
	}
	sent, err := w.ProcessDue(t.Context(), time.Now().Add(time.Second))
	if err != nil || sent != 1 {
		t.Fatalf("ProcessDue sent=%d err=%v", sent, err)
	}
	mailLine := <-gotMail
	if wantToken != "" && !strings.Contains(mailLine, wantToken) {
		t.Fatalf("expected %q in %q", wantToken, mailLine)
	}
	if wantToken == "" && strings.Contains(mailLine, "MT-PRIORITY") {
		t.Fatalf("unexpected MT-PRIORITY in %q when remote did not advertise it", mailLine)
	}
}

func servePriorityStubSMTP(ln net.Listener, advertise bool, gotMail chan<- string) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer func() {
		if cerr := conn.Close(); cerr != nil {
			return
		}
	}()
	r := bufio.NewReader(conn)
	writeStubLine(conn, "220 stub ESMTP\r\n")
	for {
		line, rerr := r.ReadString('\n')
		if rerr != nil {
			return
		}
		if replyPriorityStub(conn, r, strings.TrimSpace(line), advertise, gotMail) {
			return
		}
	}
}

func replyPriorityStub(conn net.Conn, r *bufio.Reader, line string, advertise bool, gotMail chan<- string) bool {
	upper := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(upper, "EHLO"):
		if advertise {
			writeStubLine(conn, "250-stub\r\n250 MT-PRIORITY\r\n")
		} else {
			writeStubLine(conn, "250 stub\r\n")
		}
	case strings.HasPrefix(upper, "MAIL FROM:"):
		gotMail <- line
		writeStubLine(conn, "250 OK\r\n")
	case strings.HasPrefix(upper, "RCPT TO:"):
		writeStubLine(conn, "250 OK\r\n")
	case upper == "DATA":
		writeStubLine(conn, "354 End with .\r\n")
		skipStubData(r)
		writeStubLine(conn, "250 Accepted\r\n")
	case upper == "QUIT":
		writeStubLine(conn, "221 Bye\r\n")
		return true
	}
	return false
}

func skipStubData(r *bufio.Reader) {
	for {
		ln, err := r.ReadString('\n')
		if err != nil || strings.TrimRight(ln, "\r\n") == "." {
			return
		}
	}
}

func writeStubLine(conn net.Conn, s string) {
	if n, err := conn.Write([]byte(s)); err != nil || n < 0 {
		return
	}
}
