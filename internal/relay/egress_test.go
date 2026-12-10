package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memEgressQuota struct {
	mu         sync.Mutex
	daySent    map[string]int
	hourSent   map[string]int
	tempFail   map[string]int
	permFail   map[string]int
	autoPaused map[int64]string
}

func newMemEgressQuota() *memEgressQuota {
	return &memEgressQuota{
		daySent:    map[string]int{},
		hourSent:   map[string]int{},
		tempFail:   map[string]int{},
		permFail:   map[string]int{},
		autoPaused: map[int64]string{},
	}
}

func (m *memEgressQuota) TryConsume(ip string, now time.Time, dailyCap, hourlyCap int) (bool, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := now.UTC()
	dayKey := ip + "|" + u.Format("2006-01-02")
	hourKey := fmt.Sprintf("%s|%02d", dayKey, u.Hour())
	if dailyCap > 0 && m.daySent[dayKey]+m.tempFail[dayKey]+m.permFail[dayKey] >= dailyCap {
		return false, time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC), nil
	}
	if hourlyCap > 0 && m.hourSent[hourKey] >= hourlyCap {
		return false, time.Date(u.Year(), u.Month(), u.Day(), u.Hour()+1, 0, 0, 0, time.UTC), nil
	}
	m.daySent[dayKey]++
	m.hourSent[hourKey]++
	return true, time.Time{}, nil
}

func (m *memEgressQuota) RecordOutcome(ip string, now time.Time, sentDelta int, tempFail, permFail bool) (int, int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := now.UTC()
	dayKey := ip + "|" + u.Format("2006-01-02")
	hourKey := fmt.Sprintf("%s|%02d", dayKey, u.Hour())
	m.daySent[dayKey] = max(m.daySent[dayKey]+sentDelta, 0)
	if sentDelta < 0 {
		m.hourSent[hourKey] = max(m.hourSent[hourKey]+sentDelta, 0)
	}
	if tempFail {
		m.tempFail[dayKey]++
	}
	if permFail {
		m.permFail[dayKey]++
	}
	return m.daySent[dayKey], m.tempFail[dayKey], m.permFail[dayKey], nil
}

func (m *memEgressQuota) AutoPauseIP(ipID int64, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.autoPaused[ipID] = reason
	return nil
}

type smtpTranscript struct {
	mu      sync.Mutex
	helo    []string
	remotes []string
}

func startMiniSMTPBannerSink(t *testing.T, replyCode int) (string, *smtpTranscript) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Logf("close sink: %v", cerr)
		}
	})
	tr := &smtpTranscript{}
	go serveMiniSMTP(ln, tr, replyCode)
	return ln.Addr().String(), tr
}

func serveMiniSMTP(ln net.Listener, tr *smtpTranscript, replyCode int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleMiniSMTPConn(conn, tr, replyCode)
	}
}

func handleMiniSMTPConn(conn net.Conn, tr *smtpTranscript, replyCode int) {
	defer func() {
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			return
		}
	}()
	tr.mu.Lock()
	tr.remotes = append(tr.remotes, conn.RemoteAddr().String())
	tr.mu.Unlock()
	if n, err := fmt.Fprint(conn, "220 sink.test ESMTP ready\r\n"); err != nil || n == 0 {
		return
	}
	sc := bufio.NewScanner(conn)
	inData := false
	for sc.Scan() {
		line := sc.Text()
		done := dispatchMiniSMTPLine(conn, tr, line, replyCode, &inData)
		if done {
			return
		}
	}
}

func dispatchMiniSMTPLine(conn net.Conn, tr *smtpTranscript, line string, replyCode int, inData *bool) bool {
	if *inData {
		if line != "." {
			return false
		}
		*inData = false
		return writeSinkReply(conn, fmt.Sprintf("%d queued\r\n", replyCode))
	}
	return dispatchMiniSMTPCommand(conn, tr, line, inData)
}

func dispatchMiniSMTPCommand(conn net.Conn, tr *smtpTranscript, line string, inData *bool) bool {
	upper := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(upper, "EHLO "), strings.HasPrefix(upper, "HELO "):
		tr.mu.Lock()
		tr.helo = append(tr.helo, strings.TrimSpace(line[5:]))
		tr.mu.Unlock()
		return writeSinkReply(conn, "250 sink.test\r\n")
	case upper == "DATA":
		*inData = true
		return writeSinkReply(conn, "354 end with .\r\n")
	case upper == "QUIT":
		n, wErr := fmt.Fprint(conn, "221 bye\r\n")
		return n >= 0 || wErr != nil
	default:
		return writeSinkReply(conn, "250 ok\r\n")
	}
}

func writeSinkReply(conn net.Conn, msg string) bool {
	n, err := fmt.Fprint(conn, msg)
	return err != nil || n < 0
}

func TestRelayEgressLocalAddrAndHeloBinding(t *testing.T) {
	addrPort, tr := startMiniSMTPBannerSink(t, 250)
	sp, err := Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	if err != nil {
		t.Fatalf("Open spool: %v", err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Logf("close spool: %v", cerr)
		}
	}()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := sp.Enqueue("alice@acme.test", []string{"rcpt@ext.test"}, []byte("Subject: hi\r\n\r\nhello"), now); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	var usedLocalIP string
	w := &Worker{
		Spool:       sp,
		HeloName:    "node.fallback.test",
		Router:      func(domain string) ([]string, error) { return []string{"ext-mx.test"}, nil },
		Now:         func() time.Time { return now },
		EgressQuota: newMemEgressQuota(),
		DialerWithLocal: func(host, localIP string) (net.Conn, error) {
			usedLocalIP = localIP
			return dialAddrWithLocal(addrPort, localIP)
		},
	}
	w.SetEgressConfig(EgressConfig{
		Pools:      []EgressPoolSpec{{ID: 1, Name: "acme-pool", Enabled: true}},
		IPs:        []EgressIPSpec{{ID: 10, PoolID: 1, IP: "127.0.0.1", HeloName: "acme-out.mail.test", Weight: 100, Enabled: true}},
		DomainPool: map[string]int64{"acme.test": 1},
		LocalIPs:   map[string]bool{"127.0.0.1": true},
	})

	sent, err := w.ProcessDue(context.Background(), now)
	if err != nil || sent != 1 {
		t.Fatalf("ProcessDue = (%d, %v), want (1, nil)", sent, err)
	}
	if usedLocalIP != "127.0.0.1" {
		t.Fatalf("usedLocalIP = %q, want 127.0.0.1", usedLocalIP)
	}
	assertSinkTranscript(t, tr, "acme-out.mail.test")
}

func assertSinkTranscript(t *testing.T, tr *smtpTranscript, wantHelo string) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.helo) != 1 || tr.helo[0] != wantHelo {
		t.Fatalf("EHLO identities = %v, want [%s]", tr.helo, wantHelo)
	}
	if len(tr.remotes) != 1 || !strings.HasPrefix(tr.remotes[0], "127.0.0.1:") {
		t.Fatalf("remote bound addr = %v, want 127.0.0.1:*", tr.remotes)
	}
}

func TestRelayEgressPrecedenceAndWRR(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st := newEgressState(EgressConfig{
		Pools: []EgressPoolSpec{
			{ID: 1, Name: "def", IsDefault: true, Enabled: true},
			{ID: 2, Name: "org", Enabled: true},
			{ID: 3, Name: "dom", Enabled: true},
		},
		IPs: []EgressIPSpec{
			{ID: 11, PoolID: 1, IP: "198.51.100.1", HeloName: "d1.test", Weight: 100, Enabled: true},
			{ID: 21, PoolID: 2, IP: "198.51.100.2", HeloName: "o1.test", Weight: 100, Enabled: true},
			{ID: 31, PoolID: 3, IP: "198.51.100.3", HeloName: "dom-heavy.test", Weight: 3, Enabled: true},
			{ID: 32, PoolID: 3, IP: "198.51.100.4", HeloName: "dom-light.test", Weight: 1, Enabled: true},
		},
		DomainPool: map[string]int64{"vip.org.test": 3},
		OrgPool:    map[int64]int64{7: 2},
		DomainOrg:  map[string]int64{"vip.org.test": 7, "std.org.test": 7},
		LocalIPs:   map[string]bool{"198.51.100.1": true, "198.51.100.2": true, "198.51.100.3": true, "198.51.100.4": true},
	})

	selOther, err := st.selectEgress("other.test", now, nil, "")
	if err != nil || selOther.IPSpec.IP != "198.51.100.1" {
		t.Fatalf("other.test selected (%+v, %v), want 198.51.100.1", selOther, err)
	}
	selOrg, err := st.selectEgress("std.org.test", now, nil, "")
	if err != nil || selOrg.IPSpec.IP != "198.51.100.2" {
		t.Fatalf("std.org.test selected (%+v, %v), want 198.51.100.2", selOrg, err)
	}

	counts := map[string]int{}
	for range 8 {
		selDom, dErr := st.selectEgress("vip.org.test", now, nil, "")
		if dErr != nil {
			t.Fatalf("select vip.org.test: %v", dErr)
		}
		counts[selDom.IPSpec.IP]++
	}
	if counts["198.51.100.3"] != 6 || counts["198.51.100.4"] != 2 {
		t.Fatalf("WRR distribution = %v, want {198.51.100.3:6, 198.51.100.4:2}", counts)
	}
}

func TestRelayEgressWarmupOverflowAndDeferWithoutAttemptBump(t *testing.T) {
	sp, err := Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	if err != nil {
		t.Fatalf("Open spool: %v", err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Logf("close spool: %v", cerr)
		}
	}()

	now := time.Date(2026, 12, 10, 10, 5, 0, 0, time.UTC)
	enqueueTestBatch(t, sp, "sender@brand.test", now, 3)

	addrPort, trSink := startMiniSMTPBannerSink(t, 250)
	if trSink == nil {
		t.Fatal("nil smtp transcript")
	}
	overID := int64(2)
	var dialed []string
	giveUpCalled := 0
	w := &Worker{
		Spool:       sp,
		Router:      func(domain string) ([]string, error) { return []string{"ext.test"}, nil },
		Now:         func() time.Time { return now },
		EgressQuota: newMemEgressQuota(),
		OnGiveUp:    func(it Item, cause error) error { giveUpCalled++; return nil },
		DialerWithLocal: func(host, localIP string) (net.Conn, error) {
			dialed = append(dialed, localIP)
			return dialAddrWithLocal(addrPort, "127.0.0.1")
		},
	}
	w.SetEgressConfig(EgressConfig{
		Pools: []EgressPoolSpec{
			{ID: 1, Name: "warm-pool", OverflowPoolID: &overID, Enabled: true},
			{ID: 2, Name: "over-pool", Enabled: true},
		},
		IPs: []EgressIPSpec{
			{ID: 101, PoolID: 1, IP: "198.51.100.10", HeloName: "w1.test", Weight: 100, Enabled: true, WarmupEnabled: true, WarmupProfile: "custom", WarmupScheduleJSON: "[1]", WarmupStartedAt: now.Unix()},
			{ID: 102, PoolID: 2, IP: "198.51.100.20", HeloName: "o1.test", Weight: 100, Enabled: true, WarmupEnabled: true, WarmupProfile: "custom", WarmupScheduleJSON: "[1]", WarmupStartedAt: now.Unix()},
		},
		DomainPool: map[string]int64{"brand.test": 1},
		LocalIPs:   map[string]bool{"198.51.100.10": true, "198.51.100.20": true},
	})

	sent, err := w.ProcessDue(context.Background(), now)
	if err != nil || sent != 2 || giveUpCalled != 0 {
		t.Fatalf("ProcessDue=(%d,%v) giveUp=%d, want (2,nil,0)", sent, err, giveUpCalled)
	}
	if len(dialed) != 2 || dialed[0] != "198.51.100.10" || dialed[1] != "198.51.100.20" {
		t.Fatalf("dialed sequence = %v, want [198.51.100.10, 198.51.100.20]", dialed)
	}
	assertSingleDeferredEntry(t, sp, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
}

func enqueueTestBatch(t *testing.T, sp *Spool, from string, now time.Time, count int) {
	t.Helper()
	for i := range count {
		addr := fmt.Sprintf("u%d@ext.test", i)
		if err := sp.Enqueue(from, []string{addr}, []byte("Subject: w\r\n\r\nhi"), now); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}
}

func assertSingleDeferredEntry(t *testing.T, sp *Spool, wantNext time.Time) {
	t.Helper()
	entries, err := sp.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("remaining queue = (%v, %v), want 1 deferred item", entries, err)
	}
	if entries[0].Attempts != 0 {
		t.Fatalf("deferred item attempts = %d, want 0", entries[0].Attempts)
	}
	if !entries[0].NextAttempt.Equal(wantNext) {
		t.Fatalf("deferred NextAttempt = %v, want %v", entries[0].NextAttempt, wantNext)
	}
}

func TestRelayEgressNodeFilterStrictLocalAndAutoPause(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	node1 := 1
	stStrict := newEgressState(EgressConfig{
		Pools:    []EgressPoolSpec{{ID: 1, Name: "strict", StrictLocal: true, IsDefault: true, Enabled: true}},
		IPs:      []EgressIPSpec{{ID: 1, PoolID: 1, IP: "198.51.100.99", ServerID: &node1, Weight: 100, Enabled: true}},
		NodeID:   0,
		LocalIPs: map[string]bool{"198.51.100.99": true},
	})
	selStrict, errStrict := stStrict.selectEgress("any.test", now, nil, "")
	if defErr, isDef := isEgressDefer(errStrict); !isDef || defErr == nil || selStrict.IPSpec.IP != "" {
		t.Fatalf("strict_local mismatch returned (sel=%+v, err=%v), want EgressDeferError", selStrict, errStrict)
	}

	stFallback := newEgressState(EgressConfig{
		Pools:    []EgressPoolSpec{{ID: 1, Name: "lax", StrictLocal: false, IsDefault: true, Enabled: true}},
		IPs:      []EgressIPSpec{{ID: 1, PoolID: 1, IP: "198.51.100.99", Weight: 100, Enabled: true}},
		LocalIPs: map[string]bool{"127.0.0.1": true},
	})
	selLax, errLax := stFallback.selectEgress("any.test", now, nil, "")
	if errLax != nil || selLax.IPSpec.IP != "" || selLax.FallbackWarn == "" {
		t.Fatalf("lax fallback = (%+v, %v), want warning + OS fallback", selLax, errLax)
	}

	assertAutoPauseTriggersImmediately(t, now)
}

func assertAutoPauseTriggersImmediately(t *testing.T, now time.Time) {
	t.Helper()
	addrPort, trSink := startMiniSMTPBannerSink(t, 451)
	if trSink == nil {
		t.Fatal("nil smtp transcript")
	}
	sp, err := Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	if err != nil {
		t.Fatalf("Open spool: %v", err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Logf("close spool: %v", cerr)
		}
	}()

	quota := newMemEgressQuota()
	quota.daySent["127.0.0.1|2026-12-10"] = 14
	quota.tempFail["127.0.0.1|2026-12-10"] = 5

	for i := range 2 {
		if err := sp.Enqueue("s@ap.test", []string{fmt.Sprintf("r%d@ext.test", i)}, []byte("Subject: a\r\n\r\nb"), now); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}

	var attemptsOnPaused int
	w := &Worker{
		Spool:       sp,
		Router:      func(domain string) ([]string, error) { return []string{"ext.test"}, nil },
		Now:         func() time.Time { return now },
		EgressQuota: quota,
		DialerWithLocal: func(host, localIP string) (net.Conn, error) {
			attemptsOnPaused++
			return dialAddrWithLocal(addrPort, localIP)
		},
	}
	w.SetEgressConfig(EgressConfig{
		Pools:      []EgressPoolSpec{{ID: 1, Name: "ap-pool", StrictLocal: true, Enabled: true}},
		IPs:        []EgressIPSpec{{ID: 55, PoolID: 1, IP: "127.0.0.1", HeloName: "ap.test", Weight: 100, Enabled: true, WarmupEnabled: true, WarmupProfile: "standard", WarmupStartedAt: now.Unix(), WarmupAutoPause: true, WarmupErrorThresholdPct: 25}},
		DomainPool: map[string]int64{"ap.test": 1},
		LocalIPs:   map[string]bool{"127.0.0.1": true},
	})

	if sentCnt, err := w.ProcessDue(context.Background(), now); err != nil || sentCnt != 0 {
		t.Fatalf("ProcessDue = (%d, %v), want (0, nil)", sentCnt, err)
	}
	if quota.autoPaused[55] == "" {
		t.Fatal("expected AutoPauseIP(55) to trigger at >= 20 attempts and >= 25% error rate")
	}
	if attemptsOnPaused != 1 {
		t.Fatalf("dial attempts = %d, want 1 (2nd message deferred immediately after auto-pause)", attemptsOnPaused)
	}
}
