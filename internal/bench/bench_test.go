package bench

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/wbxml"
)

func TestValidateConfigRejectsHostileInputs(t *testing.T) {
	base := Config{
		Profile:   ProfileSmoke,
		Protocols: []string{ProtoJMAP},
		Workers:   2,
		Duration:  2 * time.Second,
		HTTPURL:   "http://127.0.0.1:8149",
		User:      "alice@example.test",
		Password:  "secret-pass",
	}
	cases := []struct {
		name string
		cfg  Config
	}{
		{"unknown profile", func() Config { c := base; c.Profile = "mega"; return c }()},
		{"oversized admin workers", func() Config { c := base; c.AdminLimits = true; c.Workers = 17; return c }()},
		{"oversized admin duration", func() Config { c := base; c.AdminLimits = true; c.Duration = 61 * time.Second; return c }()},
		{"non-loopback without confirm", func() Config { c := base; c.HTTPURL = "https://mail.example.com"; return c }()},
		{"missing password", func() Config { c := base; c.Password = ""; return c }()},
		{"unknown protocol", func() Config { c := base; c.Protocols = []string{"telnet"}; return c }()},
		{"local sqlite without flag", func() Config { c := base; c.LocalSQLiteDir = "/tmp/x"; return c }()},
		{"smtp write missing recipients", func() Config {
			c := base
			c.Protocols = []string{ProtoSMTP}
			c.SMTPAddr = "127.0.0.1:8140"
			c.AllowWrite = true
			return c
		}()},
	}
	for _, tc := range cases {
		res, err := ResolveProfile(tc.cfg)
		if err == nil {
			err = ValidateConfig(res)
		}
		if err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestSafeTargetSummaryOmitsSecrets(t *testing.T) {
	cfg := Config{
		HTTPURL:  "https://user:topsecret@127.0.0.1:8443/path?token=abc",
		SMTPAddr: "127.0.0.1:8140",
		IMAPAddr: "127.0.0.1:8143",
		Password: "super-secret-password",
	}
	got := SafeTargetSummary(cfg)
	for _, bad := range []string{"topsecret", "super-secret-password", "token=abc"} {
		if strings.Contains(got, bad) {
			t.Fatalf("SafeTargetSummary leaked %q in %q", bad, got)
		}
	}
	if !strings.Contains(got, "http=https://127.0.0.1:8443") || !strings.Contains(got, "smtp=127.0.0.1:8140") {
		t.Fatalf("SafeTargetSummary missing targets: %q", got)
	}
}

func TestLatencyPercentiles(t *testing.T) {
	rec := &latencyRecorder{}
	for i := 1; i <= 100; i++ {
		rec.record(time.Duration(i)*time.Millisecond, nil, 10, 5)
	}
	st := rec.finalize(ProtoJMAP, 10*time.Second)
	if st.Requests != 100 || st.Errors != 0 || st.RPS != 10 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if st.P50MS < 50 || st.P50MS > 51 || st.P95MS < 95 || st.P95MS > 96 || st.P99MS < 99 {
		t.Fatalf("unexpected percentiles: p50=%.2f p95=%.2f p99=%.2f", st.P50MS, st.P95MS, st.P99MS)
	}
}

func TestSQLitePromDiff(t *testing.T) {
	before := parseSQLitePromText(strings.NewReader(
		"# HELP hermex_sqlite_busy_total help\nhermex_sqlite_busy_total 2\nhermex_sqlite_contention_total 4\nhermex_sqlite_lock_wait_seconds_total 0.5\nhermex_sqlite_flock_busy_total 1\nhermex_sqlite_flock_contention_total 3\n",
	))
	after := parseSQLitePromText(strings.NewReader(
		"hermex_sqlite_busy_total 5\nhermex_sqlite_contention_total 9\nhermex_sqlite_lock_wait_seconds_total 1.25\nhermex_sqlite_flock_busy_total 2\nhermex_sqlite_flock_contention_total 7\n",
	))
	after.targets = 1
	diff := diffSQLiteScrapes(before, after)
	if diff.DaemonBusyDelta != 3 || diff.DaemonContendDelta != 5 || diff.DaemonLockWaitMS != 750 || diff.DaemonFlockBusyDelta != 1 {
		t.Fatalf("unexpected sqlite diff: %+v", diff)
	}
}

func TestDiffMariaDBAndVerdictEscalation(t *testing.T) {
	before := map[string]int64{
		"Innodb_data_reads": 100, "Innodb_data_writes": 200, "Innodb_data_fsyncs": 50,
		"Innodb_rows_read": 1000, "Innodb_rows_inserted": 10, "Innodb_rows_updated": 5, "Innodb_rows_deleted": 2,
		"Innodb_row_lock_waits": 1, "Innodb_row_lock_time": 10, "Questions": 500, "Slow_queries": 0, "Threads_running": 2,
	}
	after := map[string]int64{
		"Innodb_data_reads": 120, "Innodb_data_writes": 240, "Innodb_data_fsyncs": 60,
		"Innodb_rows_read": 1200, "Innodb_rows_inserted": 30, "Innodb_rows_updated": 15, "Innodb_rows_deleted": 4,
		"Innodb_row_lock_waits": 9, "Innodb_row_lock_time": 90, "Questions": 700, "Slow_queries": 1, "Threads_running": 4,
	}
	m := diffMariaDB(before, after, 2*time.Second, 3, 6)
	if m.ReadIOPS != 10 || m.WriteIOPS != 20 || m.FsyncIOPS != 5 || m.QPS != 100 || m.RowLockWaits != 8 || m.MaxThreadsRunning != 4 {
		t.Fatalf("unexpected mariadb diff: %+v", m)
	}
	rep := Report{
		TotalRPS: 100,
		Results:  []ProtocolStats{{Protocol: ProtoIMAP, Requests: 100, Errors: 10, ErrorRatePct: 10, P95MS: 100}},
		MariaDB:  m,
		SQLite:   SQLiteMetrics{DaemonBusyDelta: 1},
	}
	v := EvaluateCapacity(rep)
	if v.Status != VerdictSaturated || len(v.Bottlenecks) < 2 {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	rep.Verdict = v
	if ExitCode(rep, false) != 1 {
		t.Fatalf("expected exit code 1 on saturated verdict")
	}
}

func startMockSMTP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen smtp: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go serveMockSMTPConn(c)
		}
	}()
	return ln.Addr().String(), func() {
		if cErr := ln.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) {
			t.Errorf("close smtp mock: %v", cErr)
		}
	}
}

func serveMockSMTPConn(c net.Conn) {
	defer closeNetConn(c)
	if _, err := io.WriteString(c, "220 mock ESMTP\r\n"); err != nil {
		return
	}
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		up := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(up, "QUIT") {
			writeIgnore(c, "221 bye\r\n")
			return
		}
		if strings.HasPrefix(up, "AUTH ") {
			writeIgnore(c, "235 2.7.0 Authentication successful\r\n")
			continue
		}
		writeIgnore(c, "250 ok\r\n")
	}
}

func startMockIMAP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen imap: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go serveMockIMAPConn(c)
		}
	}()
	return ln.Addr().String(), func() {
		if cErr := ln.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) {
			t.Errorf("close imap mock: %v", cErr)
		}
	}
}

func serveMockIMAPConn(c net.Conn) {
	defer closeNetConn(c)
	writeIgnore(c, "* OK mock IMAP ready\r\n")
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tag := fields[0]
		writeIgnore(c, tag+" OK done\r\n")
		if len(fields) > 1 && strings.EqualFold(fields[1], "LOGOUT") {
			return
		}
	}
}

func writeIgnore(c net.Conn, s string) {
	if _, err := io.WriteString(c, s); err != nil {
		closeNetConn(c)
	}
}

func handleMockEAS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("Cmd") == "Provision" {
		resp := wbxml.Marshal(wbxml.Elem(wbxml.PVProvision, wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, wbxml.Str(wbxml.PVPolicyKey, "pk-1")))))
		if _, err := w.Write(resp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	if r.Header.Get("X-MS-PolicyKey") == "" {
		w.WriteHeader(449)
		return
	}
	if _, err := w.Write([]byte{0x03, 0x01, 0x6a, 0x00}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func newMockHTTPServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/jmap/session", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"primaryAccounts": map[string]string{capMail: "acct-1"}}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/jmap/api", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"methodResponses":[]}`)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/Microsoft-Server-ActiveSync", handleMockEAS)
	mux.HandleFunc("/ews/exchange.asmx", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`<ResponseCode>NoError</ResponseCode>`)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "csrf", Value: "tok"})
		if _, err := w.Write([]byte(`{"ok":true}`)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/api/v1/auth/logout", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/mailboxes", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`[]`)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/api/v1/mail/inbox", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`{"items":[]}`)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("hermex_sqlite_busy_total 0\nhermex_sqlite_contention_total 0\n")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	return httptest.NewServer(mux)
}

func TestRunAllSixProtocolsAndLocalSQLiteProbe(t *testing.T) {
	smtpAddr, closeSMTP := startMockSMTP(t)
	defer closeSMTP()
	imapAddr, closeIMAP := startMockIMAP(t)
	defer closeIMAP()
	hs := newMockHTTPServer()
	defer hs.Close()

	cfg := Config{
		Profile:        ProfileCustom,
		Protocols:      AllProtocols(),
		Workers:        1,
		Duration:       1 * time.Second,
		HTTPURL:        hs.URL,
		SMTPAddr:       smtpAddr,
		IMAPAddr:       imapAddr,
		User:           "alice@example.test",
		Password:       "pw",
		AllowLocalIO:   true,
		LocalSQLiteDir: t.TempDir(),
		MetricsURLs:    []string{hs.URL + "/metrics"},
	}
	rep, err := Run(context.Background(), cfg, Deps{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Results) != 6 || rep.TotalRequests == 0 || rep.TotalErrors != 0 {
		t.Fatalf("unexpected report: req=%d err=%d results=%+v", rep.TotalRequests, rep.TotalErrors, rep.Results)
	}
	if !rep.SQLite.LocalBench.Executed || rep.SQLite.LocalBench.Ops == 0 || rep.SQLite.TargetsSampled != 1 {
		t.Fatalf("unexpected sqlite metrics: %+v", rep.SQLite)
	}
	txt := FormatText(rep)
	if !strings.Contains(txt, "PROTOCOL") || strings.Contains(txt, "pw") {
		t.Fatalf("unexpected formatted text:\n%s", txt)
	}
}

func TestSampleMariaDBStatusLive(t *testing.T) {
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	defer func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close mysql: %v", cErr)
		}
	}()
	st, err := sampleMariaDBStatus(context.Background(), db)
	if err != nil {
		t.Fatalf("sampleMariaDBStatus: %v", err)
	}
	if _, ok := st["Innodb_data_reads"]; !ok {
		t.Fatalf("missing Innodb_data_reads in %+v", st)
	}
	if _, ok := st["Questions"]; !ok {
		t.Fatalf("missing Questions in %+v", st)
	}
}
