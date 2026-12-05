package notifyd

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openNotifyTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB notify bus test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	cfg.DBName += "_notifyd"
	bootCfg := *cfg
	bootCfg.DBName = ""
	boot, err := sql.Open("mysql", bootCfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, eErr := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + cfg.DBName + "` CHARACTER SET utf8mb4"); eErr != nil || res == nil {
		t.Fatalf("create db: err=%v res=%v", eErr, res)
	}
	if cErr := boot.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeNotifyDB(t, db) })
	return db
}

func closeNotifyDB(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close db: %v", err)
	}
}

func openNotifyTestDir(t *testing.T) *directory.SQLDirectory {
	t.Helper()
	db := openNotifyTestDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	if res, eErr := db.Exec("DELETE FROM notify_events"); eErr != nil || res == nil {
		t.Fatalf("clean notify_events: err=%v res=%v", eErr, res)
	}
	return dir
}

func TestCrossNodeBusRelaysWithoutSelfEcho(t *testing.T) {
	dir := openNotifyTestDir(t)
	srvA := New("bus-secret", nil).WithBus(dir)
	srvB := New("bus-secret", nil).WithBus(dir)
	srvA.SetBusPollInterval(20 * time.Millisecond)
	srvB.SetBusPollInterval(20 * time.Millisecond)

	startBusForTest(t, srvA)
	startBusForTest(t, srvB)

	tsB := httptest.NewServer(srvB.Handler())
	defer tsB.Close()
	eventsCh, stopSSE := openSSEConsumer(t, tsB.URL, "bus-secret")
	defer stopSSE()

	tsA := httptest.NewServer(srvA.Handler())
	defer tsA.Close()
	eventsA, stopSSEA := openSSEConsumer(t, tsA.URL, "bus-secret")
	defer stopSSEA()

	assertInvalidEventRejected(t, dir)
	publishEventHTTP(t, tsA.URL, "bus-secret", Event{Mailbox: "/mail/user/a.test", Op: "create", CN: 42})

	evB := waitForSSEEvent(t, eventsCh, 3*time.Second)
	if evB.Mailbox != "/mail/user/a.test" || evB.Op != "create" || evB.CN != 42 {
		t.Fatalf("node B got %+v", evB)
	}
	evA := waitForSSEEvent(t, eventsA, time.Second)
	if evA.Mailbox != "/mail/user/a.test" || evA.CN != 42 {
		t.Fatalf("node A first event = %+v", evA)
	}
	select {
	case dup := <-eventsA:
		t.Fatalf("node A echoed its own bus event back: %+v", dup)
	case <-time.After(150 * time.Millisecond):
	}
}

func assertInvalidEventRejected(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	if err := dir.InsertNotifyEvent(directory.NotifyEventRow{}); err == nil {
		t.Fatal("expected empty notify event to fail")
	}
}

func startBusForTest(t *testing.T, srv *Server) {
	t.Helper()
	comp := srv.BusComponent()
	errCh := make(chan error, 1)
	go func() {
		errCh <- comp.Start()
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := comp.Shutdown(ctx); err != nil {
			t.Errorf("shutdown bus: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Errorf("bus start err: %v", err)
		}
	})
}

func openSSEConsumer(t *testing.T, baseURL, secret string) (<-chan Event, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect SSE: err=%v status=%v", err, resp)
	}
	out := make(chan Event, 16)
	go scanSSELines(resp, out)
	stop := func() {
		cancel()
		if cErr := resp.Body.Close(); cErr != nil {
			return
		}
	}
	return out, stop
}

func scanSSELines(resp *http.Response, out chan<- Event) {
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()
		payload, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(payload), &ev) == nil {
			out <- ev
		}
	}
}

func publishEventHTTP(t *testing.T, baseURL, secret string, ev Event) {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/publish", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		t.Fatal(cErr)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("publish status = %d, want 204", resp.StatusCode)
	}
}

func waitForSSEEvent(t *testing.T, ch <-chan Event, d time.Duration) Event {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(d):
		t.Fatalf("timed out waiting for SSE event after %v", d)
		return Event{}
	}
}
