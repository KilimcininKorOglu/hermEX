package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

func TestStatusCommandsRegistered(t *testing.T) {
	expected := []string{
		"status", "tail-logs", "list-mail-reports",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestFormatUptime(t *testing.T) {
	cases := []struct {
		sec  int64
		want string
	}{
		{45, "45s"},
		{125, "2m 5s"},
		{3665, "1h 1m"},
	}
	for idx := range cases {
		c := cases[idx]
		if got := formatUptime(c.sec); got != c.want {
			t.Errorf("formatUptime(%d) = %q, want %q", c.sec, got, c.want)
		}
	}
}

func TestParseTailLogsFlags(t *testing.T) {
	subsystem := ""
	event := ""
	limit := int64(50)
	flags := []string{"--subsystem=smtp", "--event=auth.fail", "--limit=100"}
	if err := parseTailLogsFlags(flags, &subsystem, &event, &limit); err != nil {
		t.Fatalf("parseTailLogsFlags failed: %v", err)
	}
	if subsystem != "smtp" || event != "auth.fail" || limit != 100 {
		t.Errorf("parseTailLogsFlags failed: sub=%q, event=%q, limit=%d", subsystem, event, limit)
	}
	for _, bad := range []string{"--unknown=1", "--limit=0", "--limit=abc"} {
		if err := parseTailLogsFlags([]string{bad}, &subsystem, &event, &limit); err == nil {
			t.Errorf("parseTailLogsFlags(%q) should fail", bad)
		}
	}
}

func TestParseMailReportsFlags(t *testing.T) {
	kind := "dmarc"
	domain := ""
	limit := 50
	summary := false
	flags := []string{"--kind=tlsrpt", "--domain=example.com", "--limit=25", "--summary"}
	if err := parseMailReportsFlags(flags, &kind, &domain, &limit, &summary); err != nil {
		t.Fatalf("parseMailReportsFlags failed: %v", err)
	}
	if kind != "tlsrpt" || domain != "example.com" || limit != 25 || !summary {
		t.Errorf("parseMailReportsFlags failed: kind=%q, domain=%q, limit=%d, summary=%t", kind, domain, limit, summary)
	}
	for _, bad := range []string{"--bogus=1", "--limit=-5"} {
		if err := parseMailReportsFlags([]string{bad}, &kind, &domain, &limit, &summary); err == nil {
			t.Errorf("parseMailReportsFlags(%q) should fail", bad)
		}
	}
}

func TestTargetsFromHealthAddrs(t *testing.T) {
	got := targetsFromHealthAddrs(map[string]string{
		"mta":     ":8701",
		"gateway": "127.0.0.1:8710",
		"empty":   "",
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 sorted targets, got %+v", got)
	}
	if got[0].Name != "gateway" || got[0].URL != "http://127.0.0.1:8710/healthz" {
		t.Fatalf("unexpected first target: %+v", got[0])
	}
	if got[1].Name != "mta" || got[1].URL != "http://127.0.0.1:8701/healthz" {
		t.Fatalf("unexpected second target: %+v", got[1])
	}
}

func TestReportStatusTableCountsFailures(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n, err := w.Write([]byte(`{"version":"0.4.5","uptime_seconds":90,"ok":true,"checks":{"db":"ok"}}`))
		if err != nil || n == 0 {
			t.Errorf("write response n=%d: %v", n, err)
		}
	}))
	defer upSrv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		n, err := w.Write([]byte(`{"version":"0.4.5","uptime_seconds":10,"ok":false,"checks":{"db":"down"}}`))
		if err != nil || n == 0 {
			t.Errorf("write response n=%d: %v", n, err)
		}
	}))
	defer badSrv.Close()

	failed := reportStatusTable(upSrv.Client(), []directory.HealthTarget{
		{Name: "up", URL: upSrv.URL},
		{Name: "degraded", URL: badSrv.URL},
	})
	if failed != 1 {
		t.Fatalf("reportStatusTable failed count = %d, want 1", failed)
	}
}
