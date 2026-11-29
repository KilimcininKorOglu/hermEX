package main

import (
	"testing"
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
	parseTailLogsFlags(flags, &subsystem, &event, &limit)
	if subsystem != "smtp" || event != "auth.fail" || limit != 100 {
		t.Errorf("parseTailLogsFlags failed: sub=%q, event=%q, limit=%d", subsystem, event, limit)
	}
}

func TestParseMailReportsFlags(t *testing.T) {
	kind := "dmarc"
	domain := ""
	limit := 50
	summary := false
	flags := []string{"--kind=tlsrpt", "--domain=example.com", "--limit=25", "--summary"}
	parseMailReportsFlags(flags, &kind, &domain, &limit, &summary)
	if kind != "tlsrpt" || domain != "example.com" || limit != 25 || !summary {
		t.Errorf("parseMailReportsFlags failed: kind=%q, domain=%q, limit=%d, summary=%t", kind, domain, limit, summary)
	}
}
