package main

import (
	"testing"
	"time"
)

func TestParseAdminBenchArgs(t *testing.T) {
	t.Setenv("ADMIN_BENCH_PW", "secret123")
	opt, err := parseAdminBenchArgs([]string{
		"--profile=custom", "--protocols=jmap,ews", "--workers=4", "--duration=10s", "--rps=50",
		"--http-url=http://127.0.0.1:8149", "--user=alice@example.test", "--password-env=ADMIN_BENCH_PW",
		"--save", "--format=json",
	})
	if err != nil {
		t.Fatalf("parseAdminBenchArgs: %v", err)
	}
	assertParsedBenchOpts(t, opt)
	assertParseBenchErr(t, "--format=xml")
	assertParseBenchErr(t, "--workers=abc")
}

func assertParsedBenchOpts(t *testing.T, opt adminBenchCLIOpts) {
	t.Helper()
	if opt.cfg.Profile != "custom" || opt.cfg.Workers != 4 || opt.cfg.Duration != 10*time.Second || opt.cfg.RPS != 50 {
		t.Fatalf("unexpected parsed config: %+v", opt.cfg)
	}
	if opt.cfg.Password != "secret123" || !opt.save || opt.format != "json" {
		t.Fatalf("unexpected auth/output opts")
	}
}

func assertParseBenchErr(t *testing.T, flag string) {
	t.Helper()
	if _, err := parseAdminBenchArgs([]string{flag}); err == nil {
		t.Fatalf("expected error on %s", flag)
	}
}
