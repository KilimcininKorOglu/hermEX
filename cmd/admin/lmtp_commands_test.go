package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestShowAndSetLMTPSettingsCLI(t *testing.T) {
	env := newCLITestEnv(t)
	var out, errOut bytes.Buffer
	useStreams(t, &reportWriter{w: &out}, &reportWriter{w: &errOut})
	runShowLMTPSettings(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"show-lmtp-settings"}})
	if err := outputErr(); err != nil {
		t.Fatalf("outputErr: %v", err)
	}
	if !strings.Contains(out.String(), `"allowed_cidrs": []`) {
		t.Fatalf("show-lmtp-settings empty output = %q, want []", out.String())
	}

	out.Reset()
	runSetLMTPSettings(&cmdContext{
		dir:  env.dir,
		cfg:  env.cfg,
		args: []string{"set-lmtp-settings", "--enabled=on", "--auth-required=off", "--require-tls=on", "--allowed-cidrs=127.0.0.1/32,10.0.0.0/8"},
	})
	if err := outputErr(); err != nil {
		t.Fatalf("outputErr after set: %v", err)
	}
	got, found, err := env.dir.GetLMTPSettings()
	if err != nil || !found || !got.Enabled || got.AuthRequired || !got.RequireTLS || len(got.AllowedCIDRs) != 2 {
		t.Fatalf("saved lmtp settings = (%+v, %t, %v)", got, found, err)
	}
}

func TestApplyLMTPSettingFlagValidation(t *testing.T) {
	cfg := directory.DefaultLMTPSettings()
	if err := applyLMTPSettingFlag(&cfg, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := applyLMTPSettingFlag(&cfg, "--enabled=maybe"); err == nil {
		t.Fatal("expected error for invalid bool")
	}
	if err := applyLMTPSettingFlag(&cfg, "--allowed-cidrs=127.0.0.1/32"); err != nil || len(cfg.AllowedCIDRs) != 1 {
		t.Fatalf("allowed-cidrs flag failed: (%+v, %v)", cfg.AllowedCIDRs, err)
	}
}
