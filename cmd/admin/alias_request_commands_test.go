package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestApplyAliasRequestSettingFlag(t *testing.T) {
	cfg := directory.DefaultAliasRequestSettings()
	if err := applyAliasRequestSettingFlag(&cfg, "--enabled=on"); err != nil || !cfg.Enabled {
		t.Fatalf("--enabled=on = (%t, %v)", cfg.Enabled, err)
	}
	if err := applyAliasRequestSettingFlag(&cfg, "--max-pending=10"); err != nil || cfg.MaxPendingPerUser != 10 {
		t.Fatalf("--max-pending=10 = (%d, %v)", cfg.MaxPendingPerUser, err)
	}
	if err := applyAliasRequestSettingFlag(&cfg, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := applyAliasRequestSettingFlag(&cfg, "--max-temporary-days=bad"); err == nil || cfg.MaxTemporaryDays != directory.DefaultAliasReqMaxDays {
		t.Fatalf("invalid int mutated config: (%d, %v)", cfg.MaxTemporaryDays, err)
	}
}

func TestShowAliasRequestSettingsDefaults(t *testing.T) {
	env := newCLITestEnv(t)
	var out, errOut bytes.Buffer
	useStreams(t, &reportWriter{w: &out}, &reportWriter{w: &errOut})
	runShowAliasRequestSettingsCLI(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"show-alias-request-settings"}})
	if err := outputErr(); err != nil {
		t.Fatalf("outputErr: %v", err)
	}
	if !strings.Contains(out.String(), `"enabled": false`) {
		t.Fatalf("stdout = %q, want fail-closed default", out.String())
	}
}
