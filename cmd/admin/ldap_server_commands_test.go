package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestListLDAPServerBindsEmptyJSON(t *testing.T) {
	env := newCLITestEnv(t)
	var out, errOut bytes.Buffer
	useStreams(t, &reportWriter{w: &out}, &reportWriter{w: &errOut})
	runListLDAPServerBinds(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"list-ldap-server-binds"}})
	if err := outputErr(); err != nil {
		t.Fatalf("outputErr: %v", err)
	}
	got := strings.TrimSpace(out.String())
	if !strings.Contains(got, `"binds": []`) {
		t.Fatalf("list-ldap-server-binds stdout = %q, want empty binds array []", got)
	}
}

func TestApplyLDAPServerSettingFlag(t *testing.T) {
	cfg := directory.DefaultLDAPServerSettings()
	if err := applyLDAPServerSettingFlag(&cfg, "--enabled=on"); err != nil || !cfg.Enabled {
		t.Fatalf("--enabled=on = (%t, %v)", cfg.Enabled, err)
	}
	if err := applyLDAPServerSettingFlag(&cfg, "--max-results=200"); err != nil || cfg.MaxResults != 200 {
		t.Fatalf("--max-results=200 = (%d, %v)", cfg.MaxResults, err)
	}
	if err := applyLDAPServerSettingFlag(&cfg, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := applyLDAPServerSettingFlag(&cfg, "--max-results=bad"); err == nil || cfg.MaxResults != 200 {
		t.Fatalf("invalid int mutated config: (%d, %v)", cfg.MaxResults, err)
	}
}
