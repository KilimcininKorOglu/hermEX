package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestMilterCommandsCLI(t *testing.T) {
	env := newCLITestEnv(t)
	var out, errOut bytes.Buffer
	useStreams(t, &reportWriter{w: &out}, &reportWriter{w: &errOut})
	assertMilterSettingsCLI(t, env, &out)
	assertMilterFiltersCLI(t, env, &out)
}

func assertMilterSettingsCLI(t *testing.T, env *cliTestEnv, out *bytes.Buffer) {
	t.Helper()
	out.Reset()
	runShowMilterSettings(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"show-milter-settings"}})
	mustNoCLIOutErr(t, "show-milter-settings")
	if !strings.Contains(out.String(), `"allowed_cidrs": []`) {
		t.Fatalf("show-milter-settings empty = %q", out.String())
	}
	out.Reset()
	runSetMilterSettings(&cmdContext{
		dir: env.dir, cfg: env.cfg,
		args: []string{"set-milter-settings", "--enabled=on", "--allowed-cidrs=127.0.0.1/32", "--run-dlp=off"},
	})
	mustNoCLIOutErr(t, "set-milter-settings")
	got, found, err := env.dir.GetMilterServerSettings()
	if err != nil || !found || !got.Enabled || got.RunDLP || len(got.AllowedCIDRs) != 1 {
		t.Fatalf("saved milter settings = (%+v, %t, %v)", got, found, err)
	}
}

func assertMilterFiltersCLI(t *testing.T, env *cliTestEnv, out *bytes.Buffer) {
	t.Helper()
	out.Reset()
	runListMilterFilters(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"list-milter-filters"}})
	mustNoCLIOutErr(t, "list-milter-filters")
	if !strings.Contains(out.String(), `"filters": []`) {
		t.Fatalf("list-milter-filters empty = %q", out.String())
	}
	out.Reset()
	runCreateMilterFilter(&cmdContext{
		dir: env.dir, cfg: env.cfg,
		args: []string{"create-milter-filter", "--name=rspamd", "--network=tcp", "--address=127.0.0.1:11332", "--actions=add_header,quarantine"},
	})
	mustNoCLIOutErr(t, "create-milter-filter")
	filters, err := env.dir.ListMilterFilters()
	if err != nil || len(filters) != 1 || filters[0].Name != "rspamd" || len(filters[0].AllowedActions) != 2 {
		t.Fatalf("created filters = (%+v, %v)", filters, err)
	}
}

func mustNoCLIOutErr(t *testing.T, label string) {
	t.Helper()
	if err := outputErr(); err != nil {
		t.Fatalf("%s outputErr: %v", label, err)
	}
}

func TestMilterCLIFlagValidation(t *testing.T) {
	cfg := directory.DefaultMilterServerSettings()
	if err := applyMilterSettingFlag(&cfg, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown setting flag")
	}
	if err := applyMilterSettingFlag(&cfg, "--enabled=nope"); err == nil {
		t.Fatal("expected error for invalid bool")
	}
	var in directory.MilterFilterInput
	if err := applyMilterFilterFlag(&in, "--priority=bad"); err == nil {
		t.Fatal("expected error for invalid priority")
	}
	if err := applyMilterFilterFlag(&in, "--actions=add_header,chg_body"); err != nil || len(in.AllowedActions) != 2 {
		t.Fatalf("actions parse failed: (%+v, %v)", in.AllowedActions, err)
	}
}
