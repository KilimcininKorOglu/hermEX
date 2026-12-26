package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestListSMTPConnectorsEmptyJSON(t *testing.T) {
	env := newCLITestEnv(t)
	var out, errOut bytes.Buffer
	useStreams(t, &reportWriter{w: &out}, &reportWriter{w: &errOut})
	runListSMTPConnectorsCLI(&cmdContext{dir: env.dir, cfg: env.cfg, args: []string{"list-smtp-connectors"}})
	if err := outputErr(); err != nil {
		t.Fatalf("outputErr: %v", err)
	}
	if !strings.Contains(out.String(), `"connectors": []`) {
		t.Fatalf("stdout = %q, want empty connectors array", out.String())
	}
}

func TestApplySMTPConnectorFlag(t *testing.T) {
	in := directory.SMTPConnectorInput{RequireTLS: true}
	if err := applySMTPConnectorFlag(nil, &in, "--match-domains=partner.test,*.corp.test"); err != nil {
		t.Fatalf("--match-domains: %v", err)
	}
	if len(in.MatchDomains) != 2 {
		t.Fatalf("MatchDomains = %v, want 2 entries", in.MatchDomains)
	}
	if err := applySMTPConnectorFlag(nil, &in, "--unknown=1"); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if err := applySMTPConnectorFlag(nil, &in, "--priority=bad"); err == nil {
		t.Fatal("expected error for invalid integer")
	}
}
