package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSimulateMailFlowArgs(t *testing.T) {
	emlPath := filepath.Join(t.TempDir(), "sample.eml")
	if err := os.WriteFile(emlPath, []byte("From: a@b.test\r\nTo: c@d.test\r\nSubject: Hi\r\n\r\nBody\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := parseSimulateMailFlowArgs([]string{
		"--eml=" + emlPath, "--to=alice@flow.test,bob@flow.test", "--spf=fail", "--dmarc-policy=reject", "--json",
	})
	if err != nil {
		t.Fatalf("parseSimulateMailFlowArgs: %v", err)
	}
	if !opts.jsonOut || opts.request.SimulatedSPF != "fail" || opts.request.SimulatedPolicy != "reject" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if len(opts.request.Recipients) != 2 || opts.request.Raw == "" {
		t.Fatalf("expected 2 recipients and loaded eml: %+v", opts.request)
	}
	if _, err := parseSimulateMailFlowArgs([]string{"--bogus=1"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}
