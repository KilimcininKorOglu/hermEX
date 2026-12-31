package main

import (
	"testing"
)

func TestParseReloadCLIFlags(t *testing.T) {
	node, noBump, reason := parseReloadCLIFlags([]string{"--local", "--no-bump", "--reason=ops"}, 2)
	if node == nil || *node != 2 || !noBump || reason != "ops" {
		t.Fatalf("unexpected parsed flags: node=%v noBump=%v reason=%q", node, noBump, reason)
	}
	node, noBump, reason = parseReloadCLIFlags([]string{"--node=1"}, 0)
	if node == nil || *node != 1 || noBump || reason != "cli" {
		t.Fatalf("unexpected --node flags: node=%v noBump=%v reason=%q", node, noBump, reason)
	}
}
