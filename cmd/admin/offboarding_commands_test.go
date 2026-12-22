package main

import (
	"testing"
)

func TestOffboardCLIFlags(t *testing.T) {
	// Source: CLI parity spec for offboard-user flags and hostile input rejection.
	assertOffboardCLIValid(t)
	assertOffboardCLIRejects(t)
}

func assertOffboardCLIValid(t *testing.T) {
	t.Helper()
	req, err := parseOffboardCLIArgs([]string{
		"alice@example.com",
		"--manager=mgr@example.com",
		"--dry-run",
		"--eas-action=wipe-account",
		"--convert-shared=false",
		"--oof-enabled=true",
		"--oof-internal=Left",
		"--forward-to=mgr@example.com",
		"--forward-type=redirect",
		"--enable-archive=true",
		"--archive-quota-mb=2048",
	})
	if err != nil {
		t.Fatalf("parseOffboardCLIArgs: %v", err)
	}
	if req.Email != "alice@example.com" || req.Manager != "mgr@example.com" || !req.DryRun {
		t.Fatalf("unexpected basic fields: %+v", req)
	}
	if req.ConvertShared == nil || *req.ConvertShared || !req.OOFEnabled || !req.EnableArchive || req.ArchiveQuotaMB != 2048 {
		t.Fatalf("unexpected toggle/archive fields: %+v", req)
	}
}

func assertOffboardCLIRejects(t *testing.T) {
	t.Helper()
	for _, bad := range [][]string{
		{"alice@example.com", "--bogus=1"},
		{"alice@example.com", "--archive-quota-mb=nope"},
		{"alice@example.com", "--hide-gal=maybe"},
	} {
		if _, err := parseOffboardCLIArgs(bad); err == nil {
			t.Fatalf("expected invalid flags %v rejected", bad)
		}
	}
}
