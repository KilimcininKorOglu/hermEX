package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/admin"
)

func TestDeviceInventoryCLIRegisteredAndFormats(t *testing.T) {
	// Source: CLI 1:1 parity with Admin API/UI MDM device inventory export.
	cmd, ok := lookup("device-inventory")
	if !ok || cmd.name != "device-inventory" {
		t.Fatalf("lookup(device-inventory) failed")
	}
	assertDeviceInventoryCLIFlags(t)
	assertDeviceInventoryCLIPayloads(t)
}

func assertDeviceInventoryCLIFlags(t *testing.T) {
	t.Helper()
	opts, err := parseDeviceInventoryFlags([]string{"--domain=hermesdns.com", "--os=iOS", "--format=csv", "--output=out.csv"})
	if err != nil {
		t.Fatalf("parseDeviceInventoryFlags valid failed: %v", err)
	}
	if opts.filter.Domain != "hermesdns.com" || opts.filter.OS != "iOS" || opts.format != "csv" || opts.output != "out.csv" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if _, err := parseDeviceInventoryFlags([]string{"--format=xml"}); err == nil {
		t.Error("expected error for invalid format=xml")
	}
	if _, err := parseDeviceInventoryFlags([]string{"extra-arg"}); err == nil {
		t.Error("expected error for unexpected positional argument")
	}
}

func assertDeviceInventoryCLIPayloads(t *testing.T) {
	t.Helper()
	rows := []admin.DeviceInventoryRow{
		{
			User: "alice@hermesdns.com", Domain: "hermesdns.com", DeviceID: "dev1",
			DeviceType: "iPhone", FriendlyName: "=SUM(1,2)", OS: "iOS 18",
			ASVersion: "16.1", LastSync: 1700000000, WipeState: "ok",
			AckedPolicyKey: "99", ExpectedPolicyKey: "99", PolicyCompliance: "compliant",
		},
	}
	csvBytes, err := buildDeviceInventoryPayload("csv", rows)
	if err != nil {
		t.Fatalf("buildDeviceInventoryPayload csv: %v", err)
	}
	csvStr := string(csvBytes)
	if !strings.Contains(csvStr, "'=SUM(1,2)") || !strings.Contains(csvStr, "compliant") {
		t.Errorf("csv missing formula neutralization or compliance:\n%s", csvStr)
	}
	jsonBytes, err := buildDeviceInventoryPayload("json", []admin.DeviceInventoryRow{})
	if err != nil {
		t.Fatalf("buildDeviceInventoryPayload empty json: %v", err)
	}
	if !strings.Contains(string(jsonBytes), `"devices": []`) {
		t.Errorf("empty json must serialize []:\n%s", jsonBytes)
	}
	assertDeviceInventoryTableAndWrite(t, rows, csvBytes)
}

func assertDeviceInventoryTableAndWrite(t *testing.T, rows []admin.DeviceInventoryRow, csvBytes []byte) {
	t.Helper()
	tblBytes, err := buildDeviceInventoryPayload("table", rows)
	if err != nil {
		t.Fatalf("buildDeviceInventoryPayload table: %v", err)
	}
	if !strings.Contains(string(tblBytes), "alice@hermesdns.com") || !strings.Contains(string(tblBytes), "iOS 18") {
		t.Errorf("table missing row:\n%s", tblBytes)
	}
	outPath := filepath.Join(t.TempDir(), "inv.csv")
	if err := os.WriteFile(outPath, csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}
