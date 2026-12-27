package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
)

type deviceInventoryCLIOpts struct {
	filter admin.DeviceInventoryFilter
	format string
	output string
}

func parseDeviceInventoryFlags(args []string) (deviceInventoryCLIOpts, error) {
	fs := flag.NewFlagSet("device-inventory", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts deviceInventoryCLIOpts
	fs.StringVar(&opts.filter.Domain, "domain", "", "filter by exact domain name")
	fs.StringVar(&opts.filter.User, "user", "", "filter by user email substring")
	fs.StringVar(&opts.filter.Compliance, "compliance", "", "filter by compliance status")
	fs.StringVar(&opts.filter.OS, "os", "", "filter by OS substring")
	fs.StringVar(&opts.format, "format", "table", "output format: table, json, or csv")
	fs.StringVar(&opts.output, "output", "", "optional output file path")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	opts.format = strings.ToLower(strings.TrimSpace(opts.format))
	switch opts.format {
	case "table", "json", "csv":
		return opts, nil
	default:
		return opts, fmt.Errorf("format must be table, json, or csv (got %q)", opts.format)
	}
}

func buildDeviceInventoryPayload(format string, rows []admin.DeviceInventoryRow) ([]byte, error) {
	switch format {
	case "csv":
		return admin.RenderDeviceInventoryCSV(rows)
	case "json":
		raw, err := json.MarshalIndent(map[string]any{"devices": rows, "total": len(rows)}, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	default:
		return []byte(renderDeviceInventoryTable(rows)), nil
	}
}

func renderDeviceInventoryTable(rows []admin.DeviceInventoryRow) string {
	if len(rows) == 0 {
		return "no devices found\n"
	}
	lines := make([]string, 0, len(rows)+1)
	lines = append(lines, fmt.Sprintf("%-26s %-18s %-14s %-16s %-6s %-20s %s",
		"USER", "DEVICE-ID", "TYPE", "OS", "EAS", "LAST-SYNC", "COMPLIANCE"))
	for _, r := range rows {
		last := "-"
		if r.LastSync > 0 {
			last = time.Unix(r.LastSync, 0).UTC().Format(time.RFC3339)
		}
		osVal := r.OS
		if osVal == "" {
			osVal = "-"
		}
		lines = append(lines, fmt.Sprintf("%-26s %-18s %-14s %-16s %-6s %-20s %s",
			r.User, r.DeviceID, r.DeviceType, osVal, r.ASVersion, last, r.PolicyCompliance))
	}
	return strings.Join(lines, "\n") + "\n"
}

func runDeviceInventory(c *cmdContext) {
	opts, err := parseDeviceInventoryFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: device-inventory: %v", err)
	}
	rows, err := admin.BuildDeviceInventory(c.dir, c.mailboxStore(), true, nil, opts.filter)
	if err != nil {
		log.Fatalf("hermex-admin: device-inventory: %v", err)
	}
	data, err := buildDeviceInventoryPayload(opts.format, rows)
	if err != nil {
		log.Fatalf("hermex-admin: device-inventory: %v", err)
	}
	if opts.output != "" {
		if wErr := atomicfile.WriteFile(filepath.Clean(opts.output), data, 0o600); wErr != nil {
			log.Fatalf("hermex-admin: device-inventory: write %s: %v", opts.output, wErr)
		}
		outf("exported %d devices (%s) to %s\n", len(rows), opts.format, opts.output)
	} else {
		outln(strings.TrimSuffix(string(data), "\n"))
	}
	if opts.format == "csv" || opts.format == "json" {
		recordCLIEvent(c.dir, "audit", "devices.inventory.export", opts.format, map[string]any{"format": opts.format, "count": len(rows)})
	}
}
