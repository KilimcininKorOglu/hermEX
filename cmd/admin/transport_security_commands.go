package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/tlsech"
)

var transportSecurityCommands = []command{
	{name: "show-transport-security", note: "show HTTP/3, TLS ECH, CSP/NEL reporting settings and active HTTPS DNS record", minArgs: 0, maxArgs: 0, run: runShowTransportSecurity},
	{name: "set-transport-security", args: "<option> [options]...", note: "update HTTP/3, TLS ECH, and CSP/NEL reporting settings", minArgs: 2, maxArgs: 0, run: runSetTransportSecurity},
	{name: "list-ech-keys", note: "list stored RFC 9849 ECH keys (private keys omitted)", minArgs: 0, maxArgs: 0, run: runListECHKeys},
	{name: "rotate-ech-key", args: "[--public-name=]", note: "generate and activate a new RFC 9849 ECH keypair", minArgs: 1, maxArgs: 2, run: runRotateECHKey},
	{name: "delete-ech-key", args: "<id>", note: "delete a stored ECH key by numeric ID", minArgs: 2, maxArgs: 2, run: runDeleteECHKey},
	{name: "list-browser-reports", args: "[--kind=csp|nel] [--host=] [--limit=]", note: "list privacy-scrubbed CSP/NEL browser security reports", minArgs: 1, maxArgs: 4, run: runListBrowserReports},
	{name: "summarize-browser-reports", args: "[--hours=]", note: "summarize CSP/NEL browser report counts over the last N hours", minArgs: 1, maxArgs: 2, run: runSummarizeBrowserReports},
	{name: "prune-browser-reports", args: "[--days=]", note: "delete CSP/NEL browser reports older than N days", minArgs: 1, maxArgs: 2, run: runPruneBrowserReports},
}

func init() {
	commands = append(commands, transportSecurityCommands...)
}

func writeJSONOut(cmdName string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	outln(string(raw))
}

func runShowTransportSecurity(c *cmdContext) {
	st, _, err := c.dir.GetTransportSecuritySettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-transport-security: %v", err)
	}
	rec, hasRec := admin.ComputeServerHTTPSRecord(c.dir, c.cfg.Hostname)
	writeJSONOut("show-transport-security", map[string]any{
		"settings":     st,
		"https_record": rec,
		"has_record":   hasRec,
	})
}

func applyTransportSecurityFlags(args []string, s *directory.TransportSecuritySettings) error {
	for i := range args {
		if err := applyOneTransportFlag(args[i], s); err != nil {
			return err
		}
	}
	return nil
}

func applyOneTransportFlag(a string, s *directory.TransportSecuritySettings) error {
	key, val, ok := strings.Cut(a, "=")
	if !ok {
		return fmt.Errorf("expected --flag=value, got %q", a)
	}
	if handled, err := applyTransportBoolFlag(key, val, s); handled || err != nil {
		return err
	}
	return applyTransportValueFlag(key, val, s)
}

func applyTransportBoolFlag(key, val string, s *directory.TransportSecuritySettings) (bool, error) {
	var target *bool
	switch key {
	case "--http3":
		target = &s.HTTP3Enabled
	case "--ech":
		target = &s.ECHEnabled
	case "--csp-report":
		target = &s.CSPReportEnabled
	case "--nel":
		target = &s.NELEnabled
	default:
		return false, nil
	}
	b, err := parseOnOffFlag(val)
	if err != nil {
		return true, err
	}
	*target = *b
	return true, nil
}

func applyTransportValueFlag(key, val string, s *directory.TransportSecuritySettings) error {
	switch key {
	case "--ech-public-name":
		s.ECHPublicName = strings.TrimSpace(val)
	case "--nel-max-age":
		v, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return err
		}
		s.NELMaxAge = v
	case "--nel-success-fraction":
		v, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return err
		}
		s.NELSuccessFraction = v
	case "--nel-failure-fraction":
		v, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return err
		}
		s.NELFailureFraction = v
	case "--retention-days":
		v, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return err
		}
		s.ReportRetentionDays = v
	default:
		return fmt.Errorf("unknown option %q", key)
	}
	return nil
}

func runSetTransportSecurity(c *cmdContext) {
	cur, _, err := c.dir.GetTransportSecuritySettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-transport-security: %v", err)
	}
	if err := applyTransportSecurityFlags(c.args[1:], &cur); err != nil {
		log.Fatalf("hermex-admin: set-transport-security: %v", err)
	}
	if err := c.dir.SetTransportSecuritySettings(cur); err != nil {
		log.Fatalf("hermex-admin: set-transport-security: %v", err)
	}
	writeJSONOut("set-transport-security", cur)
}

func runListECHKeys(c *cmdContext) {
	keys, err := c.dir.ListECHKeys()
	if err != nil {
		log.Fatalf("hermex-admin: list-ech-keys: %v", err)
	}
	writeJSONOut("list-ech-keys", keys)
}

func runRotateECHKey(c *cmdContext) {
	pubName := c.cfg.Hostname
	for i := 1; i < len(c.args); i++ {
		if v, ok := strings.CutPrefix(c.args[i], "--public-name="); ok {
			pubName = strings.TrimSpace(v)
		} else {
			log.Fatalf("hermex-admin: rotate-ech-key: unknown option %q", c.args[i])
		}
	}
	n, err := rand.Int(rand.Reader, big.NewInt(255))
	if err != nil {
		log.Fatalf("hermex-admin: rotate-ech-key: %v", err)
	}
	gen, err := tlsech.GenerateKey(uint8(n.Int64())+1, pubName)
	if err != nil {
		log.Fatalf("hermex-admin: rotate-ech-key: %v", err)
	}
	id, err := c.dir.RotateECHKey(directory.ECHKey{
		ConfigID:      gen.ConfigID,
		PublicName:    gen.PublicName,
		KEMID:         gen.KEMID,
		ConfigListB64: gen.ConfigListB64,
		PrivateKeyB64: gen.PrivateKeyB64,
	})
	if err != nil {
		log.Fatalf("hermex-admin: rotate-ech-key: %v", err)
	}
	writeJSONOut("rotate-ech-key", map[string]any{
		"id":              id,
		"config_id":       gen.ConfigID,
		"public_name":     gen.PublicName,
		"config_list_b64": gen.ConfigListB64,
		"status":          "active",
	})
}

func runDeleteECHKey(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-ech-key: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteECHKey(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-ech-key: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-ech-key: key %d not found", id)
	}
	outf("ECH key %d deleted\n", id)
}

func parseBrowserReportFlags(args []string) (directory.BrowserSecurityReportFilter, error) {
	f := directory.BrowserSecurityReportFilter{Limit: 50}
	for i := range args {
		key, val, ok := strings.Cut(args[i], "=")
		if !ok {
			return f, fmt.Errorf("expected --flag=value, got %q", args[i])
		}
		switch key {
		case "--kind":
			f.Kind = strings.TrimSpace(val)
		case "--host":
			f.Host = strings.TrimSpace(val)
		case "--limit":
			v, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || v <= 0 || v > 500 {
				return f, fmt.Errorf("invalid --limit %q", val)
			}
			f.Limit = v
		default:
			return f, fmt.Errorf("unknown option %q", key)
		}
	}
	return f, nil
}

func runListBrowserReports(c *cmdContext) {
	f, err := parseBrowserReportFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-browser-reports: %v", err)
	}
	rows, err := c.dir.ListBrowserSecurityReports(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-browser-reports: %v", err)
	}
	writeJSONOut("list-browser-reports", rows)
}

func runSummarizeBrowserReports(c *cmdContext) {
	hours := 24
	for i := 1; i < len(c.args); i++ {
		v, ok := strings.CutPrefix(c.args[i], "--hours=")
		if !ok {
			log.Fatalf("hermex-admin: summarize-browser-reports: unknown option %q", c.args[i])
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || parsed <= 0 || parsed > 8760 {
			log.Fatalf("hermex-admin: summarize-browser-reports: invalid --hours %q", v)
		}
		hours = parsed
	}
	sum, err := c.dir.SummarizeBrowserSecurityReports(time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli())
	if err != nil {
		log.Fatalf("hermex-admin: summarize-browser-reports: %v", err)
	}
	writeJSONOut("summarize-browser-reports", sum)
}

func runPruneBrowserReports(c *cmdContext) {
	days := 30
	for i := 1; i < len(c.args); i++ {
		v, ok := strings.CutPrefix(c.args[i], "--days=")
		if !ok {
			log.Fatalf("hermex-admin: prune-browser-reports: unknown option %q", c.args[i])
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || parsed < 1 || parsed > 365 {
			log.Fatalf("hermex-admin: prune-browser-reports: invalid --days %q", v)
		}
		days = parsed
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
	deleted, err := c.dir.PruneBrowserSecurityReports(cutoff)
	if err != nil {
		log.Fatalf("hermex-admin: prune-browser-reports: %v", err)
	}
	writeJSONOut("prune-browser-reports", map[string]any{"deleted": deleted, "days": days})
}
