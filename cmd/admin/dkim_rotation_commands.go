package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimrotate"
)

var dkimRotationCommands = []command{
	{
		name:    "show-dkim-rotation-defaults",
		note:    "show global default scheduled DKIM rotation settings",
		minArgs: 0, maxArgs: 0,
		run: runShowDKIMRotationDefaults,
	},
	{
		name:    "set-dkim-rotation-defaults",
		args:    "[options]...",
		note:    "configure global DKIM rotation defaults (--enabled, --interval-days, --grace-days, --key-type=rsa|ed25519|dual, --selector-prefix, --auto-publish-dns, --revoke-mode, --check-interval-min)",
		minArgs: 1, maxArgs: 0,
		run: runSetDKIMRotationDefaults,
	},
	{
		name:    "show-dkim-rotation",
		args:    "<domain>",
		note:    "show effective and override DKIM rotation policy for a domain",
		minArgs: 2, maxArgs: 2,
		run: runShowDKIMRotation,
	},
	{
		name:    "set-dkim-rotation",
		args:    "<domain> [options]...",
		note:    "configure per-domain DKIM rotation policy or --reset to inherit global defaults",
		minArgs: 2, maxArgs: 0,
		run: runSetDKIMRotation,
	},
	{
		name:    "rotate-dkim",
		args:    "<domain> [--check-only]",
		note:    "stage a new DKIM selector immediately or check/promote pending DNS with --check-only",
		minArgs: 2, maxArgs: 3,
		run: runRotateDKIM,
	},
	{
		name:    "retire-dkim",
		args:    "<domain> <selector>",
		note:    "immediately retire a non-active DKIM selector and delete or revoke its DNS TXT",
		minArgs: 3, maxArgs: 3,
		run: runRetireDKIM,
	},
}

func init() {
	commands = append(commands, dkimRotationCommands...)
}

func writeDKIMCLIJSON(cmd string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	outln(string(raw))
}

func runShowDKIMRotationDefaults(c *cmdContext) {
	defs, found, err := c.dir.GetDKIMRotationDefaults()
	if err != nil {
		log.Fatalf("hermex-admin: show-dkim-rotation-defaults: %v", err)
	}
	writeDKIMCLIJSON("show-dkim-rotation-defaults", map[string]any{"configured": found, "defaults": defs})
}

func runSetDKIMRotationDefaults(c *cmdContext) {
	cur, _, err := c.dir.GetDKIMRotationDefaults()
	if err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation-defaults: %v", err)
	}
	if err := parseDKIMRotationDefaultsFlags(c.args[1:], &cur); err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation-defaults: %v", err)
	}
	if err := c.dir.SetDKIMRotationDefaults(cur); err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation-defaults: %v", err)
	}
	updated, _, gErr := c.dir.GetDKIMRotationDefaults()
	if gErr != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation-defaults: read back: %v", gErr)
	}
	writeDKIMCLIJSON("set-dkim-rotation-defaults", updated)
}

func parseDKIMRotationDefaultsFlags(args []string, dst *directory.DKIMRotationDefaults) error {
	for _, a := range args {
		if err := applyDKIMDefaultFlag(a, dst); err != nil {
			return err
		}
	}
	return nil
}

func applyDKIMDefaultFlag(arg string, dst *directory.DKIMRotationDefaults) error {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		return parseStrictBoolInto(strings.TrimPrefix(arg, "--enabled="), &dst.Enabled)
	case strings.HasPrefix(arg, "--auto-publish-dns="):
		return parseStrictBoolInto(strings.TrimPrefix(arg, "--auto-publish-dns="), &dst.AutoPublishDNS)
	case strings.HasPrefix(arg, "--interval-days="):
		return parseIntInto(strings.TrimPrefix(arg, "--interval-days="), &dst.IntervalDays)
	case strings.HasPrefix(arg, "--grace-days="):
		return parseIntInto(strings.TrimPrefix(arg, "--grace-days="), &dst.GracePeriodDays)
	case strings.HasPrefix(arg, "--check-interval-min="):
		return parseIntInto(strings.TrimPrefix(arg, "--check-interval-min="), &dst.DNSCheckIntervalMinutes)
	case strings.HasPrefix(arg, "--key-type="):
		dst.KeyType = strings.TrimSpace(strings.TrimPrefix(arg, "--key-type="))
		return nil
	case strings.HasPrefix(arg, "--selector-prefix="):
		dst.SelectorPrefix = strings.TrimSpace(strings.TrimPrefix(arg, "--selector-prefix="))
		return nil
	case strings.HasPrefix(arg, "--revoke-mode="):
		dst.RevokeMode = strings.TrimSpace(strings.TrimPrefix(arg, "--revoke-mode="))
		return nil
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
}

func runShowDKIMRotation(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: show-dkim-rotation: %v", err)
	}
	eff, err := c.dir.EffectiveDKIMRotationPolicy(domain)
	if err != nil {
		log.Fatalf("hermex-admin: show-dkim-rotation: %v", err)
	}
	ovr, hasOvr, oErr := c.dir.GetDKIMRotationPolicy(domain)
	if oErr != nil {
		log.Fatalf("hermex-admin: show-dkim-rotation: %v", oErr)
	}
	out := map[string]any{"effective": eff}
	if hasOvr {
		out["override"] = ovr
	}
	writeDKIMCLIJSON("show-dkim-rotation", out)
}

func runSetDKIMRotation(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation: %v", err)
	}
	cur, _, err := c.dir.GetDKIMRotationPolicy(domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation: %v", err)
	}
	cur.Domain = domain
	reset, err := parseDKIMRotationDomainFlags(c.args[2:], &cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation: %v", err)
	}
	if reset {
		if _, dErr := c.dir.DeleteDKIMRotationPolicy(domain); dErr != nil {
			log.Fatalf("hermex-admin: set-dkim-rotation: reset: %v", dErr)
		}
	} else if sErr := c.dir.SetDKIMRotationPolicy(cur); sErr != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation: %v", sErr)
	}
	eff, gErr := c.dir.EffectiveDKIMRotationPolicy(domain)
	if gErr != nil {
		log.Fatalf("hermex-admin: set-dkim-rotation: read back: %v", gErr)
	}
	writeDKIMCLIJSON("set-dkim-rotation", eff)
}

func parseDKIMRotationDomainFlags(args []string, dst *directory.DKIMRotationPolicy) (bool, error) {
	reset := false
	for _, a := range args {
		if a == "--reset" {
			reset = true
			continue
		}
		if err := applyDKIMDomainFlag(a, dst); err != nil {
			return false, err
		}
	}
	return reset, nil
}

func applyDKIMDomainFlag(arg string, dst *directory.DKIMRotationPolicy) error {
	if handled, err := applyDKIMDomainNumericFlag(arg, dst); handled || err != nil {
		return err
	}
	return applyDKIMDomainStringAndBoolFlag(arg, dst)
}

func applyDKIMDomainNumericFlag(arg string, dst *directory.DKIMRotationPolicy) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--interval-days="):
		return true, parseIntPtrInto(strings.TrimPrefix(arg, "--interval-days="), &dst.IntervalDays)
	case strings.HasPrefix(arg, "--grace-days="):
		return true, parseIntPtrInto(strings.TrimPrefix(arg, "--grace-days="), &dst.GracePeriodDays)
	case strings.HasPrefix(arg, "--dns-provider-id="):
		id, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(arg, "--dns-provider-id=")), 10, 64)
		if err != nil || id <= 0 {
			return true, fmt.Errorf("invalid --dns-provider-id %q", arg)
		}
		dst.DNSProviderID = &id
		return true, nil
	case arg == "--clear-dns-provider":
		dst.DNSProviderID = nil
		return true, nil
	default:
		return false, nil
	}
}

func applyDKIMDomainStringAndBoolFlag(arg string, dst *directory.DKIMRotationPolicy) error {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		return parseStrictBoolPtrInto(strings.TrimPrefix(arg, "--enabled="), &dst.Enabled)
	case strings.HasPrefix(arg, "--auto-publish-dns="):
		return parseStrictBoolPtrInto(strings.TrimPrefix(arg, "--auto-publish-dns="), &dst.AutoPublishDNS)
	case strings.HasPrefix(arg, "--key-type="):
		dst.KeyType = strings.TrimSpace(strings.TrimPrefix(arg, "--key-type="))
		return nil
	case strings.HasPrefix(arg, "--selector-prefix="):
		dst.SelectorPrefix = strings.TrimSpace(strings.TrimPrefix(arg, "--selector-prefix="))
		return nil
	case strings.HasPrefix(arg, "--revoke-mode="):
		dst.RevokeMode = strings.TrimSpace(strings.TrimPrefix(arg, "--revoke-mode="))
		return nil
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
}

func runRotateDKIM(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: rotate-dkim: %v", err)
	}
	checkOnly := false
	if len(c.args) == 3 {
		if c.args[2] != "--check-only" {
			log.Fatalf("hermex-admin: rotate-dkim: unknown flag %q", c.args[2])
		}
		checkOnly = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := (&dkimrotate.Engine{Dir: c.dir}).ReconcileDomain(ctx, domain, !checkOnly)
	if err != nil {
		log.Fatalf("hermex-admin: rotate-dkim: %v", err)
	}
	writeDKIMCLIJSON("rotate-dkim", out)
}

func runRetireDKIM(c *cmdContext) {
	domain, selector := strings.ToLower(strings.TrimSpace(c.args[1])), strings.TrimSpace(c.args[2])
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: retire-dkim: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := (&dkimrotate.Engine{Dir: c.dir}).RetireSelectorNow(ctx, domain, selector); err != nil {
		log.Fatalf("hermex-admin: retire-dkim: %v", err)
	}
	outf("DKIM selector %s retired for %s\n", selector, domain)
}

func parseStrictBoolInto(raw string, dst *bool) error {
	b, err := parseStrictBool(raw)
	if err != nil {
		return err
	}
	*dst = b
	return nil
}

func parseStrictBoolPtrInto(raw string, dst **bool) error {
	b, err := parseStrictBool(raw)
	if err != nil {
		return err
	}
	*dst = &b
	return nil
}

func parseIntInto(raw string, dst *int) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid integer %q", raw)
	}
	*dst = v
	return nil
}

func parseIntPtrInto(raw string, dst **int) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid integer %q", raw)
	}
	*dst = &v
	return nil
}
