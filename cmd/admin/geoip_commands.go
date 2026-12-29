package main

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/geoip"
)

var geoipUpdateCommands = []command{
	{name: "show-geoip-update", note: "show automatic GeoIP MMDB update settings and per-pod statuses", minArgs: 0, maxArgs: 0, run: runShowGeoIPUpdate},
	{
		name:    "set-geoip-update",
		args:    "[--enabled=true|false] [--source=maxmind|custom_url] [--edition=ID] [--account-id=ID] [--license-key=KEY] [--clear-license-key] [--custom-url=URL] [--checksum-url=URL] [--expected-sha256=HEX] [--allow-internal=true|false] [--interval-hours=N]",
		note:    "configure automatic GeoIP MMDB downloads with mandatory SHA-256 verification",
		minArgs: 1, maxArgs: 12, run: runSetGeoIPUpdate,
	},
	{name: "update-geoip-now", note: "download, SHA-256 verify, and atomically reload the local GeoIP MMDB database", minArgs: 0, maxArgs: 0, run: runUpdateGeoIPNow},
}

func init() {
	commands = append(commands, geoipUpdateCommands...)
}

func runShowGeoIPUpdate(c *cmdContext) {
	cfg, found, err := c.dir.GetGeoIPUpdateSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-geoip-update: %v", err)
	}
	if !found {
		cfg = directory.DefaultGeoIPUpdateSettings()
	}
	statuses, sErr := c.dir.ListGeoIPUpdateStatuses()
	if sErr != nil {
		log.Fatalf("hermex-admin: show-geoip-update statuses: %v", sErr)
	}
	printJSONCLI("show-geoip-update", map[string]any{"settings": cfg, "pod_statuses": statuses})
}

func runSetGeoIPUpdate(c *cmdContext) {
	cfg, found, err := c.dir.GetGeoIPUpdateSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-geoip-update: %v", err)
	}
	if !found {
		cfg = directory.DefaultGeoIPUpdateSettings()
	}
	if err := applyGeoIPUpdateFlags(&cfg, c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: set-geoip-update: %v", err)
	}
	if err := c.dir.SetGeoIPUpdateSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-geoip-update: %v", err)
	}
	cfg.HasLicenseKey = cfg.LicenseKey != ""
	printJSONCLI("set-geoip-update", cfg)
}

func applyGeoIPUpdateFlags(cfg *directory.GeoIPUpdateSettings, args []string) error {
	for i := range args {
		if err := applyOneGeoIPFlag(cfg, args[i]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneGeoIPFlag(cfg *directory.GeoIPUpdateSettings, arg string) error {
	if arg == "--clear-license-key" {
		cfg.LicenseKey = ""
		return nil
	}
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("unknown option %q", arg)
	}
	val = strings.TrimSpace(val)
	if handled, err := applyGeoIPStringFlag(cfg, key, val); handled {
		return err
	}
	return applyGeoIPBoolOrIntFlag(cfg, key, val)
}

func applyGeoIPStringFlag(cfg *directory.GeoIPUpdateSettings, key, val string) (bool, error) {
	switch key {
	case "--source":
		cfg.SourceMode = val
	case "--edition":
		cfg.EditionID = val
	case "--account-id":
		cfg.AccountID = val
	case "--license-key":
		cfg.LicenseKey = val
	case "--custom-url":
		cfg.CustomURL = val
	case "--checksum-url":
		cfg.ChecksumURL = val
	case "--expected-sha256":
		cfg.ExpectedSHA256 = val
	default:
		return false, nil
	}
	return true, nil
}

func applyGeoIPBoolOrIntFlag(cfg *directory.GeoIPUpdateSettings, key, val string) error {
	switch key {
	case "--enabled":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q", key, val)
		}
		cfg.Enabled = b
	case "--allow-internal":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %q", key, val)
		}
		cfg.AllowInternalURL = b
	case "--interval-hours":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %q", key, val)
		}
		cfg.IntervalHours = n
	default:
		return fmt.Errorf("unknown option %q", key)
	}
	return nil
}

func runUpdateGeoIPNow(c *cmdContext) {
	cfg, found, err := c.dir.GetGeoIPUpdateSettings()
	if err != nil {
		log.Fatalf("hermex-admin: update-geoip-now: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-geoip-now: geoip update settings not configured")
	}
	secCfg, sFound, sErr := c.dir.GetSecurityCenterSettings()
	if sErr != nil || !sFound {
		secCfg = directory.DefaultSecurityCenterSettings()
	}
	target := resolveCLIGeoIPTarget(c.cfg.DataDir, secCfg, cfg)
	now := time.Now().UTC()
	res, uErr := geoip.Update(context.Background(), geoip.UpdateConfig{
		SourceMode: cfg.SourceMode, EditionID: cfg.EditionID, AccountID: cfg.AccountID,
		LicenseKey: cfg.LicenseKey, CustomURL: cfg.CustomURL, ChecksumURL: cfg.ChecksumURL,
		ExpectedSHA256: cfg.ExpectedSHA256, AllowInternalURL: cfg.AllowInternalURL, TargetPath: target,
	})
	saveCLIGeoIPResult(c, secCfg, target, now, res, uErr)
	printJSONCLI("update-geoip-now", res)
}

func resolveCLIGeoIPTarget(dataDir string, secCfg directory.SecurityCenterSettings, cfg directory.GeoIPUpdateSettings) string {
	if p := strings.TrimSpace(secCfg.GeoIPMMDBPath); p != "" {
		return p
	}
	return geoip.DefaultTargetPath(dataDir, cfg.SourceMode, cfg.EditionID)
}

func saveCLIGeoIPResult(c *cmdContext, secCfg directory.SecurityCenterSettings, target string, now time.Time, res geoip.UpdateResult, uErr error) {
	st := directory.GeoIPUpdateStatus{NodeID: c.cfg.NodeIDValue(), TargetPath: target, LastAttemptAt: now.Unix()}
	if uErr != nil {
		st.LastError = uErr.Error()
		if err := c.dir.UpsertGeoIPUpdateStatus(st); err != nil {
			log.Printf("hermex-admin: save geoip status: %v", err)
		}
		log.Fatalf("hermex-admin: update-geoip-now: %v", uErr)
	}
	st.LastSuccessAt, st.LastSHA256, st.LastSizeBytes = res.UpdatedAt, res.SHA256, res.SizeBytes
	if err := c.dir.UpsertGeoIPUpdateStatus(st); err != nil {
		log.Fatalf("hermex-admin: update-geoip-now status: %v", err)
	}
	if strings.TrimSpace(secCfg.GeoIPMMDBPath) == "" {
		secCfg.GeoIPMMDBPath = res.TargetPath
		if err := c.dir.SetSecurityCenterSettings(secCfg); err != nil {
			log.Fatalf("hermex-admin: update-geoip-now persist path: %v", err)
		}
	}
}
