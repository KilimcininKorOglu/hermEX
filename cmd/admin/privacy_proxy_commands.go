package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var privacyProxyCommands = []command{
	{
		name:    "privacy-proxy-settings",
		args:    "[options]...",
		note:    "get or set Webmail privacy image proxy policy (--enabled=on|off --proxy-remote=on|off --block-trackers=on|off --block-1x1=on|off --strip-params=on|off --allow-internal-http=on|off --max-bytes=N --http-timeout=N --cache-ttl=N --block-domains=a,b --allow-domains=c,d)",
		minArgs: 1, maxArgs: 0,
		run: runPrivacyProxySettings,
	},
}

func init() {
	commands = append(commands, privacyProxyCommands...)
}

func loadPrivacyProxySettingsCLI(dir *directory.SQLDirectory) (directory.PrivacyProxySettings, error) {
	cur, found, err := dir.GetPrivacyProxySettings()
	if err != nil {
		return directory.PrivacyProxySettings{}, err
	}
	if !found {
		return directory.DefaultPrivacyProxySettings(), nil
	}
	return cur, nil
}

func applyPrivacyProxyFlags(args []string, cur directory.PrivacyProxySettings) (directory.PrivacyProxySettings, error) {
	for i := range args {
		if err := applyOnePrivacyProxyFlag(args[i], &cur); err != nil {
			return directory.PrivacyProxySettings{}, err
		}
	}
	if err := directory.ValidatePrivacyProxySettings(cur); err != nil {
		return directory.PrivacyProxySettings{}, err
	}
	return cur, nil
}

func applyOnePrivacyProxyFlag(arg string, dst *directory.PrivacyProxySettings) error {
	if handled, err := applyPrivacyBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyPrivacyIntFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled := applyPrivacyListFlag(arg, dst); handled {
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyPrivacyBoolFlag(arg string, dst *directory.PrivacyProxySettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--proxy-remote=", &dst.ProxyRemoteImages},
		{"--block-trackers=", &dst.BlockTrackers},
		{"--block-1x1=", &dst.Block1x1AtFetch},
		{"--strip-params=", &dst.StripTrackingParams},
		{"--allow-internal-http=", &dst.AllowInternalHTTP},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*flags[i].target = *b
			return true, nil
		}
	}
	return false, nil
}

func applyPrivacyIntFlag(arg string, dst *directory.PrivacyProxySettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-bytes=", &dst.MaxImageBytes},
		{"--http-timeout=", &dst.HTTPTimeoutSec},
		{"--cache-ttl=", &dst.CacheTTLSec},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid integer value %q", val)
			}
			*flags[i].target = n
			return true, nil
		}
	}
	return false, nil
}

func applyPrivacyListFlag(arg string, dst *directory.PrivacyProxySettings) bool {
	if val, ok := strings.CutPrefix(arg, "--block-domains="); ok {
		dst.CustomBlockDomains = splitCLIDomains(val)
		return true
	}
	if val, ok := strings.CutPrefix(arg, "--allow-domains="); ok {
		dst.CustomAllowDomains = splitCLIDomains(val)
		return true
	}
	return false
}

func splitCLIDomains(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if d := strings.TrimSpace(parts[i]); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func runPrivacyProxySettings(c *cmdContext) {
	cur, err := loadPrivacyProxySettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: privacy-proxy-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyPrivacyProxyFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: privacy-proxy-settings: %v", parseErr)
		}
		if setErr := c.dir.SetPrivacyProxySettings(next); setErr != nil {
			log.Fatalf("hermex-admin: privacy-proxy-settings: %v", setErr)
		}
		cur, err = loadPrivacyProxySettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: privacy-proxy-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: privacy-proxy-settings: %v", mErr)
	}
	outln(string(raw))
}
