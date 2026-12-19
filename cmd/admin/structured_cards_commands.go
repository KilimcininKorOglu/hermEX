package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var structuredCardCommands = []command{
	{
		name:    "structured-card-settings",
		args:    "[options]...",
		note:    "get or set Webmail schema.org structured card settings (--enabled=on|off --allow-jsonld=on|off --allow-microdata=on|off --require-auth-pass=on|off --allow-external-actions=on|off --max-cards=N --max-html-kb=N)",
		minArgs: 1, maxArgs: 0,
		run: runStructuredCardSettings,
	},
}

func init() {
	commands = append(commands, structuredCardCommands...)
}

func loadStructuredCardSettingsCLI(dir *directory.SQLDirectory) (directory.StructuredCardSettings, error) {
	cur, found, err := dir.GetStructuredCardSettings()
	if err != nil {
		return directory.StructuredCardSettings{}, err
	}
	if !found {
		return directory.DefaultStructuredCardSettings(), nil
	}
	return cur, nil
}

func applyStructuredCardFlags(args []string, cur directory.StructuredCardSettings) (directory.StructuredCardSettings, error) {
	for i := range args {
		if err := applyOneStructuredCardFlag(args[i], &cur); err != nil {
			return directory.StructuredCardSettings{}, err
		}
	}
	if err := directory.ValidateStructuredCardSettings(cur); err != nil {
		return directory.StructuredCardSettings{}, err
	}
	return cur, nil
}

func applyOneStructuredCardFlag(arg string, dst *directory.StructuredCardSettings) error {
	if handled, err := applyStructuredCardBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyStructuredCardIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyStructuredCardBoolFlag(arg string, dst *directory.StructuredCardSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-jsonld=", &dst.AllowJSONLD},
		{"--allow-microdata=", &dst.AllowMicrodata},
		{"--require-auth-pass=", &dst.RequireAuthPass},
		{"--allow-external-actions=", &dst.AllowExternalActions},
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

func applyStructuredCardIntFlag(arg string, dst *directory.StructuredCardSettings) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--max-cards="); ok {
		n, err := strconv.Atoi(val)
		if err != nil {
			return true, fmt.Errorf("invalid --max-cards value %q", val)
		}
		dst.MaxCardsPerMessage = n
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--max-html-kb="); ok {
		kb, err := strconv.Atoi(val)
		if err != nil || kb < 32 || kb > 2048 {
			return true, fmt.Errorf("invalid --max-html-kb value %q", val)
		}
		dst.MaxHTMLBytes = kb << 10
		return true, nil
	}
	return false, nil
}

func runStructuredCardSettings(c *cmdContext) {
	cur, err := loadStructuredCardSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: structured-card-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyStructuredCardFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: structured-card-settings: %v", parseErr)
		}
		if setErr := c.dir.SetStructuredCardSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: structured-card-settings: %v", setErr)
		}
		cur, err = loadStructuredCardSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: structured-card-settings: %v", err)
		}
	}
	out, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: structured-card-settings: %v", mErr)
	}
	if _, pErr := fmt.Println(string(out)); pErr != nil {
		log.Fatalf("hermex-admin: structured-card-settings: %v", pErr)
	}
}
