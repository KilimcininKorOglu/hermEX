package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/holidays"
)

var holidayCommands = []command{
	{
		name:    "holiday-packs",
		args:    "<list|enable|disable|export|import|delete> [args]...",
		note:    "manage country public holiday packs (import takes --code= --name= --file= [--native-name=] [--timezone=] [--color=])",
		minArgs: 2, maxArgs: 0,
		run: runHolidayPacks,
	},
	{
		name:    "domain-holiday-packs",
		args:    "<domain-or-id> [--codes=TR,US]",
		note:    "show or replace default public holiday packs for a domain",
		minArgs: 2, maxArgs: 3,
		run: runDomainHolidayPacks,
	},
}

func init() {
	commands = append(commands, holidayCommands...)
}

func runHolidayPacks(c *cmdContext) {
	action := strings.ToLower(strings.TrimSpace(c.args[1]))
	switch action {
	case "list":
		runHolidayList(c)
	case "enable", "disable":
		runHolidayToggle(c, action == "enable")
	case "export":
		runHolidayExport(c)
	case "import":
		runHolidayImport(c)
	case "delete":
		runHolidayDelete(c)
	default:
		log.Fatalf("hermex-admin: holiday-packs: unknown subcommand %q", c.args[1])
	}
}

func runHolidayList(c *cmdContext) {
	packs, err := c.dir.ListHolidayPacks(false)
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs list: %v", err)
	}
	if packs == nil {
		packs = []holidays.Pack{}
	}
	printCalendarJSON("holiday-packs", packs)
}

func runHolidayToggle(c *cmdContext, enabled bool) {
	if len(c.args) != 3 {
		log.Fatalf("hermex-admin: holiday-packs %s requires <code>", c.args[1])
	}
	p, found, err := c.dir.UpdateHolidayPack(c.args[2], directory.HolidayPackUpdate{Enabled: &enabled})
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs %s: %v", c.args[1], err)
	}
	if !found {
		log.Fatalf("hermex-admin: holiday-packs: code %q not found", c.args[2])
	}
	printCalendarJSON("holiday-packs", p)
}

func runHolidayExport(c *cmdContext) {
	if len(c.args) != 3 {
		log.Fatalf("hermex-admin: holiday-packs export requires <code>")
	}
	p, found, err := c.dir.GetHolidayPack(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs export: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: holiday-packs: code %q not found", c.args[2])
	}
	evs, err := c.dir.ListHolidayPackEvents(p.Code, "", "")
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs export: %v", err)
	}
	if _, err := os.Stdout.Write(holidays.FormatICS(p, evs)); err != nil {
		log.Fatalf("hermex-admin: holiday-packs export write: %v", err)
	}
}

type holidayImportFlags struct {
	code, name, nativeName, tz, color, file string
}

func parseHolidayImportFlags(args []string) (holidayImportFlags, error) {
	var f holidayImportFlags
	for i := range args {
		arg := args[i]
		if !applyHolidayImportFlag(arg, &f) {
			return f, fmt.Errorf("unknown flag %q", arg)
		}
	}
	if f.code == "" || f.name == "" || f.file == "" {
		return f, fmt.Errorf("import requires --code=, --name=, and --file=")
	}
	return f, nil
}

func applyHolidayImportFlag(arg string, f *holidayImportFlags) bool {
	pairs := []struct {
		prefix string
		dst    *string
	}{
		{"--code=", &f.code},
		{"--name=", &f.name},
		{"--native-name=", &f.nativeName},
		{"--timezone=", &f.tz},
		{"--color=", &f.color},
		{"--file=", &f.file},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			*pairs[i].dst = strings.TrimSpace(v)
			return true
		}
	}
	return false
}

func runHolidayImport(c *cmdContext) {
	f, err := parseHolidayImportFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs import: %v", err)
	}
	raw, err := os.ReadFile(f.file)
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs import read: %v", err)
	}
	evs, err := holidays.ParseICS(f.code, raw)
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs import parse: %v", err)
	}
	saved, err := c.dir.ImportHolidayPack(holidays.Pack{
		Code:         f.code,
		Name:         f.name,
		NativeName:   f.nativeName,
		Timezone:     f.tz,
		DefaultColor: f.color,
	}, evs)
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs import save: %v", err)
	}
	printCalendarJSON("holiday-packs", saved)
}

func runHolidayDelete(c *cmdContext) {
	if len(c.args) != 3 {
		log.Fatalf("hermex-admin: holiday-packs delete requires <code>")
	}
	deleted, err := c.dir.DeleteHolidayPack(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: holiday-packs delete: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: holiday-packs: code %q not found", c.args[2])
	}
	outf("deleted holiday pack %s\n", strings.ToUpper(strings.TrimSpace(c.args[2])))
}

func resolveCLIDomainID(dir *directory.SQLDirectory, ref string) (int64, string, error) {
	trimmed := strings.TrimSpace(ref)
	domains, err := dir.ListDomains()
	if err != nil {
		return 0, "", err
	}
	numID, numErr := strconv.ParseInt(trimmed, 10, 64)
	for i := range domains {
		if numErr == nil && domains[i].ID == numID {
			return domains[i].ID, domains[i].Name, nil
		}
		if strings.EqualFold(domains[i].Name, trimmed) {
			return domains[i].ID, domains[i].Name, nil
		}
	}
	return 0, "", fmt.Errorf("domain %q not found", ref)
}

func runDomainHolidayPacks(c *cmdContext) {
	domID, domName, err := resolveCLIDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: domain-holiday-packs: %v", err)
	}
	if len(c.args) == 3 {
		raw, ok := strings.CutPrefix(c.args[2], "--codes=")
		if !ok {
			log.Fatalf("hermex-admin: domain-holiday-packs: expected --codes=CODE1,CODE2")
		}
		items := parseDomainHolidayCodes(raw)
		if err := c.dir.SetDomainHolidayPacks(domID, items); err != nil {
			log.Fatalf("hermex-admin: domain-holiday-packs set: %v", err)
		}
	}
	items, err := c.dir.ListDomainHolidayPacks(domID)
	if err != nil {
		log.Fatalf("hermex-admin: domain-holiday-packs: %v", err)
	}
	if items == nil {
		items = []directory.DomainHolidayPack{}
	}
	printCalendarJSON("domain-holiday-packs", map[string]any{
		"domain_id": domID,
		"domain":    domName,
		"packs":     items,
	})
}

func parseDomainHolidayCodes(raw string) []directory.DomainHolidayPack {
	out := make([]directory.DomainHolidayPack, 0)
	for _, part := range strings.Split(raw, ",") {
		if code := strings.TrimSpace(part); code != "" {
			out = append(out, directory.DomainHolidayPack{PackCode: code})
		}
	}
	return out
}
