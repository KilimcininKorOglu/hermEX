package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/kql"
)

var ediscoveryCommands = []command{
	{
		name:    "ediscovery-cases",
		args:    "[list|create|close|reopen|delete] [args]...",
		note:    "manage eDiscovery cases (create <name> [num], close/reopen/delete <id>)",
		minArgs: 1, maxArgs: 0,
		run: runEDiscoveryCasesCLI,
	},
	{
		name:    "ediscovery-custodians",
		args:    "<list|add|remove> <case-id> [args]...",
		note:    "manage case custodians (add <case-id> <type> <target>, remove <case-id> <cid>)",
		minArgs: 3, maxArgs: 0,
		run: runEDiscoveryCustodiansCLI,
	},
	{
		name:    "ediscovery-holds",
		args:    "[list|create|delete] [args]...",
		note:    "manage query-based In-Place Holds",
		minArgs: 1, maxArgs: 0,
		run: runEDiscoveryHoldsCLI,
	},
	{
		name:    "ediscovery-validate-kql",
		args:    "<kql-query>",
		note:    "validate an MS-KQL query expression and print extracted keywords",
		minArgs: 2, maxArgs: 2,
		run: runEDiscoveryValidateKQLCLI,
	},
	{
		name:    "ediscovery-search",
		args:    "<run|list|show|cancel|delete> [args]...",
		note:    "run/list/inspect multi-mailbox KQL compliance searches",
		minArgs: 2, maxArgs: 0,
		run: runEDiscoverySearchCLI,
	},
	{
		name:    "ediscovery-export",
		args:    "<create|list|show|download|manifest|delete> [args]...",
		note:    "build, inspect, and download legal PST/ZIP packages with SHA-256 manifests",
		minArgs: 2, maxArgs: 0,
		run: runEDiscoveryExportCLI,
	},
	{
		name:    "ediscovery-settings",
		args:    "[show|set] [json-or-file]",
		note:    "show or update global eDiscovery limits",
		minArgs: 1, maxArgs: 3,
		run: runEDiscoverySettingsCLI,
	},
}

func init() {
	commands = append(commands, ediscoveryCommands...)
}

func runEDiscoveryCasesCLI(c *cmdContext) {
	sub := "list"
	if len(c.args) > 1 {
		sub = c.args[1]
	}
	switch sub {
	case "list":
		cases, err := c.dir.ListEDiscoveryCases()
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-cases list: %v", err)
		}
		printCLIJSON(cases)
	case "create":
		runEDiscoveryCaseCreateCLI(c)
	case "close", "reopen", "delete":
		runEDiscoveryCaseMutateCLI(c, sub)
	default:
		log.Fatalf("hermex-admin: ediscovery-cases: unknown action %q", sub)
	}
}

func runEDiscoveryCaseCreateCLI(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-cases create <name> [case-number]")
	}
	var num string
	if len(c.args) >= 4 {
		num = c.args[3]
	}
	id, err := c.dir.CreateEDiscoveryCase(directory.EDiscoveryCase{
		Name: c.args[2], CaseNumber: num, CreatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: ediscovery-cases create: %v", err)
	}
	outf("created case %d\n", id)
}

func runEDiscoveryCaseMutateCLI(c *cmdContext, sub string) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-cases %s <id>", sub)
	}
	id := parseCLIID(c.args[2], "ediscovery-cases")
	var ok bool
	var err error
	if sub == "delete" {
		ok, err = c.dir.DeleteEDiscoveryCase(id)
	} else {
		st := directory.EDiscoveryCaseClosed
		if sub == "reopen" {
			st = directory.EDiscoveryCaseActive
		}
		ok, err = c.dir.SetEDiscoveryCaseStatus(id, st, "cli")
	}
	if err != nil || !ok {
		log.Fatalf("hermex-admin: ediscovery-cases %s: ok=%v err=%v", sub, ok, err)
	}
	outf("%s case %d\n", sub, id)
}

func runEDiscoveryCustodiansCLI(c *cmdContext) {
	sub := c.args[1]
	caseID := parseCLIID(c.args[2], "ediscovery-custodians")
	switch sub {
	case "list":
		list, err := c.dir.ListEDiscoveryCustodians(caseID)
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-custodians list: %v", err)
		}
		printCLIJSON(list)
	case "add":
		if len(c.args) < 5 {
			log.Fatalf("hermex-admin: ediscovery-custodians add <case-id> <type> <target>")
		}
		id, err := c.dir.AddEDiscoveryCustodian(directory.EDiscoveryCustodian{
			CaseID: caseID, TargetType: c.args[3], TargetLabel: c.args[4], AddedBy: "cli",
		})
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-custodians add: %v", err)
		}
		outf("added custodian %d\n", id)
	case "remove":
		if len(c.args) < 4 {
			log.Fatalf("hermex-admin: ediscovery-custodians remove <case-id> <custodian-id>")
		}
		cid := parseCLIID(c.args[3], "ediscovery-custodians")
		ok, err := c.dir.RemoveEDiscoveryCustodian(caseID, cid)
		if err != nil || !ok {
			log.Fatalf("hermex-admin: ediscovery-custodians remove: ok=%v err=%v", ok, err)
		}
		outf("removed custodian %d\n", cid)
	default:
		log.Fatalf("hermex-admin: ediscovery-custodians: unknown action %q", sub)
	}
}

func runEDiscoveryHoldsCLI(c *cmdContext) {
	sub := "list"
	if len(c.args) > 1 {
		sub = c.args[1]
	}
	switch sub {
	case "list":
		list, err := c.dir.ListEDiscoveryHolds(0)
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-holds list: %v", err)
		}
		printCLIJSON(list)
	case "create":
		runEDiscoveryHoldCreateCLI(c)
	case "delete":
		runEDiscoveryHoldDeleteCLI(c)
	default:
		log.Fatalf("hermex-admin: ediscovery-holds: unknown action %q", sub)
	}
}

func runEDiscoveryHoldCreateCLI(c *cmdContext) {
	if len(c.args) < 6 {
		log.Fatalf("hermex-admin: ediscovery-holds create <name> <target-type> <target> <kql>")
	}
	id, err := c.dir.CreateEDiscoveryHold(directory.EDiscoveryHold{
		Name:      c.args[2],
		Query:     c.args[5],
		Enabled:   true,
		CreatedBy: "cli",
		Targets:   []directory.EDiscoveryHoldTarget{{TargetType: c.args[3], TargetLabel: c.args[4]}},
	})
	if err != nil {
		log.Fatalf("hermex-admin: ediscovery-holds create: %v", err)
	}
	outf("created hold %d\n", id)
}

func runEDiscoveryHoldDeleteCLI(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-holds delete <id>")
	}
	id := parseCLIID(c.args[2], "ediscovery-holds")
	ok, err := c.dir.DeleteEDiscoveryHold(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: ediscovery-holds delete: ok=%v err=%v", ok, err)
	}
	outf("deleted hold %d\n", id)
}

func runEDiscoveryValidateKQLCLI(c *cmdContext) {
	parsed, err := kql.Parse(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: ediscovery-validate-kql: %v", err)
	}
	printCLIJSON(map[string]any{"valid": true, "keywords": parsed.Keywords})
}

func runEDiscoverySearchCLI(c *cmdContext) {
	switch c.args[1] {
	case "list":
		list, err := c.dir.ListEDiscoverySearches(0)
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-search list: %v", err)
		}
		printCLIJSON(list)
	case "show":
		runEDiscoverySearchShowCLI(c)
	case "run":
		runEDiscoverySearchExecuteCLI(c)
	case "cancel", "delete":
		runEDiscoverySearchMutateCLI(c, c.args[1])
	default:
		log.Fatalf("hermex-admin: ediscovery-search: unknown action %q", c.args[1])
	}
}

func runEDiscoverySearchShowCLI(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-search show <id>")
	}
	id := parseCLIID(c.args[2], "ediscovery-search")
	sr, found, err := c.dir.GetEDiscoverySearch(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: ediscovery-search show: found=%v err=%v", found, err)
	}
	printCLIJSON(sr)
}

func runEDiscoverySearchMutateCLI(c *cmdContext, action string) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-search %s <id>", action)
	}
	id := parseCLIID(c.args[2], "ediscovery-search")
	var ok bool
	var err error
	if action == "cancel" {
		ok, err = c.dir.CancelEDiscoverySearch(id)
	} else {
		ok, err = c.dir.DeleteEDiscoverySearch(id)
	}
	if err != nil || !ok {
		log.Fatalf("hermex-admin: ediscovery-search %s: ok=%v err=%v", action, ok, err)
	}
	outf("%s search %d\n", action, id)
}

func runEDiscoverySearchExecuteCLI(c *cmdContext) {
	if len(c.args) < 4 {
		log.Fatalf("hermex-admin: ediscovery-search run <scope-all|mailbox> <kql-query>")
	}
	scopeType := directory.EDiscoveryScopeAll
	var targets []string
	if strings.Contains(c.args[2], "@") {
		scopeType = directory.EDiscoveryScopeMailboxes
		targets = strings.Split(c.args[2], ",")
	}
	mgr := ediscovery.NewManager(c.dir, c.cfg, c.bridge, c.cfg.NodeIDValue(), nil)
	res, err := mgr.RunSearchNow(context.Background(), ediscovery.SearchRequest{
		Query:                c.args[3],
		ScopeType:            scopeType,
		ScopeTargets:         targets,
		IncludePrimary:       true,
		IncludeArchive:       true,
		IncludePublicFolders: true,
		IncludeRecoverable:   true,
		IncludeVersions:      true,
		Deduplicate:          true,
	})
	if err != nil {
		log.Fatalf("hermex-admin: ediscovery-search run: %v", err)
	}
	printCLIJSON(res)
}

func runEDiscoveryExportCLI(c *cmdContext) {
	switch c.args[1] {
	case "list":
		list, err := c.dir.ListEDiscoveryExports(0)
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-export list: %v", err)
		}
		printCLIJSON(list)
	case "show", "manifest":
		runEDiscoveryExportShowOrManifestCLI(c, c.args[1] == "manifest")
	case "create":
		runEDiscoveryExportCreateCLI(c)
	case "download":
		runEDiscoveryExportDownloadCLI(c)
	case "delete":
		runEDiscoveryExportDeleteCLI(c)
	default:
		log.Fatalf("hermex-admin: ediscovery-export: unknown action %q", c.args[1])
	}
}

func runEDiscoveryExportShowOrManifestCLI(c *cmdContext, manifestOnly bool) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-export %s <id>", c.args[1])
	}
	id := parseCLIID(c.args[2], "ediscovery-export")
	exp, found, err := c.dir.GetEDiscoveryExport(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: ediscovery-export %s: found=%v err=%v", c.args[1], found, err)
	}
	if manifestOnly {
		outln(exp.ManifestJSON)
		return
	}
	printCLIJSON(exp)
}

func runEDiscoveryExportDeleteCLI(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-export delete <id>")
	}
	id := parseCLIID(c.args[2], "ediscovery-export")
	ok, err := c.dir.DeleteEDiscoveryExport(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: ediscovery-export delete: ok=%v err=%v", ok, err)
	}
	outf("deleted export %d\n", id)
}

func runEDiscoveryExportCreateCLI(c *cmdContext) {
	if len(c.args) < 5 {
		log.Fatalf("hermex-admin: ediscovery-export create <search-id> <name> <zip_eml|pst_per_mailbox|pst_merged>")
	}
	sid := parseCLIID(c.args[2], "ediscovery-export")
	id, err := c.dir.CreateEDiscoveryExport(directory.EDiscoveryExport{
		SearchID: sid, Name: c.args[3], Format: c.args[4], Deduplicate: true, CreatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: ediscovery-export create: %v", err)
	}
	outf("created export %d\n", id)
}

func runEDiscoveryExportDownloadCLI(c *cmdContext) {
	if len(c.args) < 4 {
		log.Fatalf("hermex-admin: ediscovery-export download <export-id> <output-zip>")
	}
	id := parseCLIID(c.args[2], "ediscovery-export")
	exp, found, err := c.dir.GetEDiscoveryExport(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: ediscovery-export download: found=%v err=%v", found, err)
	}
	mgr := ediscovery.NewManager(c.dir, c.cfg, c.bridge, c.cfg.NodeIDValue(), nil)
	if wErr := atomicfile.WriteFunc(c.args[3], 0o640, func(w io.Writer) error {
		return mgr.StreamExportPackage(context.Background(), exp, w)
	}); wErr != nil {
		log.Fatalf("hermex-admin: ediscovery-export download: %v", wErr)
	}
	outf("downloaded export %d (%s)\n", id, c.args[3])
}

func runEDiscoverySettingsCLI(c *cmdContext) {
	if len(c.args) < 2 || c.args[1] == "show" {
		st, err := c.dir.GetEDiscoverySettings()
		if err != nil {
			log.Fatalf("hermex-admin: ediscovery-settings show: %v", err)
		}
		printCLIJSON(st)
		return
	}
	if c.args[1] != "set" || len(c.args) < 3 {
		log.Fatalf("hermex-admin: ediscovery-settings [show|set <json-or-file>]")
	}
	raw := readJSONArg(c.args[2], "ediscovery-settings")
	var in directory.EDiscoverySettings
	if err := json.Unmarshal(raw, &in); err != nil {
		log.Fatalf("hermex-admin: ediscovery-settings set: %v", err)
	}
	if err := c.dir.SetEDiscoverySettings(in); err != nil {
		log.Fatalf("hermex-admin: ediscovery-settings set: %v", err)
	}
	outln("updated ediscovery settings")
}
