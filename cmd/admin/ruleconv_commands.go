package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ruleconv"
)

var ruleConvCommands = []command{
	{
		name:    "convert-rules-to-sieve",
		args:    "<email> [--script-name=NAME] [--dry-run] [--activate] [--include-disabled] [--strict] [--json]",
		note:    "convert inbox rules of a user into a Sieve script",
		minArgs: 2, maxArgs: 8,
		run: runConvertRulesToSieve,
	},
	{
		name:    "convert-sieve-to-rules",
		args:    "<email> [--script=TEXT|--script-file=PATH] [--script-name=NAME] [--mode=replace|append] [--dry-run] [--strict] [--create-missing-folders] [--no-sync-webmail] [--prefix=TEXT] [--json]",
		note:    "convert a Sieve script of a user into inbox rules and Webmail filters",
		minArgs: 2, maxArgs: 11,
		run: runConvertSieveToRules,
	},
}

func init() {
	commands = append(commands, ruleConvCommands...)
}

type rulesToSieveCLIOpts struct {
	Req  ruleconv.MailboxRulesToSieveReq
	JSON bool
}

type sieveToRulesCLIOpts struct {
	Req  ruleconv.MailboxSieveToRulesReq
	JSON bool
}

func parseRulesToSieveCLIArgs(args []string) (rulesToSieveCLIOpts, error) {
	var opts rulesToSieveCLIOpts
	for idx := range args {
		if err := applyRulesToSieveCLIFlag(args[idx], &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyRulesToSieveCLIFlag(arg string, opts *rulesToSieveCLIOpts) error {
	switch {
	case strings.HasPrefix(arg, "--script-name="):
		opts.Req.ScriptName = strings.TrimSpace(strings.TrimPrefix(arg, "--script-name="))
	case arg == "--dry-run":
		opts.Req.DryRun = true
	case arg == "--activate":
		opts.Req.Activate = true
	case arg == "--include-disabled":
		opts.Req.IncludeDisabled = true
	case arg == "--strict":
		opts.Req.Strict = true
	case arg == "--json":
		opts.JSON = true
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseSieveToRulesCLIArgs(args []string) (sieveToRulesCLIOpts, error) {
	opts := sieveToRulesCLIOpts{
		Req: ruleconv.MailboxSieveToRulesReq{SyncWebmailFilters: true},
	}
	for idx := range args {
		if err := applySieveToRulesCLIFlag(args[idx], &opts); err != nil {
			return opts, err
		}
	}
	m := opts.Req.Mode
	if m != "" && m != ruleconv.ApplyModeReplace && m != ruleconv.ApplyModeAppend {
		return opts, fmt.Errorf("--mode must be replace or append, got %q", m)
	}
	return opts, nil
}

func applySieveToRulesCLIFlag(arg string, opts *sieveToRulesCLIOpts) error {
	if handled, err := applySieveToRulesCLIValueFlag(arg, &opts.Req); handled {
		return err
	}
	return applySieveToRulesCLIBoolFlag(arg, opts)
}

func applySieveToRulesCLIValueFlag(arg string, req *ruleconv.MailboxSieveToRulesReq) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--script="):
		req.Script = strings.TrimPrefix(arg, "--script=")
		return true, nil
	case strings.HasPrefix(arg, "--script-file="):
		raw, err := os.ReadFile(strings.TrimPrefix(arg, "--script-file=")) // #nosec G304 -- operator-supplied local script file
		if err != nil {
			return true, err
		}
		req.Script = string(raw)
		return true, nil
	case strings.HasPrefix(arg, "--script-name="):
		req.ScriptName = strings.TrimSpace(strings.TrimPrefix(arg, "--script-name="))
		return true, nil
	case strings.HasPrefix(arg, "--mode="):
		req.Mode = strings.TrimSpace(strings.TrimPrefix(arg, "--mode="))
		return true, nil
	case strings.HasPrefix(arg, "--prefix="):
		req.RuleNamePrefix = strings.TrimPrefix(arg, "--prefix=")
		return true, nil
	default:
		return false, nil
	}
}

func applySieveToRulesCLIBoolFlag(arg string, opts *sieveToRulesCLIOpts) error {
	switch arg {
	case "--dry-run":
		opts.Req.DryRun = true
	case "--strict":
		opts.Req.Strict = true
	case "--create-missing-folders":
		opts.Req.CreateMissingFolders = true
	case "--no-sync-webmail":
		opts.Req.SyncWebmailFilters = false
	case "--json":
		opts.JSON = true
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func appendUniqueCLIAddrs(out []string, seen map[string]bool, addrs []string, requireAt bool) []string {
	for idx := range addrs {
		trimmed := strings.TrimSpace(addrs[idx])
		norm := strings.ToLower(trimmed)
		if norm == "" || seen[norm] || (requireAt && !strings.Contains(trimmed, "@")) {
			continue
		}
		seen[norm] = true
		out = append(out, trimmed)
	}
	return out
}

func cliOwnerAddrs(dir *directory.SQLDirectory, email string) []string {
	seen := map[string]bool{}
	out := appendUniqueCLIAddrs(nil, seen, []string{email}, false)
	if aliases, err := dir.ListAliasesFor(email); err == nil {
		out = appendUniqueCLIAddrs(out, seen, aliases, true)
	}
	if alts, err := dir.ListAltnames(email); err == nil {
		out = appendUniqueCLIAddrs(out, seen, alts, true)
	}
	return out
}

func cliSieveLimits(dir *directory.SQLDirectory) (int, int64) {
	st, found, err := dir.GetSieveSettings()
	if err != nil {
		st = applyDefaultSieveSettingsCLI(directory.SieveSettings{}, false)
	} else {
		st = applyDefaultSieveSettingsCLI(st, found)
	}
	return st.MaxScripts, st.MaxScriptBytes
}

func printConvWarningsCLI(warnings []ruleconv.Warning) {
	for idx := range warnings {
		w := warnings[idx]
		loc := w.RuleName
		if loc == "" && w.Line > 0 {
			loc = fmt.Sprintf("line %d", w.Line)
		}
		if loc != "" {
			outf("  [%s] %s (%s): %s\n", w.Severity, w.Code, loc, w.Message)
			continue
		}
		outf("  [%s] %s: %s\n", w.Severity, w.Code, w.Message)
	}
}

func runConvertRulesToSieve(c *cmdContext) {
	u := requireUserExists(c.dir, "convert-rules-to-sieve", c.args[1])
	opts, err := parseRulesToSieveCLIArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: convert-rules-to-sieve: %v", err)
	}
	opts.Req.OwnerAddrs = cliOwnerAddrs(c.dir, u.Username)
	opts.Req.MaxScripts, opts.Req.MaxScriptBytes = cliSieveLimits(c.dir)
	resp, convErr := c.mailboxStore().ConvertRulesToSieve(u.Maildir, opts.Req)
	if opts.JSON {
		printJSONCLI("convert-rules-to-sieve", resp)
		if convErr != nil {
			log.Fatalf("hermex-admin: convert-rules-to-sieve: %v", convErr)
		}
		return
	}
	if len(resp.Warnings) > 0 {
		outln("Warnings:")
		printConvWarningsCLI(resp.Warnings)
	}
	if convErr != nil {
		log.Fatalf("hermex-admin: convert-rules-to-sieve: %v", convErr)
	}
	outf("Converted %d rule(s) to script %q (applied=%t, activated=%t)\n%s",
		resp.RuleCount, resp.ScriptName, resp.Applied, resp.Activated, resp.Script)
}

func runConvertSieveToRules(c *cmdContext) {
	u := requireUserExists(c.dir, "convert-sieve-to-rules", c.args[1])
	opts, err := parseSieveToRulesCLIArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: convert-sieve-to-rules: %v", err)
	}
	resp, convErr := c.mailboxStore().ConvertSieveToRules(u.Maildir, opts.Req)
	if opts.JSON {
		printJSONCLI("convert-sieve-to-rules", resp)
		if convErr != nil {
			log.Fatalf("hermex-admin: convert-sieve-to-rules: %v", convErr)
		}
		return
	}
	if len(resp.Warnings) > 0 {
		outln("Warnings:")
		printConvWarningsCLI(resp.Warnings)
	}
	if convErr != nil {
		log.Fatalf("hermex-admin: convert-sieve-to-rules: %v", convErr)
	}
	outf("Converted %d rule(s) (mode=%s, applied=%t, webmail_synced=%t)\n",
		resp.RuleCount, resp.Mode, resp.Applied, resp.WebmailSynced)
}
