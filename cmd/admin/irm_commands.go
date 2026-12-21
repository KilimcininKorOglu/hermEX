package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var irmCommands = []command{
	{
		name:    "show-irm-settings",
		args:    "",
		note:    "show global IRM activation status",
		minArgs: 0, maxArgs: 0,
		run: runShowIRMSettings,
	},
	{
		name:    "set-irm-settings",
		args:    "[--enabled=true|false] [--external-policy=allow_with_headers|block_external] [--enforce-imap-pop3-jmap=true|false] [--watermark-enabled=true|false] [--watermark-text=...] [--watermark-opacity=5..50]",
		note:    "configure global IRM enforcement, external policy, classic-protocol protection, and dynamic watermark settings",
		minArgs: 1, maxArgs: 7,
		run: runSetIRMSettings,
	},
	{
		name:    "list-irm-templates",
		args:    "",
		note:    "list configured IRM templates",
		minArgs: 0, maxArgs: 0,
		run: runListIRMTemplates,
	},
	{
		name:    "create-irm-template",
		args:    "--name=<name> [options]...",
		note:    "create an IRM template (--description=, --uuid=, --expiry-days=, --reply=, --reply-all=, --forward=, --print=, --export=, --extract=, --edit=, --modify-recipients=, --programmatic=, --watermark-enabled=, --watermark-text=, --enabled=)",
		minArgs: 2, maxArgs: 0,
		run: runCreateIRMTemplate,
	},
	{
		name:    "update-irm-template",
		args:    "<id> [options]...",
		note:    "update an existing IRM template",
		minArgs: 2, maxArgs: 0,
		run: runUpdateIRMTemplate,
	},
	{
		name:    "delete-irm-template",
		args:    "<id>",
		note:    "delete an IRM template by id",
		minArgs: 2, maxArgs: 2,
		run: runDeleteIRMTemplate,
	},
}

func init() {
	commands = append(commands, irmCommands...)
}

func runShowIRMSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetIRMSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-irm-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultIRMSettings()
	}
	printJSONCLI("show-irm-settings", cfg)
}

func runSetIRMSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetIRMSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-irm-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultIRMSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseIRMSettingFlagCLI(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-irm-settings: %v", err)
		}
	}
	if err := c.dir.SetIRMSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-irm-settings: %v", err)
	}
	printJSONCLI("set-irm-settings", cfg)
}

func parseIRMSettingFlagCLI(arg string, cfg *directory.IRMSettings) error {
	if val, ok := strings.CutPrefix(arg, "--external-policy="); ok {
		cfg.ExternalPolicy = strings.TrimSpace(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--watermark-text="); ok {
		cfg.WatermarkText = val
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--watermark-opacity="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid watermark-opacity %q", val)
		}
		cfg.WatermarkOpacity = n
		return nil
	}
	return parseIRMSettingBoolFlagCLI(arg, cfg)
}

func parseIRMSettingBoolFlagCLI(arg string, cfg *directory.IRMSettings) error {
	specs := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--enforce-imap-pop3-jmap=", &cfg.EnforceIMAPPOP3JMAP},
		{"--watermark-enabled=", &cfg.WatermarkEnabled},
	}
	for _, sp := range specs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runListIRMTemplates(c *cmdContext) {
	list, err := c.dir.ListIRMTemplates()
	if err != nil {
		log.Fatalf("hermex-admin: list-irm-templates: %v", err)
	}
	if list == nil {
		list = []directory.IRMTemplate{}
	}
	printJSONCLI("list-irm-templates", list)
}

func runCreateIRMTemplate(c *cmdContext) {
	tpl := directory.IRMTemplate{
		ReplyAllowed:     true,
		ReplyAllAllowed:  true,
		WatermarkEnabled: true,
		Enabled:          true,
	}
	for _, arg := range c.args[1:] {
		if err := parseIRMTemplateFlagCLI(arg, &tpl); err != nil {
			log.Fatalf("hermex-admin: create-irm-template: %v", err)
		}
	}
	id, err := c.dir.CreateIRMTemplate(tpl)
	if err != nil {
		log.Fatalf("hermex-admin: create-irm-template: %v", err)
	}
	created, found, err := c.dir.GetIRMTemplate(id)
	if err != nil || !found {
		outf("Created IRM template %d\n", id)
		return
	}
	printJSONCLI("create-irm-template", created)
}

func mustLoadIRMTemplateCLI(c *cmdContext, action string) (int64, directory.IRMTemplate) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid id %q", action, c.args[1])
	}
	tpl, found, err := c.dir.GetIRMTemplate(id)
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", action, err)
	}
	if !found {
		log.Fatalf("hermex-admin: %s: template %d not found", action, id)
	}
	return id, tpl
}

func runUpdateIRMTemplate(c *cmdContext) {
	id, tpl := mustLoadIRMTemplateCLI(c, "update-irm-template")
	for i := 2; i < len(c.args); i++ {
		if err := parseIRMTemplateFlagCLI(c.args[i], &tpl); err != nil {
			log.Fatalf("hermex-admin: update-irm-template: %v", err)
		}
	}
	ok, err := c.dir.UpdateIRMTemplate(tpl)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-irm-template: failed (ok=%v err=%v)", ok, err)
	}
	updated, found, err := c.dir.GetIRMTemplate(id)
	if err != nil || !found {
		outf("Updated IRM template %d\n", id)
		return
	}
	printJSONCLI("update-irm-template", updated)
}

func runDeleteIRMTemplate(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-irm-template: invalid id %q", c.args[1])
	}
	ok, err := c.dir.DeleteIRMTemplate(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-irm-template: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-irm-template: template %d not found", id)
	}
	outf("Deleted IRM template %d\n", id)
}

func parseIRMTemplateFlagCLI(arg string, tpl *directory.IRMTemplate) error {
	if val, ok := strings.CutPrefix(arg, "--expiry-days="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid expiry-days %q", val)
		}
		tpl.ContentExpiryDays = n
		return nil
	}
	strSpecs := []struct {
		prefix string
		dst    *string
	}{
		{"--name=", &tpl.Name},
		{"--description=", &tpl.Description},
		{"--uuid=", &tpl.TemplateUUID},
		{"--watermark-text=", &tpl.WatermarkText},
	}
	for _, sp := range strSpecs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			*sp.dst = val
			return nil
		}
	}
	return parseIRMTemplateBoolFlagCLI(arg, tpl)
}

func parseIRMTemplateBoolFlagCLI(arg string, tpl *directory.IRMTemplate) error {
	boolSpecs := []struct {
		prefix string
		dst    *bool
	}{
		{"--edit=", &tpl.EditAllowed},
		{"--reply=", &tpl.ReplyAllowed},
		{"--reply-all=", &tpl.ReplyAllAllowed},
		{"--forward=", &tpl.ForwardAllowed},
		{"--modify-recipients=", &tpl.ModifyRecipientsAllowed},
		{"--extract=", &tpl.ExtractAllowed},
		{"--print=", &tpl.PrintAllowed},
		{"--export=", &tpl.ExportAllowed},
		{"--programmatic=", &tpl.ProgrammaticAccessAllowed},
		{"--watermark-enabled=", &tpl.WatermarkEnabled},
		{"--enabled=", &tpl.Enabled},
	}
	for _, sp := range boolSpecs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}
