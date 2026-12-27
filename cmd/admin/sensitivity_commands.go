package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sensitivity"
)

var sensitivityCommands = []command{
	{name: "show-sensitivity-settings", args: "", note: "show enterprise sensitivity label settings", minArgs: 0, maxArgs: 0, run: runShowSensitivitySettings},
	{name: "set-sensitivity-settings", args: "[--enabled=bool] [--require-label=bool] [--default-label-id=UUID] [--auto-encrypt-enabled=bool]", note: "update sensitivity label settings", minArgs: 1, maxArgs: 5, run: runSetSensitivitySettings},
	{name: "list-sensitivity-labels", args: "", note: "list all enterprise sensitivity labels", minArgs: 0, maxArgs: 0, run: runListSensitivityLabels},
	{name: "create-sensitivity-label", args: "<name> [--description=TEXT] [--level=0..10] [--color=#RRGGBB] [--mapi-sensitivity=0..3] [--auto-encrypt=none|preferred|required] [--external=allow|warn|require_encrypt|block] [--watermark=bool] [--watermark-text=TEXT] [--sort-order=N] [--irm-template-uuid=UUID]", note: "create a custom sensitivity label", minArgs: 2, maxArgs: 12, run: runCreateSensitivityLabel},
	{name: "update-sensitivity-label", args: "<id> [--name=TEXT] [--description=TEXT] [--level=0..10] [--color=#RRGGBB] [--mapi-sensitivity=0..3] [--auto-encrypt=none|preferred|required] [--external=allow|warn|require_encrypt|block] [--watermark=bool] [--watermark-text=TEXT] [--enabled=bool] [--sort-order=N]", note: "update a sensitivity label", minArgs: 2, maxArgs: 13, run: runUpdateSensitivityLabel},
	{name: "delete-sensitivity-label", args: "<id>", note: "delete a non-builtin sensitivity label", minArgs: 2, maxArgs: 2, run: runDeleteSensitivityLabel},
	{name: "list-sensitivity-auto-rules", args: "", note: "list automatic sensitivity label classification rules", minArgs: 0, maxArgs: 0, run: runListSensitivityAutoRulesCLI},
	{name: "show-sensitivity-auto-rule", args: "<id>", note: "show one automatic sensitivity label rule", minArgs: 2, maxArgs: 2, run: runShowSensitivityAutoRuleCLI},
	{name: "create-sensitivity-auto-rule", args: "--name=NAME --label-uuid=UUID [--scope-type=global|org|domain] [--scope-id=N] [--priority=N] [--direction=outbound|inbound|internal|draft|any] [--mode=recommend|apply] [--enabled=bool] [--builtins=CSV] [--keywords=CSV] [--regexes=CSV] [--min-matches=N] [--scan-attachments=bool] [--attachment-extensions=CSV] [--attachment-mime-types=CSV] [--allow-downgrade=bool] [--override-manual=bool] [--stop-processing=bool] [--policy-tip=TEXT] [--notify-user=bool]", note: "create an automatic sensitivity label rule", minArgs: 3, maxArgs: 21, run: runCreateSensitivityAutoRuleCLI},
	{name: "update-sensitivity-auto-rule", args: "<id> [--name=NAME] [--label-uuid=UUID] [--scope-type=global|org|domain] [--scope-id=N] [--priority=N] [--direction=outbound|inbound|internal|draft|any] [--mode=recommend|apply] [--enabled=bool] [--builtins=CSV] [--keywords=CSV] [--regexes=CSV] [--min-matches=N] [--scan-attachments=bool] [--attachment-extensions=CSV] [--attachment-mime-types=CSV] [--allow-downgrade=bool] [--override-manual=bool] [--stop-processing=bool] [--policy-tip=TEXT] [--notify-user=bool]", note: "update an automatic sensitivity label rule", minArgs: 2, maxArgs: 22, run: runUpdateSensitivityAutoRuleCLI},
	{name: "delete-sensitivity-auto-rule", args: "<id>", note: "delete an automatic sensitivity label rule", minArgs: 2, maxArgs: 2, run: runDeleteSensitivityAutoRuleCLI},
	{name: "test-sensitivity-auto-rules", args: "--sender=ADDR [--recipients=CSV] [--subject=TEXT] [--body=TEXT] [--manual-label-id=UUID] [--direction=DIR]", note: "dry-run automatic sensitivity label rules", minArgs: 2, maxArgs: 7, run: runTestSensitivityAutoRulesCLI},
}

func init() {
	commands = append(commands, sensitivityCommands...)
}

func runShowSensitivitySettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-sensitivity-settings: %v", err)
	}
	printJSONCLI("show-sensitivity-settings", cfg)
}

func runSetSensitivitySettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applySensitivitySettingFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
		}
	}
	if err := c.dir.SetSensitivityLabelSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
	}
	updated, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		printJSONCLI("set-sensitivity-settings", cfg)
		return
	}
	printJSONCLI("set-sensitivity-settings", updated)
}

func applySensitivitySettingFlag(arg string, cfg *directory.SensitivityLabelSettings) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	switch key {
	case "--default-label-id":
		cfg.DefaultLabelID = strings.TrimSpace(val)
		return nil
	case "--enabled", "--require-label", "--auto-encrypt-enabled":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val)
		}
		assignSensitivityBoolSetting(key, b, cfg)
		return nil
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
}

func assignSensitivityBoolSetting(key string, b bool, cfg *directory.SensitivityLabelSettings) {
	switch key {
	case "--enabled":
		cfg.Enabled = b
	case "--require-label":
		cfg.RequireLabel = b
	case "--auto-encrypt-enabled":
		cfg.AutoEncryptEnabled = b
	}
}

func runListSensitivityLabels(c *cmdContext) {
	items, err := c.dir.ListSensitivityLabels()
	if err != nil {
		log.Fatalf("hermex-admin: list-sensitivity-labels: %v", err)
	}
	printJSONCLI("list-sensitivity-labels", map[string]any{"labels": items})
}

func runCreateSensitivityLabel(c *cmdContext) {
	in := directory.SensitivityLabel{Name: c.args[1], Enabled: true}
	for _, arg := range c.args[2:] {
		if err := applySensitivityLabelFlag(arg, &in); err != nil {
			log.Fatalf("hermex-admin: create-sensitivity-label: %v", err)
		}
	}
	created, err := c.dir.CreateSensitivityLabel(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-sensitivity-label: %v", err)
	}
	printJSONCLI("create-sensitivity-label", created)
}

func runUpdateSensitivityLabel(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-sensitivity-label: invalid id %q", c.args[1])
	}
	cur, found, err := c.dir.GetSensitivityLabel(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-sensitivity-label: label %d not found", id)
	}
	for _, arg := range c.args[2:] {
		if err := applySensitivityLabelFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: update-sensitivity-label: %v", err)
		}
	}
	updated, _, err := c.dir.UpdateSensitivityLabel(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-sensitivity-label: %v", err)
	}
	printJSONCLI("update-sensitivity-label", updated)
}

func runDeleteSensitivityLabel(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-sensitivity-label: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteSensitivityLabel(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sensitivity-label: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sensitivity-label: label %d not found", id)
	}
	printJSONCLI("delete-sensitivity-label", map[string]any{"deleted": true, "id": id})
}

func applySensitivityLabelFlag(arg string, l *directory.SensitivityLabel) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if setSensitivityLabelStr(key, val, l) {
		return nil
	}
	return setSensitivityLabelTyped(key, val, l)
}

func setSensitivityLabelStr(key, val string, l *directory.SensitivityLabel) bool {
	switch key {
	case "--name":
		l.Name = strings.TrimSpace(val)
	case "--description":
		l.Description = strings.TrimSpace(val)
	case "--color":
		l.Color = strings.TrimSpace(val)
	case "--auto-encrypt":
		l.AutoEncryptMode = strings.TrimSpace(val)
	case "--external":
		l.ExternalPolicy = strings.TrimSpace(val)
	case "--watermark-text":
		l.WatermarkText = strings.TrimSpace(val)
	case "--irm-template-uuid":
		l.IRMTemplateUUID = strings.TrimSpace(val)
	default:
		return false
	}
	return true
}

func setSensitivityLabelTyped(key, val string, l *directory.SensitivityLabel) error {
	switch key {
	case "--level", "--mapi-sensitivity", "--sort-order":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %q", key, val)
		}
		assignSensitivityLabelInt(key, n, l)
		return nil
	case "--watermark", "--enabled":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val)
		}
		assignSensitivityLabelBool(key, b, l)
		return nil
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
}

func assignSensitivityLabelInt(key string, n int, l *directory.SensitivityLabel) {
	switch key {
	case "--level":
		l.Level = n
	case "--mapi-sensitivity":
		l.MAPISensitivity = n
	case "--sort-order":
		l.SortOrder = n
	}
}

func assignSensitivityLabelBool(key string, b bool, l *directory.SensitivityLabel) {
	switch key {
	case "--watermark":
		l.WatermarkEnabled = b
	case "--enabled":
		l.Enabled = b
	}
}

func runListSensitivityAutoRulesCLI(c *cmdContext) {
	items, err := c.dir.ListSensitivityAutoLabelRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-sensitivity-auto-rules: %v", err)
	}
	if items == nil {
		items = []directory.SensitivityAutoLabelRule{}
	}
	printJSONCLI("list-sensitivity-auto-rules", map[string]any{"rules": items})
}

func runShowSensitivityAutoRuleCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-sensitivity-auto-rule")
	item, found, err := c.dir.GetSensitivityAutoLabelRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-sensitivity-auto-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-sensitivity-auto-rule: rule %d not found", id)
	}
	printJSONCLI("show-sensitivity-auto-rule", item)
}

func runCreateSensitivityAutoRuleCLI(c *cmdContext) {
	in := directory.SensitivityAutoLabelRule{ScopeType: directory.RuleScopeGlobal, Priority: 100, Enabled: true, Direction: directory.RuleDirAny, Mode: directory.AutoLabelModeRecommend}
	for _, arg := range c.args[1:] {
		if err := applyAutoLabelRuleFlag(arg, &in); err != nil {
			log.Fatalf("hermex-admin: create-sensitivity-auto-rule: %v", err)
		}
	}
	id, err := c.dir.CreateSensitivityAutoLabelRule(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-sensitivity-auto-rule: %v", err)
	}
	saved, _, gErr := c.dir.GetSensitivityAutoLabelRule(id)
	if gErr != nil {
		in.ID = id
		printJSONCLI("create-sensitivity-auto-rule", in)
		return
	}
	printJSONCLI("create-sensitivity-auto-rule", saved)
}

func runUpdateSensitivityAutoRuleCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-sensitivity-auto-rule")
	cur, found, err := c.dir.GetSensitivityAutoLabelRule(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-sensitivity-auto-rule: rule %d not found", id)
	}
	for _, arg := range c.args[2:] {
		if fErr := applyAutoLabelRuleFlag(arg, &cur); fErr != nil {
			log.Fatalf("hermex-admin: update-sensitivity-auto-rule: %v", fErr)
		}
	}
	if _, err := c.dir.UpdateSensitivityAutoLabelRule(cur); err != nil {
		log.Fatalf("hermex-admin: update-sensitivity-auto-rule: %v", err)
	}
	updated, _, gErr := c.dir.GetSensitivityAutoLabelRule(id)
	if gErr != nil {
		printJSONCLI("update-sensitivity-auto-rule", cur)
		return
	}
	printJSONCLI("update-sensitivity-auto-rule", updated)
}

func runDeleteSensitivityAutoRuleCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-sensitivity-auto-rule")
	deleted, err := c.dir.DeleteSensitivityAutoLabelRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sensitivity-auto-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sensitivity-auto-rule: rule %d not found", id)
	}
	printJSONCLI("delete-sensitivity-auto-rule", map[string]any{"deleted": true, "id": id})
}

func runTestSensitivityAutoRulesCLI(c *cmdContext) {
	in := sensitivity.AutoLabelInput{Resolver: cliDomainResolver{dir: c.dir}}
	var subj, body string
	for _, arg := range c.args[1:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			log.Fatalf("hermex-admin: test-sensitivity-auto-rules: expected --key=value, got %q", arg)
		}
		if err := applyAutoLabelTestFlag(k, v, &in, &subj, &body); err != nil {
			log.Fatalf("hermex-admin: test-sensitivity-auto-rules: %v", err)
		}
	}
	in.Raw = []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		in.Sender, strings.Join(in.Recipients, ", "), subj, body))
	res, err := sensitivity.EvaluateAutoLabel(c.dir, in)
	if err != nil {
		log.Fatalf("hermex-admin: test-sensitivity-auto-rules: %v", err)
	}
	printJSONCLI("test-sensitivity-auto-rules", res)
}

type cliDomainResolver struct {
	dir *directory.SQLDirectory
}

func (r cliDomainResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	return r.dir.DomainScope(domain)
}

func applyAutoLabelTestFlag(k, v string, in *sensitivity.AutoLabelInput, subj, body *string) error {
	switch k {
	case "--sender":
		in.Sender = strings.TrimSpace(v)
	case "--recipients":
		in.Recipients = splitCLICSV(v)
	case "--subject":
		*subj = v
	case "--body":
		*body = v
	case "--manual-label-id":
		in.ManualLabelUUID = strings.TrimSpace(v)
	case "--direction":
		in.Direction = strings.TrimSpace(v)
	default:
		return fmt.Errorf("unknown flag %q", k)
	}
	return nil
}

func applyAutoLabelRuleFlag(arg string, r *directory.SensitivityAutoLabelRule) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if handled, err := applyAutoLabelBoolFlag(k, v, r); handled {
		return err
	}
	if handled, err := applyAutoLabelIntFlag(k, v, r); handled {
		return err
	}
	if handled := applyAutoLabelStrFlag(k, v, r); handled {
		return nil
	}
	return applyAutoLabelListFlag(k, v, r)
}

func applyAutoLabelBoolFlag(k, v string, r *directory.SensitivityAutoLabelRule) (bool, error) {
	targets := map[string]*bool{
		"--enabled":          &r.Enabled,
		"--scan-attachments": &r.Detectors.ScanAttachments,
		"--allow-downgrade":  &r.AllowDowngrade,
		"--override-manual":  &r.OverrideManual,
		"--stop-processing":  &r.StopProcessing,
		"--notify-user":      &r.NotifyUser,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true, fmt.Errorf("invalid bool for %s: %q", k, v)
	}
	*dst = b
	return true, nil
}

func applyAutoLabelIntFlag(k, v string, r *directory.SensitivityAutoLabelRule) (bool, error) {
	switch k {
	case "--scope-id":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return true, fmt.Errorf("invalid integer for %s: %q", k, v)
		}
		r.ScopeID = n
		return true, nil
	case "--priority", "--min-matches":
		n, err := strconv.Atoi(v)
		if err != nil {
			return true, fmt.Errorf("invalid integer for %s: %q", k, v)
		}
		if k == "--priority" {
			r.Priority = n
		} else {
			r.Detectors.MinMatches = n
		}
		return true, nil
	default:
		return false, nil
	}
}

func applyAutoLabelStrFlag(k, v string, r *directory.SensitivityAutoLabelRule) bool {
	targets := map[string]*string{
		"--name":       &r.Name,
		"--scope-type": &r.ScopeType,
		"--direction":  &r.Direction,
		"--mode":       &r.Mode,
		"--label-uuid": &r.LabelUUID,
		"--policy-tip": &r.PolicyTip,
	}
	dst, ok := targets[k]
	if !ok {
		return false
	}
	*dst = strings.TrimSpace(v)
	return true
}

func applyAutoLabelListFlag(k, v string, r *directory.SensitivityAutoLabelRule) error {
	targets := map[string]*[]string{
		"--builtins":              &r.Detectors.Builtin,
		"--keywords":              &r.Detectors.Keywords,
		"--regexes":               &r.Detectors.Regexes,
		"--attachment-extensions": &r.Detectors.AttachmentExtensions,
		"--attachment-mime-types": &r.Detectors.AttachmentMIMETypes,
	}
	dst, ok := targets[k]
	if !ok {
		return fmt.Errorf("unknown flag %q", k)
	}
	*dst = splitCLICSV(v)
	return nil
}
