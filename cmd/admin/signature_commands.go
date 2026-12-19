package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/signature"
)

var signatureCommands = []command{
	{
		name: "list-signature-templates", args: "", note: "list all central signature templates",
		minArgs: 0, maxArgs: 0, run: runListSignatureTemplates,
	},
	{
		name: "show-signature-template", args: "<id>", note: "show one central signature template",
		minArgs: 2, maxArgs: 2, run: runShowSignatureTemplate,
	},
	{
		name: "create-signature-template", args: "<json>", note: "create a central signature template from JSON",
		minArgs: 2, maxArgs: 2, run: runCreateSignatureTemplate,
	},
	{
		name: "update-signature-template", args: "<id> <json>", note: "update a central signature template from JSON",
		minArgs: 3, maxArgs: 3, run: runUpdateSignatureTemplate,
	},
	{
		name: "delete-signature-template", args: "<id>", note: "delete a central signature template",
		minArgs: 2, maxArgs: 2, run: runDeleteSignatureTemplate,
	},
	{
		name: "list-campaign-banners", args: "", note: "list all campaign banners",
		minArgs: 0, maxArgs: 0, run: runListCampaignBanners,
	},
	{
		name: "show-campaign-banner", args: "<id>", note: "show one campaign banner",
		minArgs: 2, maxArgs: 2, run: runShowCampaignBanner,
	},
	{
		name: "create-campaign-banner", args: "<json>", note: "create a campaign banner from JSON",
		minArgs: 2, maxArgs: 2, run: runCreateCampaignBanner,
	},
	{
		name: "update-campaign-banner", args: "<id> <json>", note: "update a campaign banner from JSON",
		minArgs: 3, maxArgs: 3, run: runUpdateCampaignBanner,
	},
	{
		name: "delete-campaign-banner", args: "<id>", note: "delete a campaign banner",
		minArgs: 2, maxArgs: 2, run: runDeleteCampaignBanner,
	},
	{
		name: "preview-signature", args: "<sender> [internal|external] [unix-ts]", note: "preview resolved central signature and banners",
		minArgs: 2, maxArgs: 4, run: runPreviewSignature,
	},
	{
		name: "mail-merge-settings", args: "[options]...", note: "get or set mail merge policy (--enabled=on|off --allow-external=on|off --max-recipients=N --max-jobs=N --send-delay-ms=N)",
		minArgs: 1, maxArgs: 0, run: runMailMergeSettings,
	},
	{
		name: "list-mail-merge-jobs", args: "[--user=EMAIL] [--status=S] [--limit=N]", note: "list recent mail merge batch jobs",
		minArgs: 1, maxArgs: 4, run: runListMailMergeJobs,
	},
}

func init() {
	commands = append(commands, signatureCommands...)
}

func mustParseIDArg(raw, label string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: invalid %s %q", label, raw)
	}
	return id
}

func runListSignatureTemplates(c *cmdContext) {
	items, err := c.dir.ListCentralSignatureTemplatesForScopes(true, nil, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-signature-templates: %v", err)
	}
	printCLIJSON(items)
}

func runShowSignatureTemplate(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "signature template id")
	item, found, err := c.dir.GetCentralSignatureTemplate(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-signature-template: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: signature template %d not found", id)
	}
	printCLIJSON(item)
}

func runCreateSignatureTemplate(c *cmdContext) {
	var in directory.CentralSignatureTemplate
	if err := json.Unmarshal([]byte(c.args[1]), &in); err != nil {
		log.Fatalf("hermex-admin: create-signature-template: invalid json: %v", err)
	}
	in = directory.NormalizeCentralSignatureTemplate(in)
	id, err := c.dir.CreateCentralSignatureTemplate(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-signature-template: %v", err)
	}
	in.ID = id
	printCLIJSON(in)
}

func runUpdateSignatureTemplate(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "signature template id")
	var in directory.CentralSignatureTemplate
	if err := json.Unmarshal([]byte(c.args[2]), &in); err != nil {
		log.Fatalf("hermex-admin: update-signature-template: invalid json: %v", err)
	}
	in.ID = id
	in = directory.NormalizeCentralSignatureTemplate(in)
	ok, err := c.dir.UpdateCentralSignatureTemplate(in)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-signature-template: ok=%t err=%v", ok, err)
	}
	printCLIJSON(in)
}

func runDeleteSignatureTemplate(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "signature template id")
	ok, err := c.dir.DeleteCentralSignatureTemplate(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-signature-template: ok=%t err=%v", ok, err)
	}
	printCLIJSON(map[string]any{"deleted": true, "id": id})
}

func runListCampaignBanners(c *cmdContext) {
	items, err := c.dir.ListCampaignBannersForScopes(true, nil, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-campaign-banners: %v", err)
	}
	printCLIJSON(items)
}

func runShowCampaignBanner(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "campaign banner id")
	item, found, err := c.dir.GetCampaignBanner(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-campaign-banner: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: campaign banner %d not found", id)
	}
	printCLIJSON(item)
}

func runCreateCampaignBanner(c *cmdContext) {
	var in directory.CampaignBanner
	if err := json.Unmarshal([]byte(c.args[1]), &in); err != nil {
		log.Fatalf("hermex-admin: create-campaign-banner: invalid json: %v", err)
	}
	in = directory.NormalizeCampaignBanner(in)
	id, err := c.dir.CreateCampaignBanner(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-campaign-banner: %v", err)
	}
	in.ID = id
	printCLIJSON(in)
}

func runUpdateCampaignBanner(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "campaign banner id")
	var in directory.CampaignBanner
	if err := json.Unmarshal([]byte(c.args[2]), &in); err != nil {
		log.Fatalf("hermex-admin: update-campaign-banner: invalid json: %v", err)
	}
	in.ID = id
	in = directory.NormalizeCampaignBanner(in)
	ok, err := c.dir.UpdateCampaignBanner(in)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-campaign-banner: ok=%t err=%v", ok, err)
	}
	printCLIJSON(in)
}

func runDeleteCampaignBanner(c *cmdContext) {
	id := mustParseIDArg(c.args[1], "campaign banner id")
	ok, err := c.dir.DeleteCampaignBanner(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-campaign-banner: ok=%t err=%v", ok, err)
	}
	printCLIJSON(map[string]any{"deleted": true, "id": id})
}

func runPreviewSignature(c *cmdContext) {
	sender := strings.ToLower(strings.TrimSpace(c.args[1]))
	dirMode := directory.SignatureDirectionExternal
	if len(c.args) >= 3 && strings.TrimSpace(c.args[2]) != "" {
		dirMode = strings.ToLower(strings.TrimSpace(c.args[2]))
	}
	when := time.Now()
	if len(c.args) >= 4 && strings.TrimSpace(c.args[3]) != "" {
		when = time.Unix(mustParseIDArg(c.args[3], "unix-ts"), 0)
	}
	photo := readCLISenderPhoto(c.dir, sender)
	res, err := signature.Preview(c.dir, sender, dirMode, when, photo)
	if err != nil {
		log.Fatalf("hermex-admin: preview-signature: %v", err)
	}
	printCLIJSON(res)
}

func readCLISenderPhoto(dir *directory.SQLDirectory, sender string) []byte {
	u, found, err := dir.GetUser(sender)
	if err != nil || !found || u.Maildir == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return nil
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			log.Printf("hermex-admin: close photo store: %v", cErr)
		}
	}()
	raw, err := st.UserPhoto()
	if err != nil {
		return nil
	}
	return raw
}

func loadMailMergeSettingsCLI(dir *directory.SQLDirectory) (directory.MailMergeSettings, error) {
	st, found, err := dir.GetMailMergeSettings()
	if err != nil {
		return directory.MailMergeSettings{}, err
	}
	if !found {
		return directory.DefaultMailMergeSettings(), nil
	}
	return st, nil
}

func applyMailMergeFlags(args []string, cur directory.MailMergeSettings) (directory.MailMergeSettings, error) {
	for i := range args {
		if err := applyOneMailMergeFlag(args[i], &cur); err != nil {
			return directory.MailMergeSettings{}, err
		}
	}
	if err := directory.ValidateMailMergeSettings(cur); err != nil {
		return directory.MailMergeSettings{}, err
	}
	return cur, nil
}

func applyOneMailMergeFlag(arg string, dst *directory.MailMergeSettings) error {
	if val, ok := strings.CutPrefix(arg, "--enabled="); ok {
		b, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		dst.Enabled = *b
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--allow-external="); ok {
		b, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		dst.AllowExternal = *b
		return nil
	}
	return applyMailMergeIntFlag(arg, dst)
}

func applyMailMergeIntFlag(arg string, dst *directory.MailMergeSettings) error {
	specs := []struct {
		prefix string
		target *int
	}{
		{"--max-recipients=", &dst.MaxRecipientsPerJob},
		{"--max-jobs=", &dst.MaxJobsPerDay},
		{"--send-delay-ms=", &dst.SendDelayMS},
	}
	for i := range specs {
		if val, ok := strings.CutPrefix(arg, specs[i].prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid integer value %q", val)
			}
			*specs[i].target = n
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runMailMergeSettings(c *cmdContext) {
	cur, err := loadMailMergeSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: mail-merge-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyMailMergeFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: mail-merge-settings: %v", parseErr)
		}
		if setErr := c.dir.SetMailMergeSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: mail-merge-settings: %v", setErr)
		}
		cur, err = loadMailMergeSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: mail-merge-settings: %v", err)
		}
	}
	printCLIJSON(cur)
}

func runListMailMergeJobs(c *cmdContext) {
	userFilter, statusFilter := "", ""
	limit := 50
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		switch {
		case strings.HasPrefix(arg, "--user="):
			userFilter = strings.TrimPrefix(arg, "--user=")
		case strings.HasPrefix(arg, "--status="):
			statusFilter = strings.TrimPrefix(arg, "--status=")
		case strings.HasPrefix(arg, "--limit="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
			if err != nil || n <= 0 {
				log.Fatalf("hermex-admin: list-mail-merge-jobs: invalid limit %q", arg)
			}
			limit = n
		default:
			log.Fatalf("hermex-admin: list-mail-merge-jobs: unknown option %q", arg)
		}
	}
	jobs, err := c.dir.AdminListMailMergeJobs(userFilter, statusFilter, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-mail-merge-jobs: %v", err)
	}
	printCLIJSON(jobs)
}
