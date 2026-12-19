package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var docPreviewCommands = []command{
	{
		name:    "document-preview-settings",
		args:    "[options]...",
		note:    "get or set Webmail document preview and ONLYOFFICE policy (--enabled=on|off --allow-pdf=on|off --allow-office=on|off --allow-eml=on|off --allow-calendar-contact=on|off --allow-code=on|off --allow-images=on|off --max-bytes=N --max-code-lines=N --onlyoffice-enabled=on|off --onlyoffice-url=URL --onlyoffice-public-base-url=URL --onlyoffice-allow-internal=on|off --onlyoffice-jwt-secret=STR --clear-onlyoffice-jwt-secret=on|off)",
		minArgs: 1, maxArgs: 0,
		run: runDocumentPreviewSettings,
	},
}

func init() {
	commands = append(commands, docPreviewCommands...)
}

func loadDocumentPreviewSettingsCLI(dir *directory.SQLDirectory) (directory.DocumentPreviewSettings, error) {
	cur, found, err := dir.GetDocumentPreviewSettings()
	if err != nil {
		return directory.DocumentPreviewSettings{}, err
	}
	if !found {
		return directory.DefaultDocumentPreviewSettings(), nil
	}
	return cur, nil
}

func applyDocPreviewFlags(args []string, cur directory.DocumentPreviewSettings) (directory.DocumentPreviewSettings, error) {
	for i := range args {
		if err := applyOneDocPreviewFlag(args[i], &cur); err != nil {
			return directory.DocumentPreviewSettings{}, err
		}
	}
	if err := directory.ValidateDocumentPreviewSettings(cur); err != nil {
		return directory.DocumentPreviewSettings{}, err
	}
	return cur, nil
}

func applyOneDocPreviewFlag(arg string, dst *directory.DocumentPreviewSettings) error {
	if handled, err := applyDocPreviewBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyDocPreviewIntFlag(arg, dst); handled || err != nil {
		return err
	}
	if applyDocPreviewStringFlag(arg, dst) {
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyDocPreviewBoolFlag(arg string, dst *directory.DocumentPreviewSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-pdf=", &dst.AllowPDF},
		{"--allow-office=", &dst.AllowOffice},
		{"--allow-eml=", &dst.AllowEML},
		{"--allow-calendar-contact=", &dst.AllowCalendarContact},
		{"--allow-code=", &dst.AllowCode},
		{"--allow-images=", &dst.AllowImages},
		{"--onlyoffice-enabled=", &dst.OnlyOfficeEnabled},
		{"--onlyoffice-allow-internal=", &dst.OnlyOfficeAllowInternal},
		{"--clear-onlyoffice-jwt-secret=", &dst.ClearOnlyOfficeJWTSecret},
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

func applyDocPreviewIntFlag(arg string, dst *directory.DocumentPreviewSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-bytes=", &dst.MaxFileBytes},
		{"--max-code-lines=", &dst.MaxCodeLines},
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

func applyDocPreviewStringFlag(arg string, dst *directory.DocumentPreviewSettings) bool {
	if val, ok := strings.CutPrefix(arg, "--onlyoffice-url="); ok {
		dst.OnlyOfficeURL = strings.TrimSpace(val)
		return true
	}
	if val, ok := strings.CutPrefix(arg, "--onlyoffice-public-base-url="); ok {
		dst.OnlyOfficePublicBaseURL = strings.TrimSpace(val)
		return true
	}
	if val, ok := strings.CutPrefix(arg, "--onlyoffice-jwt-secret="); ok {
		dst.OnlyOfficeJWTSecretInput = strings.TrimSpace(val)
		return true
	}
	return false
}

func readRedactedDocPreviewCLI(dir *directory.SQLDirectory) func() (any, error) {
	return func() (any, error) {
		st, found, err := dir.GetDocumentPreviewSettings()
		if err != nil {
			return nil, err
		}
		return map[string]any{"configured": found, "value": st.Redacted()}, nil
	}
}

func runDocumentPreviewSettings(c *cmdContext) {
	cur, err := loadDocumentPreviewSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: document-preview-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyDocPreviewFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: document-preview-settings: %v", parseErr)
		}
		if setErr := c.dir.SetDocumentPreviewSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: document-preview-settings: %v", setErr)
		}
		cur, err = loadDocumentPreviewSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: document-preview-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur.Redacted(), "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: document-preview-settings: %v", mErr)
	}
	outln(string(raw))
}
