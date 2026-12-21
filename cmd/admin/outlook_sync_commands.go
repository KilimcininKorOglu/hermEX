package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

var outlookSyncCommands = []command{
	{name: "list-user-search-folders", args: "<email>", note: "list a user's persistent search folders", minArgs: 2, maxArgs: 2, run: runListUserSearchFolders},
	{name: "create-user-search-folder", args: "<email> --name=<name> [--from=TEXT] [--subject=TEXT] [--body=TEXT] [--has-attachment] [--folders=CSV]", note: "create a search folder in a user mailbox", minArgs: 3, maxArgs: 8, run: runCreateUserSearchFolder},
	{name: "update-user-search-folder", args: "<email> <id> --name=<name> [--from=TEXT] [--subject=TEXT] [--body=TEXT] [--has-attachment] [--folders=CSV]", note: "update a user's search folder", minArgs: 4, maxArgs: 9, run: runUpdateUserSearchFolder},
	{name: "delete-user-search-folder", args: "<email> <id>", note: "delete a user's search folder", minArgs: 3, maxArgs: 3, run: runDeleteUserSearchFolder},
	{name: "list-user-quick-steps", args: "<email>", note: "list a user's MAPI QuickSteps", minArgs: 2, maxArgs: 2, run: runListUserQuickSteps},
	{name: "create-user-quick-step", args: "<email> --name=<name> --actions-json=<json> [--tooltip=TEXT] [--ordinal=N] [--shortcut=N]", note: "create a QuickStep in a user mailbox", minArgs: 4, maxArgs: 7, run: runCreateUserQuickStep},
	{name: "update-user-quick-step", args: "<email> <id> --name=<name> --actions-json=<json> [--tooltip=TEXT] [--ordinal=N] [--shortcut=N]", note: "update a user's QuickStep", minArgs: 5, maxArgs: 8, run: runUpdateUserQuickStep},
	{name: "delete-user-quick-step", args: "<email> <id>", note: "delete a user's QuickStep", minArgs: 3, maxArgs: 3, run: runDeleteUserQuickStep},
	{name: "list-user-categories", args: "<email>", note: "list a user's master categories", minArgs: 2, maxArgs: 2, run: runListUserCategories},
	{name: "set-user-categories", args: "<email> --categories-json=<json>", note: "replace a user's master category list", minArgs: 3, maxArgs: 3, run: runSetUserCategories},
}

func init() {
	commands = append(commands, outlookSyncCommands...)
}

func cliLookupUserMaildir(c *cmdContext, email string) string {
	u, found, err := c.dir.GetUser(email)
	if err != nil {
		log.Fatalf("hermex-admin: user lookup: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: no such user %q", email)
	}
	return u.Maildir
}

func parseCLISearchFolderFlags(args []string) (objectstore.SearchFolderInput, error) {
	var in objectstore.SearchFolderInput
	for _, arg := range args {
		if err := applyCLISearchFolderFlag(&in, arg); err != nil {
			return objectstore.SearchFolderInput{}, err
		}
	}
	if strings.TrimSpace(in.Name) == "" {
		return objectstore.SearchFolderInput{}, fmt.Errorf("--name is required")
	}
	return in, nil
}

func applyCLISearchFolderFlag(in *objectstore.SearchFolderInput, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--name="):
		in.Name = strings.TrimPrefix(arg, "--name=")
	case strings.HasPrefix(arg, "--from="):
		in.From = strings.TrimPrefix(arg, "--from=")
	case strings.HasPrefix(arg, "--subject="):
		in.Subject = strings.TrimPrefix(arg, "--subject=")
	case strings.HasPrefix(arg, "--body="):
		in.Body = strings.TrimPrefix(arg, "--body=")
	case arg == "--has-attachment":
		in.HasAttachment = true
	case strings.HasPrefix(arg, "--folders="):
		in.BaseFolders = splitCLICSV(strings.TrimPrefix(arg, "--folders="))
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
	return nil
}

func parseCLIQuickStepFlags(args []string) (oxcfg.QuickStep, error) {
	var qs oxcfg.QuickStep
	var actionsJSON string
	for _, arg := range args {
		var err error
		actionsJSON, err = applyCLIQuickStepFlag(&qs, actionsJSON, arg)
		if err != nil {
			return oxcfg.QuickStep{}, err
		}
	}
	if strings.TrimSpace(qs.Name) == "" || strings.TrimSpace(actionsJSON) == "" {
		return oxcfg.QuickStep{}, fmt.Errorf("--name and --actions-json are required")
	}
	if err := json.Unmarshal([]byte(actionsJSON), &qs.Actions); err != nil {
		return oxcfg.QuickStep{}, fmt.Errorf("invalid --actions-json: %w", err)
	}
	if len(qs.Actions) == 0 || qs.Shortcut < 0 || qs.Shortcut > 11 {
		return oxcfg.QuickStep{}, fmt.Errorf("invalid quick step actions or shortcut")
	}
	return qs, nil
}

func applyCLIQuickStepFlag(qs *oxcfg.QuickStep, actionsJSON, arg string) (string, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		qs.Name = strings.TrimPrefix(arg, "--name=")
	case strings.HasPrefix(arg, "--tooltip="):
		qs.Tooltip = strings.TrimPrefix(arg, "--tooltip=")
	case strings.HasPrefix(arg, "--actions-json="):
		return strings.TrimPrefix(arg, "--actions-json="), nil
	case strings.HasPrefix(arg, "--ordinal="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--ordinal="))
		if err != nil {
			return actionsJSON, fmt.Errorf("invalid --ordinal")
		}
		qs.Ordinal = n
	case strings.HasPrefix(arg, "--shortcut="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--shortcut="))
		if err != nil {
			return actionsJSON, fmt.Errorf("invalid --shortcut")
		}
		qs.Shortcut = n
	default:
		return actionsJSON, fmt.Errorf("unknown flag %q", arg)
	}
	return actionsJSON, nil
}

type cliCategoryInput struct {
	Name             string `json:"name"`
	Color            string `json:"color"`
	ColorIndex       *int   `json:"color_index,omitempty"`
	KeyboardShortcut *int   `json:"keyboard_shortcut,omitempty"`
	GUID             string `json:"guid,omitempty"`
}

func parseCLICategoriesFlag(args []string) (oxcfg.List, error) {
	if len(args) != 1 || !strings.HasPrefix(args[0], "--categories-json=") {
		return oxcfg.List{}, fmt.Errorf("--categories-json=<json> is required")
	}
	raw := strings.TrimPrefix(args[0], "--categories-json=")
	var items []cliCategoryInput
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return oxcfg.List{}, fmt.Errorf("invalid --categories-json: %w", err)
	}
	cats := make([]oxcfg.Category, 0, len(items))
	for i := range items {
		c, err := cliCategoryToOxcfg(items[i])
		if err != nil {
			return oxcfg.List{}, err
		}
		cats = append(cats, c)
	}
	return objectstore.ValidateAndNormalizeCategoryList(oxcfg.List{Categories: cats})
}

func cliCategoryToOxcfg(in cliCategoryInput) (oxcfg.Category, error) {
	if err := oxcfg.ValidateCategoryName(in.Name); err != nil {
		return oxcfg.Category{}, err
	}
	colorIdx := oxcfg.NearestPalette(in.Color)
	if in.ColorIndex != nil {
		colorIdx = *in.ColorIndex
	}
	sc := "0"
	if in.KeyboardShortcut != nil {
		if *in.KeyboardShortcut < 0 || *in.KeyboardShortcut > 11 {
			return oxcfg.Category{}, fmt.Errorf("keyboard_shortcut must be 0..11")
		}
		sc = strconv.Itoa(*in.KeyboardShortcut)
	}
	return oxcfg.Category{Name: strings.TrimSpace(in.Name), Color: colorIdx, KeyboardShortcut: sc, GUID: in.GUID}, nil
}

func runListUserSearchFolders(c *cmdContext) {
	items, err := c.mailboxStore().ListSearchFolders(cliLookupUserMaildir(c, c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: list-user-search-folders: %v", err)
	}
	printCLIJSON(items)
}

func runCreateUserSearchFolder(c *cmdContext) {
	in, err := parseCLISearchFolderFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: create-user-search-folder: %v", err)
	}
	out, err := c.mailboxStore().CreateSearchFolder(cliLookupUserMaildir(c, c.args[1]), in)
	if err != nil {
		log.Fatalf("hermex-admin: create-user-search-folder: %v", err)
	}
	printCLIJSON(out)
}

func runUpdateUserSearchFolder(c *cmdContext) {
	fid, err := parsePositiveCLIID(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: update-user-search-folder: %v", err)
	}
	in, err := parseCLISearchFolderFlags(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: update-user-search-folder: %v", err)
	}
	out, err := c.mailboxStore().UpdateSearchFolder(cliLookupUserMaildir(c, c.args[1]), fid, in)
	if err != nil {
		log.Fatalf("hermex-admin: update-user-search-folder: %v", err)
	}
	printCLIJSON(out)
}

func runDeleteUserSearchFolder(c *cmdContext) {
	fid, err := parsePositiveCLIID(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: delete-user-search-folder: %v", err)
	}
	if err := c.mailboxStore().DeleteSearchFolder(cliLookupUserMaildir(c, c.args[1]), fid); err != nil {
		log.Fatalf("hermex-admin: delete-user-search-folder: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": fid})
}

func runListUserQuickSteps(c *cmdContext) {
	items, err := c.mailboxStore().ListQuickSteps(cliLookupUserMaildir(c, c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: list-user-quick-steps: %v", err)
	}
	printCLIJSON(items)
}

func runCreateUserQuickStep(c *cmdContext) {
	qs, err := parseCLIQuickStepFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: create-user-quick-step: %v", err)
	}
	out, err := c.mailboxStore().CreateQuickStep(cliLookupUserMaildir(c, c.args[1]), qs)
	if err != nil {
		log.Fatalf("hermex-admin: create-user-quick-step: %v", err)
	}
	printCLIJSON(out)
}

func runUpdateUserQuickStep(c *cmdContext) {
	id, err := parsePositiveCLIID(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: update-user-quick-step: %v", err)
	}
	qs, err := parseCLIQuickStepFlags(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: update-user-quick-step: %v", err)
	}
	out, err := c.mailboxStore().UpdateQuickStep(cliLookupUserMaildir(c, c.args[1]), id, qs)
	if err != nil {
		log.Fatalf("hermex-admin: update-user-quick-step: %v", err)
	}
	printCLIJSON(out)
}

func runDeleteUserQuickStep(c *cmdContext) {
	id, err := parsePositiveCLIID(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: delete-user-quick-step: %v", err)
	}
	if err := c.mailboxStore().DeleteQuickStep(cliLookupUserMaildir(c, c.args[1]), id); err != nil {
		log.Fatalf("hermex-admin: delete-user-quick-step: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": id})
}

func runListUserCategories(c *cmdContext) {
	l, found, err := c.mailboxStore().GetCategoryList(cliLookupUserMaildir(c, c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: list-user-categories: %v", err)
	}
	if !found {
		printCLIJSON([]oxcfg.Category{})
		return
	}
	printCLIJSON(l.Categories)
}

func runSetUserCategories(c *cmdContext) {
	l, err := parseCLICategoriesFlag(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-user-categories: %v", err)
	}
	if err := c.mailboxStore().SetCategoryList(cliLookupUserMaildir(c, c.args[1]), l); err != nil {
		log.Fatalf("hermex-admin: set-user-categories: %v", err)
	}
	printCLIJSON(l.Categories)
}
