package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

const (
	displayTypeRoom      = 7
	displayTypeEquipment = 8
)

var groupCommands = []command{
	{
		name:    "list-aliases",
		args:    "[domain]",
		note:    "list mail aliases, optionally filtered by domain",
		minArgs: 1, maxArgs: 2,
		run: runListAliases,
	},
	{
		name:    "delete-alias",
		args:    "<alias>",
		note:    "delete an alias mapping",
		minArgs: 2, maxArgs: 2,
		run: runDeleteAlias,
	},
	{
		name:    "list-mlists",
		args:    "[domain]",
		note:    "list distribution lists, optionally filtered by domain",
		minArgs: 1, maxArgs: 2,
		run: runListMLists,
	},
	{
		name:    "create-mlist",
		args:    "<email> <name> [--type=0|2|3|dynamic] [--privilege=N] [--filter=<json>] [--expr=<expr>] [--department=V] [--office=V] [--title=V] [--company=V] [--domain=V] [--match=all|any] [--exclude=a,b] [--include-shared] [--include-rooms]",
		note:    "create a new distribution list or dynamic group",
		minArgs: 3, maxArgs: 16,
		run: runCreateMList,
	},
	{
		name:    "set-mlist-filter",
		args:    "<email> [--filter=<json>] [--expr=<expr>] [--department=V] [--office=V] [--title=V] [--company=V] [--domain=V] [--match=all|any] [--exclude=a,b] [--include-shared] [--include-rooms]",
		note:    "update the query filter of a dynamic distribution group",
		minArgs: 2, maxArgs: 13,
		run: runSetMListFilter,
	},
	{
		name:    "preview-mlist-filter",
		args:    "<domain> [--filter=<json>] [--expr=<expr>] [--department=V] [--office=V] [--title=V] [--company=V] [--domain=V] [--match=all|any] [--exclude=a,b] [--include-shared] [--include-rooms]",
		note:    "preview live matching members for a dynamic distribution group filter",
		minArgs: 2, maxArgs: 13,
		run: runPreviewMListFilter,
	},
	{
		name:    "show-mlist",
		args:    "<email>",
		note:    "show distribution list details, members, and senders",
		minArgs: 2, maxArgs: 2,
		run: runShowMList,
	},
	{
		name:    "set-mlist-members",
		args:    "<email> <members>...",
		note:    "update distribution list members ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetMListMembers,
	},
	{
		name:    "set-mlist-senders",
		args:    "<email> <senders>...",
		note:    "update authorized senders for list ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetMListSenders,
	},
	{
		name:    "set-mlist-owner",
		args:    "<email> <owner|none>",
		note:    "set or clear the owner of a distribution list",
		minArgs: 3, maxArgs: 3,
		run: runSetMListOwner,
	},
	{
		name:    "set-mlist-mailtip",
		args:    "<email> <text|none>",
		note:    "set or clear the custom MailTip of a distribution list",
		minArgs: 3, maxArgs: 3,
		run: runSetMListMailTip,
	},
	{
		name:    "set-mlist-moderation",
		args:    "<email> <on|off> [moderators]...",
		note:    "enable or disable moderation on a distribution list",
		minArgs: 3, maxArgs: 0,
		run: runSetMListModeration,
	},
	{
		name:    "delete-mlist",
		args:    "<email>",
		note:    "delete a distribution list",
		minArgs: 2, maxArgs: 2,
		run: runDeleteMList,
	},
	{
		name:    "list-rooms",
		note:    "list conference rooms and resources",
		minArgs: 0, maxArgs: 0,
		run: runListRooms,
	},
	{
		name:    "create-room",
		args:    "<email> <name> <capacity> [--equipment]",
		note:    "create a conference room or equipment resource mailbox",
		minArgs: 4, maxArgs: 5,
		run: runCreateRoom,
	},
	{
		name:    "delete-room",
		args:    "<email>",
		note:    "delete a conference room or resource mailbox",
		minArgs: 2, maxArgs: 2,
		run: runDeleteRoom,
	},
}

func init() {
	commands = append(commands, groupCommands...)
}

func runListAliases(c *cmdContext) {
	aliases, err := c.dir.ListAliases()
	if err != nil {
		log.Fatalf("hermex-admin: list-aliases: %v", err)
	}
	filterDomain := ""
	if len(c.args) > 1 {
		filterDomain = strings.ToLower(c.args[1])
	}
	printAliasList(aliases, filterDomain)
}

func printAliasList(aliases []directory.AliasInfo, filterDomain string) {
	var filtered []directory.AliasInfo
	for idx := range aliases {
		a := aliases[idx]
		if filterDomain == "" || strings.HasSuffix(strings.ToLower(a.Alias), "@"+filterDomain) {
			filtered = append(filtered, a)
		}
	}
	if len(filtered) == 0 {
		outln("no aliases found")
		return
	}
	outf("%-6s %-35s %-35s\n", "ID", "ALIAS", "TARGET")
	for idx := range filtered {
		a := filtered[idx]
		outf("%-6d %-35s %-35s\n", a.ID, a.Alias, a.Main)
	}
}

func runDeleteAlias(c *cmdContext) {
	alias := c.args[1]
	res, err := c.dir.DeleteAlias(alias)
	if err != nil {
		log.Fatalf("hermex-admin: delete-alias: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-alias: alias %q not found", alias)
	}
	outf("alias %s deleted\n", alias)
}

func runListMLists(c *cmdContext) {
	var lists []directory.MListInfo
	var err error
	if len(c.args) > 1 {
		domID, resErr := resolveDomainID(c.dir, c.args[1])
		if resErr != nil {
			log.Fatalf("hermex-admin: list-mlists: %v", resErr)
		}
		lists, err = c.dir.ListMListsInDomain(domID)
	} else {
		lists, err = c.dir.ListMLists()
	}
	if err != nil {
		log.Fatalf("hermex-admin: list-mlists: %v", err)
	}
	printMListTable(lists)
}

func printMListTable(lists []directory.MListInfo) {
	if len(lists) == 0 {
		outln("no distribution lists found")
		return
	}
	outf("%-6s %-35s %-30s %-8s\n", "ID", "ADDRESS", "OWNER", "LDAP")
	for idx := range lists {
		l := lists[idx]
		outf("%-6d %-35s %-30s %-8t\n", l.ID, l.Listname, l.Owner, l.LDAPMastered)
	}
}

func parseMListTypeArg(raw string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "normal":
		return directory.MListTypeNormal, nil
	case "2", "domain":
		return directory.MListTypeDomain, nil
	case "3", "dynamic":
		return directory.MListTypeDynamic, nil
	default:
		return 0, fmt.Errorf("invalid type %q (must be 0, 2, 3, normal, domain, or dynamic)", raw)
	}
}

func parseDynamicFilterArgs(args []string) (directory.DynamicGroupFilter, error) {
	var f directory.DynamicGroupFilter
	for i := range args {
		if err := applyDynamicFilterFlag(args[i], &f); err != nil {
			return f, err
		}
	}
	return directory.NormalizeDynamicGroupFilter(f), nil
}

func applyDynamicFilterFlag(arg string, f *directory.DynamicGroupFilter) error {
	if val, ok := strings.CutPrefix(arg, "--filter="); ok {
		return json.Unmarshal([]byte(val), f)
	}
	if val, ok := strings.CutPrefix(arg, "--expr="); ok {
		f.Expression = val
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--match="); ok {
		f.MatchMode = val
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--exclude="); ok {
		f.ExcludeAddresses = strings.Fields(strings.ReplaceAll(val, ",", " "))
		return nil
	}
	if arg == "--include-shared" {
		f.IncludeShared = true
		return nil
	}
	if arg == "--include-rooms" {
		f.IncludeRooms = true
		return nil
	}
	return applyDynamicRuleFlag(arg, f)
}

func applyDynamicRuleFlag(arg string, f *directory.DynamicGroupFilter) error {
	flags := []struct {
		prefix string
		field  string
	}{
		{"--department=", "department"},
		{"--office=", "office"},
		{"--title=", "title"},
		{"--company=", "company"},
		{"--domain=", "domain"},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			f.Rules = append(f.Rules, directory.DynamicFilterRule{
				Field: flags[i].field, Operator: "equals", Value: val,
			})
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func splitCreateMListArgs(args []string) (int, int, []string, error) {
	listType, listPriv := 0, 0
	var filterArgs []string
	for i := range args {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--type="):
			t, err := parseMListTypeArg(strings.TrimPrefix(a, "--type="))
			if err != nil {
				return 0, 0, nil, err
			}
			listType = t
		case strings.HasPrefix(a, "--privilege="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--privilege="))
			if err != nil {
				return 0, 0, nil, fmt.Errorf("invalid privilege %q", a)
			}
			listPriv = n
		default:
			filterArgs = append(filterArgs, a)
		}
	}
	return listType, listPriv, filterArgs, nil
}

func runCreateMList(c *cmdContext) {
	email, name := c.args[1], c.args[2]
	listType, listPriv, filterArgs, err := splitCreateMListArgs(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: create-mlist: %v", err)
	}
	var id int64
	if listType == directory.MListTypeDynamic {
		filter, fErr := parseDynamicFilterArgs(filterArgs)
		if fErr != nil {
			log.Fatalf("hermex-admin: create-mlist: %v", fErr)
		}
		id, err = c.dir.CreateDynamicMList(email, listPriv, filter)
	} else {
		if len(filterArgs) > 0 {
			log.Fatalf("hermex-admin: create-mlist: unexpected option %q", filterArgs[0])
		}
		id, err = c.dir.CreateMList(email, listType, listPriv)
	}
	if err != nil {
		log.Fatalf("hermex-admin: create-mlist: %v", err)
	}
	if displayName := strings.TrimSpace(name); displayName != "" {
		found, pErr := c.dir.SetUserProperties(email, map[uint32]string{uint32(mapi.PrDisplayName): displayName})
		if pErr != nil || !found {
			log.Fatalf("hermex-admin: create-mlist: set display name: %v (found=%t)", pErr, found)
		}
	}
	outf("distribution list %s created (ID %d, type: %s, name: %q)\n", email, id, mlistTypeLabelCLI(listType), name)
}

func runSetMListFilter(c *cmdContext) {
	email := c.args[1]
	filter, err := parseDynamicFilterArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-filter: %v", err)
	}
	existed, err := c.dir.SetDynamicMListFilter(email, filter)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-filter: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-filter: list %q not found", email)
	}
	outf("dynamic filter updated for %s\n", email)
}

func runPreviewMListFilter(c *cmdContext) {
	domain := c.args[1]
	filter, err := parseDynamicFilterArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: preview-mlist-filter: %v", err)
	}
	members, err := c.dir.PreviewDynamicMListFilter(domain, filter)
	if err != nil {
		log.Fatalf("hermex-admin: preview-mlist-filter: %v", err)
	}
	outf("Matching members (%d):\n", len(members))
	for i := range members {
		outf("  - %s\n", members[i])
	}
}

func mlistTypeLabelCLI(t int) string {
	switch t {
	case directory.MListTypeDomain:
		return "domain"
	case directory.MListTypeDynamic:
		return "dynamic"
	default:
		return "normal"
	}
}

func mlistPrivLabelCLI(p int) string {
	switch p {
	case 1:
		return "members"
	case 2:
		return "domain"
	case 3:
		return "specified"
	case 4:
		return "announce"
	default:
		return "anyone"
	}
}

func findMListByAddr(dir *directory.SQLDirectory, email string) (directory.MListInfo, bool, error) {
	lists, err := dir.ListMLists()
	if err != nil {
		return directory.MListInfo{}, false, err
	}
	for idx := range lists {
		if strings.EqualFold(lists[idx].Listname, email) {
			return lists[idx], true, nil
		}
	}
	return directory.MListInfo{}, false, nil
}

func runShowMList(c *cmdContext) {
	email := c.args[1]
	info, found, err := findMListByAddr(c.dir, email)
	if err != nil {
		log.Fatalf("hermex-admin: show-mlist: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-mlist: list %q not found", email)
	}
	var members []string
	if info.ListType != directory.MListTypeNormal {
		var found bool
		members, found, err = c.dir.BrowseMListMembers(info.Listname)
		if err != nil || !found {
			log.Fatalf("hermex-admin: show-mlist: evaluate members: err=%v found=%t", err, found)
		}
	} else {
		members, err = c.dir.ListMembers(info.Listname)
		if err != nil {
			log.Fatalf("hermex-admin: show-mlist: list members: %v", err)
		}
	}
	senders, err := c.dir.ListSpecifieds(info.Listname)
	if err != nil {
		log.Fatalf("hermex-admin: show-mlist: list senders: %v", err)
	}
	printMListDetails(c.dir, info, members, senders)
}

func printMListDetails(dir *directory.SQLDirectory, info directory.MListInfo, members, senders []string) {
	outf("Distribution List: %s (ID %d)\n", info.Listname, info.ID)
	if props, err := dir.GetUserProperties(info.Listname); err == nil && props[uint32(mapi.PrDisplayName)] != "" {
		outf("Display Name:      %s\n", props[uint32(mapi.PrDisplayName)])
	}
	outf("Type / Privilege:  %s / %s\n", mlistTypeLabelCLI(info.ListType), mlistPrivLabelCLI(info.ListPriv))
	outf("Owner:             %s\n", info.Owner)
	outf("LDAP Mastered:     %t\n", info.LDAPMastered)
	outf("Moderation:        %t\n", info.ModerationEnabled)
	if len(info.Moderators) > 0 {
		outf("Moderators:        %s\n", strings.Join(info.Moderators, ", "))
	}
	if info.CustomMailTip != "" {
		outf("Custom MailTip:    %s\n", info.CustomMailTip)
	}
	if info.DynamicFilter != nil {
		if raw, err := json.Marshal(info.DynamicFilter); err == nil {
			outf("Dynamic Filter:    %s\n", string(raw))
		}
	}
	outf("Members (%d):\n", len(members))
	for idx := range members {
		outf("  - %s\n", members[idx])
	}
	outf("Authorized Senders (%d):\n", len(senders))
	for idx := range senders {
		outf("  - %s\n", senders[idx])
	}
}

func runSetMListMembers(c *cmdContext) {
	email := c.args[1]
	members := cleanDelegateList(c.args[2:])
	existed, err := c.dir.SetMembers(email, members)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-members: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-members: list %q not found", email)
	}
	outf("members updated for %s (%d members)\n", email, len(members))
}

func runSetMListSenders(c *cmdContext) {
	email := c.args[1]
	senders := cleanDelegateList(c.args[2:])
	existed, err := c.dir.SetSpecifieds(email, senders)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-senders: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-senders: list %q not found", email)
	}
	outf("authorized senders updated for %s (%d senders)\n", email, len(senders))
}

func runSetMListOwner(c *cmdContext) {
	email, owner := c.args[1], strings.TrimSpace(c.args[2])
	if owner == "none" || owner == "clear" {
		owner = ""
	}
	existed, err := c.dir.SetMListOwner(email, owner)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-owner: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-owner: list %q not found", email)
	}
	if owner == "" {
		outf("owner cleared for %s\n", email)
		return
	}
	outf("owner for %s set to %s\n", email, owner)
}

func runSetMListMailTip(c *cmdContext) {
	email := c.args[1]
	tip := c.args[2]
	if strings.EqualFold(tip, "none") {
		tip = ""
	}
	existed, err := c.dir.SetMListMailTip(email, tip)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-mailtip: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-mailtip: list %q not found", email)
	}
	outf("mail tip for %s updated\n", email)
}

func runSetMListModeration(c *cmdContext) {
	email := c.args[1]
	enabled, err := parseOnOffFlag(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-moderation: %v", err)
	}
	mods := cleanDelegateList(c.args[3:])
	existed, err := c.dir.SetMListModeration(email, *enabled, mods)
	if err != nil {
		log.Fatalf("hermex-admin: set-mlist-moderation: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-mlist-moderation: list %q not found", email)
	}
	outf("moderation for %s set to %t\n", email, *enabled)
}

func runDeleteMList(c *cmdContext) {
	email := c.args[1]
	removed, err := c.dir.DeleteMList(email)
	if err != nil {
		log.Fatalf("hermex-admin: delete-mlist: %v", err)
	}
	if !removed {
		log.Fatalf("hermex-admin: delete-mlist: list %q not found", email)
	}
	outf("distribution list %s deleted\n", email)
}

func runListRooms(c *cmdContext) {
	rooms, err := c.dir.ListAllRooms()
	if err != nil {
		log.Fatalf("hermex-admin: list-rooms: %v", err)
	}
	if len(rooms) == 0 {
		outln("no rooms found")
		return
	}
	outf("%-35s %-30s %-8s\n", "EMAIL", "DISPLAY NAME", "CAPACITY")
	for idx := range rooms {
		r := rooms[idx]
		outf("%-35s %-30s %-8d\n", r.Address, r.DisplayName, r.Capacity)
	}
}

func runCreateRoom(c *cmdContext) {
	email, name, capStr := c.args[1], c.args[2], c.args[3]
	capacity, err := strconv.Atoi(capStr)
	if err != nil || capacity < 0 {
		log.Fatalf("hermex-admin: create-room: invalid capacity %q", capStr)
	}
	equipment := false
	if len(c.args) > 4 {
		if c.args[4] != "--equipment" {
			log.Fatalf("hermex-admin: create-room: unknown option %q", c.args[4])
		}
		equipment = true
	}
	maildir := c.cfg.MaildirFor(email)
	id, err := c.dir.CreateRoom(email, name, maildir, capacity, equipment)
	if err != nil {
		log.Fatalf("hermex-admin: create-room: %v", err)
	}
	outf("room %s (ID %d, equipment=%t) created\n", email, id, equipment)
}

func runDeleteRoom(c *cmdContext) {
	email := c.args[1]
	u, found, err := c.dir.GetUser(email)
	if err != nil {
		log.Fatalf("hermex-admin: delete-room: %v", err)
	}
	if !found || (u.DisplayType != displayTypeRoom && u.DisplayType != displayTypeEquipment) {
		log.Fatalf("hermex-admin: delete-room: resource %q not found", email)
	}
	res, err := c.dir.DeleteUser(email, true)
	if err != nil {
		log.Fatalf("hermex-admin: delete-room: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-room: room %q not found", email)
	}
	outf("room %s deleted\n", email)
}
