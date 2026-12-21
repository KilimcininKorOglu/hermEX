package main

import (
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var abpHABCommands = []command{
	{name: "list-abps", args: "", note: "list Address Book Policies", minArgs: 0, maxArgs: 0, run: runListABPs},
	{name: "create-abp", args: "<name> <scope-type> <scope-id> [--enabled=bool] [--gal-domains=CSV] [--gal-depts=CSV] [--gal-offices=CSV] [--gal-companies=CSV] [--gal-filter=EXPR] [--room-domains=CSV] [--room-depts=CSV] [--room-offices=CSV] [--room-filter=EXPR] [--block-cross-fb=bool] [--note=TEXT]", note: "create an Address Book Policy", minArgs: 4, maxArgs: 16, run: runCreateABP},
	{name: "update-abp", args: "<id> [--name=TEXT] [--scope-type=TYPE] [--scope-id=ID] [--enabled=bool] [--gal-domains=CSV] [--gal-depts=CSV] [--gal-offices=CSV] [--gal-companies=CSV] [--gal-filter=EXPR] [--room-domains=CSV] [--room-depts=CSV] [--room-offices=CSV] [--room-filter=EXPR] [--block-cross-fb=bool] [--note=TEXT]", note: "update an Address Book Policy", minArgs: 2, maxArgs: 17, run: runUpdateABP},
	{name: "delete-abp", args: "<id>", note: "delete an Address Book Policy", minArgs: 2, maxArgs: 2, run: runDeleteABP},
	{name: "preview-abp", args: "<id>", note: "preview GAL and rooms visible under an ABP", minArgs: 2, maxArgs: 2, run: runPreviewABP},
	{name: "set-domain-default-abp", args: "<domain-id> <abp-id>", note: "set a domain default ABP", minArgs: 3, maxArgs: 3, run: runSetDomainDefaultABP},
	{name: "assign-user-abp", args: "<email> <abp-id>", note: "assign an explicit ABP to a user", minArgs: 3, maxArgs: 3, run: runAssignUserABP},
	{name: "clear-user-abp", args: "<email>", note: "clear a user's explicit ABP assignment", minArgs: 2, maxArgs: 2, run: runClearUserABP},
	{name: "list-hab-groups", args: "", note: "list Hierarchical Address Book nodes", minArgs: 0, maxArgs: 0, run: runListHABGroups},
	{name: "create-hab-group", args: "<name> <scope-type> <scope-id> [--parent-id=ID] [--email=ADDR] [--auto-dept=DEPT] [--seniority=N] [--description=TEXT] [--enabled=bool]", note: "create an HAB department node", minArgs: 4, maxArgs: 10, run: runCreateHABGroup},
	{name: "delete-hab-group", args: "<id>", note: "delete an HAB department node", minArgs: 2, maxArgs: 2, run: runDeleteHABGroup},
	{name: "set-hab-members", args: "<group-id> <emails-csv>", note: "replace explicit members on an HAB node", minArgs: 3, maxArgs: 3, run: runSetHABMembers},
	{name: "set-user-hierarchy", args: "<email> <manager-email> [--seniority=N]", note: "set a user's manager and SeniorityIndex", minArgs: 3, maxArgs: 4, run: runSetUserHierarchy},
	{name: "show-hab-tree", args: "<caller-email>", note: "show the ABP-filtered HAB tree and Org Chart", minArgs: 2, maxArgs: 2, run: runShowHABTree},
}

func init() {
	commands = append(commands, abpHABCommands...)
}

func runListABPs(c *cmdContext) {
	list, err := c.dir.ListAddressBookPolicies("", 0)
	if err != nil {
		log.Fatalf("hermex-admin: list-abps: %v", err)
	}
	printCLIJSON(list)
}

func runCreateABP(c *cmdContext) {
	scopeID, err := strconv.ParseInt(c.args[3], 10, 64)
	if err != nil || scopeID <= 0 {
		log.Fatalf("hermex-admin: create-abp: invalid scope-id")
	}
	in := directory.AddressBookPolicyInput{Name: c.args[1], ScopeType: c.args[2], ScopeID: scopeID, Enabled: true}
	if err := applyABPFlags(&in, c.args[4:]); err != nil {
		log.Fatalf("hermex-admin: create-abp: %v", err)
	}
	id, err := c.dir.CreateAddressBookPolicy(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-abp: %v", err)
	}
	saved, found, err := c.dir.GetAddressBookPolicy(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: create-abp: reload failed")
	}
	printCLIJSON(saved)
}

func runUpdateABP(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-abp: invalid id")
	}
	cur, found, err := c.dir.GetAddressBookPolicy(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-abp: policy not found")
	}
	in := abpInputFromPolicy(cur)
	if err := applyABPFlags(&in, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-abp: %v", err)
	}
	if _, err := c.dir.UpdateAddressBookPolicy(id, in); err != nil {
		log.Fatalf("hermex-admin: update-abp: %v", err)
	}
	saved, found, err := c.dir.GetAddressBookPolicy(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-abp: reload failed")
	}
	printCLIJSON(saved)
}

func abpInputFromPolicy(p directory.AddressBookPolicy) directory.AddressBookPolicyInput {
	return directory.AddressBookPolicyInput{
		Name: p.Name, ScopeType: p.ScopeType, ScopeID: p.ScopeID, Enabled: p.Enabled,
		GALDomains: p.GALDomains, GALDepartments: p.GALDepartments, GALOffices: p.GALOffices,
		GALCompanies: p.GALCompanies, GALFilterExpr: p.GALFilterExpr,
		RoomDomains: p.RoomDomains, RoomDepartments: p.RoomDepartments, RoomOffices: p.RoomOffices,
		RoomFilterExpr: p.RoomFilterExpr, BlockCrossABPFreeBusy: p.BlockCrossABPFreeBusy, Note: p.Note,
	}
}

func applyABPFlags(in *directory.AddressBookPolicyInput, args []string) error {
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return errBadFlag(arg)
		}
		if err := applyOneABPFlag(in, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneABPFlag(in *directory.AddressBookPolicyInput, k, v string) error {
	switch k {
	case "--name":
		in.Name = v
	case "--scope-type":
		in.ScopeType = v
	case "--scope-id":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return err
		}
		in.ScopeID = n
	case "--enabled":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		in.Enabled = b
	case "--block-cross-fb":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		in.BlockCrossABPFreeBusy = b
	default:
		return applyABPFilterFlag(in, k, v)
	}
	return nil
}

func applyABPFilterFlag(in *directory.AddressBookPolicyInput, k, v string) error {
	if applyABPGALFilterFlag(in, k, v) {
		return nil
	}
	return applyABPRoomFilterFlag(in, k, v)
}

func applyABPGALFilterFlag(in *directory.AddressBookPolicyInput, k, v string) bool {
	switch k {
	case "--gal-domains":
		in.GALDomains = splitCSVArg(v)
	case "--gal-depts":
		in.GALDepartments = splitCSVArg(v)
	case "--gal-offices":
		in.GALOffices = splitCSVArg(v)
	case "--gal-companies":
		in.GALCompanies = splitCSVArg(v)
	case "--gal-filter":
		in.GALFilterExpr = v
	default:
		return false
	}
	return true
}

func applyABPRoomFilterFlag(in *directory.AddressBookPolicyInput, k, v string) error {
	switch k {
	case "--room-domains":
		in.RoomDomains = splitCSVArg(v)
	case "--room-depts":
		in.RoomDepartments = splitCSVArg(v)
	case "--room-offices":
		in.RoomOffices = splitCSVArg(v)
	case "--room-filter":
		in.RoomFilterExpr = v
	case "--note":
		in.Note = v
	default:
		return errBadFlag(k + "=" + v)
	}
	return nil
}

func runDeleteABP(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-abp: invalid id")
	}
	deleted, err := c.dir.DeleteAddressBookPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-abp: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": deleted, "id": id})
}

func runPreviewABP(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: preview-abp: invalid id")
	}
	prev, err := c.dir.PreviewABP(id)
	if err != nil {
		log.Fatalf("hermex-admin: preview-abp: %v", err)
	}
	printCLIJSON(prev)
}

func runSetDomainDefaultABP(c *cmdContext) {
	domID, err1 := strconv.ParseInt(c.args[1], 10, 64)
	abpID, err2 := strconv.ParseInt(c.args[2], 10, 64)
	if err1 != nil || err2 != nil || domID <= 0 || abpID <= 0 {
		log.Fatalf("hermex-admin: set-domain-default-abp: invalid id")
	}
	if err := c.dir.SetDomainDefaultABP(domID, abpID); err != nil {
		log.Fatalf("hermex-admin: set-domain-default-abp: %v", err)
	}
	printCLIJSON(map[string]any{"domain_id": domID, "abp_id": abpID})
}

func runAssignUserABP(c *cmdContext) {
	abpID, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || abpID <= 0 {
		log.Fatalf("hermex-admin: assign-user-abp: invalid abp-id")
	}
	if err := c.dir.AssignUserABP(c.args[1], abpID); err != nil {
		log.Fatalf("hermex-admin: assign-user-abp: %v", err)
	}
	printCLIJSON(map[string]any{"username": c.args[1], "abp_id": abpID})
}

func runClearUserABP(c *cmdContext) {
	if err := c.dir.ClearUserABP(c.args[1]); err != nil {
		log.Fatalf("hermex-admin: clear-user-abp: %v", err)
	}
	printCLIJSON(map[string]any{"cleared": true, "username": c.args[1]})
}

func runListHABGroups(c *cmdContext) {
	list, err := c.dir.ListHABGroups("", 0)
	if err != nil {
		log.Fatalf("hermex-admin: list-hab-groups: %v", err)
	}
	printCLIJSON(list)
}

func runCreateHABGroup(c *cmdContext) {
	scopeID, err := strconv.ParseInt(c.args[3], 10, 64)
	if err != nil || scopeID <= 0 {
		log.Fatalf("hermex-admin: create-hab-group: invalid scope-id")
	}
	in := directory.HABGroupInput{Name: c.args[1], ScopeType: c.args[2], ScopeID: scopeID, Enabled: true}
	if err := applyHABGroupFlags(&in, c.args[4:]); err != nil {
		log.Fatalf("hermex-admin: create-hab-group: %v", err)
	}
	id, err := c.dir.CreateHABGroup(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-hab-group: %v", err)
	}
	saved, found, err := c.dir.GetHABGroup(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: create-hab-group: reload failed")
	}
	printCLIJSON(saved)
}

func applyHABGroupFlags(in *directory.HABGroupInput, args []string) error {
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return errBadFlag(arg)
		}
		if err := applyOneHABGroupFlag(in, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneHABGroupFlag(in *directory.HABGroupInput, k, v string) error {
	switch k {
	case "--parent-id":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return err
		}
		in.ParentID = &n
	case "--email":
		in.Email = v
	case "--auto-dept":
		in.AutoDepartment = v
	case "--seniority":
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		in.SeniorityIndex = n
	case "--description":
		in.Description = v
	case "--enabled":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		in.Enabled = b
	default:
		return errBadFlag(k + "=" + v)
	}
	return nil
}

func runDeleteHABGroup(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-hab-group: invalid id")
	}
	deleted, err := c.dir.DeleteHABGroup(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-hab-group: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": deleted, "id": id})
}

func runSetHABMembers(c *cmdContext) {
	gid, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || gid <= 0 {
		log.Fatalf("hermex-admin: set-hab-members: invalid group-id")
	}
	emails := splitCSVArg(c.args[2])
	members := make([]directory.HABMemberInput, 0, len(emails))
	for _, em := range emails {
		members = append(members, directory.HABMemberInput{Email: em})
	}
	if err := c.dir.SetHABGroupMembers(gid, members); err != nil {
		log.Fatalf("hermex-admin: set-hab-members: %v", err)
	}
	printCLIJSON(map[string]any{"group_id": gid, "count": len(members)})
}

func runSetUserHierarchy(c *cmdContext) {
	sen := 0
	for _, arg := range c.args[3:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || k != "--seniority" {
			log.Fatalf("hermex-admin: set-user-hierarchy: %v", errBadFlag(arg))
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			log.Fatalf("hermex-admin: set-user-hierarchy: invalid seniority")
		}
		sen = n
	}
	if err := c.dir.SetUserHierarchy(c.args[1], c.args[2], sen); err != nil {
		log.Fatalf("hermex-admin: set-user-hierarchy: %v", err)
	}
	printCLIJSON(map[string]any{"username": c.args[1], "manager_email": c.args[2], "seniority_index": sen})
}

func runShowHABTree(c *cmdContext) {
	tree, err := c.dir.BuildHABTree(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-hab-tree: %v", err)
	}
	printCLIJSON(tree)
}

func splitCSVArg(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}
