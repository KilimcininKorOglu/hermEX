package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/routingmatrix"
)

var routingMatrixCommands = []command{
	{name: "list-routing-rules", args: "[--domain-id=ID]", note: "list wildcard and regex recipient routing rules", minArgs: 1, maxArgs: 2, run: runListRoutingRules},
	{name: "create-routing-rule", args: "<domain-id> <name> [--priority=N] [--enabled=bool] [--domain-mode=exact|wildcard_single|wildcard_multi|regex] [--domain-pattern=PAT] [--local-mode=any|exact|glob|regex] [--local-pattern=PAT] [--sender-pattern=PAT] [--apply-to-existing=bool] [--delivery-mode=override|copy|consume] [--target-type=mailbox|mlist|inbound_webhook|relay|reject|drop] [--target-value=VAL] [--target-folder=PATH] [--inbound-route-id=ID] [--relay-priority=-9..9] [--reject-reason=TEXT] [--headers-json=JSON] [--stop=bool] [--note=TEXT]", note: "create a recipient routing matrix rule", minArgs: 3, maxArgs: 21, run: runCreateRoutingRule},
	{name: "update-routing-rule", args: "<id> [--name=TEXT] [--priority=N] [--enabled=bool] [--domain-mode=MODE] [--domain-pattern=PAT] [--local-mode=MODE] [--local-pattern=PAT] [--sender-pattern=PAT] [--apply-to-existing=bool] [--delivery-mode=MODE] [--target-type=TYPE] [--target-value=VAL] [--target-folder=PATH] [--inbound-route-id=ID] [--relay-priority=-9..9] [--reject-reason=TEXT] [--headers-json=JSON] [--stop=bool] [--note=TEXT]", note: "update a recipient routing matrix rule", minArgs: 2, maxArgs: 21, run: runUpdateRoutingRule},
	{name: "delete-routing-rule", args: "<id>", note: "delete a recipient routing matrix rule", minArgs: 2, maxArgs: 2, run: runDeleteRoutingRule},
	{name: "simulate-routing-rule", args: "<recipient> [--sender=EMAIL] [--existing=bool]", note: "dry-run evaluate recipient routing matrix rules", minArgs: 2, maxArgs: 4, run: runSimulateRoutingRule},
	{name: "list-routing-hits", args: "[--rule-id=ID] [--recipient=TEXT] [--limit=N]", note: "list recent routing matrix match events", minArgs: 1, maxArgs: 4, run: runListRoutingHits},
	{name: "routing-matrix-stats", args: "[--hours=N]", note: "show aggregated routing matrix statistics", minArgs: 1, maxArgs: 2, run: runRoutingMatrixStats},
}

func init() {
	commands = append(commands, routingMatrixCommands...)
}

func runListRoutingRules(c *cmdContext) {
	list, err := c.dir.ListRecipientRoutingRules(true, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-routing-rules: %v", err)
	}
	var domFilter int64
	for i := 1; i < len(c.args); i++ {
		if raw, ok := strings.CutPrefix(c.args[i], "--domain-id="); ok {
			id, pErr := strconv.ParseInt(raw, 10, 64)
			if pErr != nil || id <= 0 {
				log.Fatalf("hermex-admin: list-routing-rules: invalid --domain-id")
			}
			domFilter = id
		} else {
			log.Fatalf("hermex-admin: list-routing-rules: %v", errBadFlag(c.args[i]))
		}
	}
	if domFilter > 0 {
		filtered := make([]directory.RecipientRoutingRule, 0, len(list))
		for i := range list {
			if list[i].DomainID == domFilter {
				filtered = append(filtered, list[i])
			}
		}
		list = filtered
	}
	printCLIJSON(list)
}

func runCreateRoutingRule(c *cmdContext) {
	domID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || domID <= 0 {
		log.Fatalf("hermex-admin: create-routing-rule: invalid domain-id")
	}
	in := directory.RecipientRoutingRule{
		DomainID:        domID,
		Name:            c.args[2],
		Priority:        100,
		Enabled:         true,
		DomainMatchMode: directory.RoutingDomainModeExact,
		LocalMatchMode:  directory.RoutingLocalModeAny,
		LocalPattern:    "*",
		DeliveryMode:    directory.RoutingDeliveryOverride,
		StopProcessing:  true,
		AddHeadersJSON:  "{}",
	}
	if err := applyRoutingRuleFlags(&in, c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: create-routing-rule: %v", err)
	}
	saved, err := c.dir.CreateRecipientRoutingRule(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-routing-rule: %v", err)
	}
	printCLIJSON(saved)
}

func runUpdateRoutingRule(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-routing-rule: invalid id")
	}
	cur, found, err := c.dir.GetRecipientRoutingRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-routing-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-routing-rule: rule %d not found", id)
	}
	if err := applyRoutingRuleFlags(&cur, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-routing-rule: %v", err)
	}
	updated, ok, err := c.dir.UpdateRecipientRoutingRule(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-routing-rule: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: update-routing-rule: rule %d not found", id)
	}
	printCLIJSON(updated)
}

func applyRoutingRuleFlags(r *directory.RecipientRoutingRule, args []string) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return errBadFlag(args[i])
		}
		if err := applyOneRoutingRuleFlag(r, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneRoutingRuleFlag(r *directory.RecipientRoutingRule, k, v string) error {
	if handled, err := applyRoutingStringFlag(r, k, v); handled {
		return err
	}
	if handled, err := applyRoutingBoolFlag(r, k, v); handled {
		return err
	}
	return applyRoutingIntFlag(r, k, v)
}

func applyRoutingStringFlag(r *directory.RecipientRoutingRule, k, v string) (bool, error) {
	targets := map[string]*string{
		"--name":           &r.Name,
		"--domain-mode":    &r.DomainMatchMode,
		"--domain-pattern": &r.DomainPattern,
		"--local-mode":     &r.LocalMatchMode,
		"--local-pattern":  &r.LocalPattern,
		"--sender-pattern": &r.SenderPattern,
		"--delivery-mode":  &r.DeliveryMode,
		"--target-type":    &r.TargetType,
		"--target-value":   &r.TargetValue,
		"--target-folder":  &r.TargetFolder,
		"--reject-reason":  &r.RejectReason,
		"--headers-json":   &r.AddHeadersJSON,
		"--note":           &r.Note,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	if k == "--headers-json" {
		var tmp map[string]string
		if err := json.Unmarshal([]byte(v), &tmp); err != nil {
			return true, fmt.Errorf("invalid --headers-json: %w", err)
		}
	}
	*dst = v
	return true, nil
}

func applyRoutingBoolFlag(r *directory.RecipientRoutingRule, k, v string) (bool, error) {
	targets := map[string]*bool{
		"--enabled":           &r.Enabled,
		"--apply-to-existing": &r.ApplyToExisting,
		"--stop":              &r.StopProcessing,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true, err
	}
	*dst = b
	return true, nil
}

func applyRoutingIntFlag(r *directory.RecipientRoutingRule, k, v string) error {
	switch k {
	case "--priority":
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		r.Priority = n
		return nil
	case "--inbound-route-id":
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return err
		}
		r.TargetInboundRouteID = &id
		return nil
	case "--relay-priority":
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		r.RelayPriority = &n
		return nil
	default:
		return errBadFlag(k + "=" + v)
	}
}

func runDeleteRoutingRule(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-routing-rule: invalid id")
	}
	deleted, err := c.dir.DeleteRecipientRoutingRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-routing-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-routing-rule: rule %d not found", id)
	}
	outf("deleted routing rule %d\n", id)
}

func runSimulateRoutingRule(c *cmdContext) {
	rcpt := strings.ToLower(strings.TrimSpace(c.args[1]))
	_, dom, ok := strings.Cut(rcpt, "@")
	if !ok || dom == "" {
		log.Fatalf("hermex-admin: simulate-routing-rule: valid recipient email required")
	}
	sender := ""
	isExisting := false
	for i := 2; i < len(c.args); i++ {
		if v, has := strings.CutPrefix(c.args[i], "--sender="); has {
			sender = v
		} else if v, has := strings.CutPrefix(c.args[i], "--existing="); has {
			b, err := strconv.ParseBool(v)
			if err != nil {
				log.Fatalf("hermex-admin: simulate-routing-rule: %v", err)
			}
			isExisting = b
		} else {
			log.Fatalf("hermex-admin: simulate-routing-rule: %v", errBadFlag(c.args[i]))
		}
	}
	rules, err := c.dir.ListActiveRecipientRoutingRulesForDomain(dom)
	if err != nil {
		log.Fatalf("hermex-admin: simulate-routing-rule: %v", err)
	}
	matches := routingmatrix.Evaluate(rules, routingmatrix.EvalInput{Recipient: rcpt, Sender: sender, IsExisting: isExisting})
	printCLIJSON(map[string]any{"recipient": rcpt, "sender": sender, "matched": len(matches) > 0, "matches": matches})
}

func runListRoutingHits(c *cmdContext) {
	f := directory.RecipientRoutingHitFilter{AllScopes: true, Limit: 100}
	for i := 1; i < len(c.args); i++ {
		if err := applyRoutingHitFlag(&f, c.args[i]); err != nil {
			log.Fatalf("hermex-admin: list-routing-hits: %v", err)
		}
	}
	hits, err := c.dir.ListRecipientRoutingHits(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-routing-hits: %v", err)
	}
	printCLIJSON(hits)
}

func applyRoutingHitFlag(f *directory.RecipientRoutingHitFilter, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return errBadFlag(arg)
	}
	switch k {
	case "--rule-id":
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return errBadFlag(arg)
		}
		f.RuleID = id
	case "--recipient":
		f.Recipient = strings.TrimSpace(v)
	case "--limit":
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 500 {
			return errBadFlag(arg)
		}
		f.Limit = n
	default:
		return errBadFlag(arg)
	}
	return nil
}

func runRoutingMatrixStats(c *cmdContext) {
	hours := 24
	for i := 1; i < len(c.args); i++ {
		if raw, ok := strings.CutPrefix(c.args[i], "--hours="); ok {
			h, err := strconv.Atoi(raw)
			if err != nil || h <= 0 || h > 8760 {
				log.Fatalf("hermex-admin: routing-matrix-stats: invalid --hours")
			}
			hours = h
		} else {
			log.Fatalf("hermex-admin: routing-matrix-stats: %v", errBadFlag(c.args[i]))
		}
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Unix()
	stats, err := c.dir.GetRecipientRoutingStats(true, nil, since)
	if err != nil {
		log.Fatalf("hermex-admin: routing-matrix-stats: %v", err)
	}
	printCLIJSON(stats)
}
