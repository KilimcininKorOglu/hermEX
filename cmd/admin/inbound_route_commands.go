package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/webhooks"
)

var inboundRouteCommands = []command{
	{name: "list-inbound-routes", args: "", note: "list configured inbound mail-to-API routes (secrets redacted)", minArgs: 0, maxArgs: 0, run: runListInboundRoutes},
	{name: "show-inbound-route", args: "<id>", note: "show one inbound route by id (secrets redacted)", minArgs: 2, maxArgs: 2, run: runShowInboundRoute},
	{name: "create-inbound-route", args: "<domain> <name> <pattern> <url> [options]...", note: "create inbound route (--mode=copy|consume --template=generic|github_issue|jira_issue|linear_issue|erp_invoice --template-config=JSON --attach=metadata_only|signed_url|inline_base64 --auth=HDR --headers=HDRS --sender=P --subject=P --priority=N --skip-spam=on|off --require-attachment=on|off --stop=on|off --allow-internal=on|off)", minArgs: 5, maxArgs: 0, run: runCreateInboundRoute},
	{name: "update-inbound-route", args: "<id> [options]...", note: "update inbound route by id", minArgs: 2, maxArgs: 0, run: runUpdateInboundRoute},
	{name: "delete-inbound-route", args: "<id>", note: "delete inbound route and its deliveries/attachments", minArgs: 2, maxArgs: 2, run: runDeleteInboundRoute},
	{name: "rotate-inbound-route-secret", args: "<id> [grace-hours]", note: "rotate inbound route signing secret", minArgs: 2, maxArgs: 3, run: runRotateInboundRouteSecret},
	{name: "pause-inbound-route", args: "<id> [reason]", note: "pause inbound route delivery", minArgs: 2, maxArgs: 3, run: runPauseInboundRoute},
	{name: "resume-inbound-route", args: "<id>", note: "resume paused inbound route delivery", minArgs: 2, maxArgs: 2, run: runResumeInboundRoute},
	{name: "test-inbound-route", args: "<id>", note: "send synthetic test payload for inbound route", minArgs: 2, maxArgs: 2, run: runTestInboundRoute},
	{name: "simulate-inbound-route", args: "<id> <eml-path> [recipient]", note: "dry-run inbound route against an .eml file", minArgs: 3, maxArgs: 4, run: runSimulateInboundRoute},
	{name: "list-inbound-route-deliveries", args: "[route-id] [status]", note: "list inbound route deliveries", minArgs: 1, maxArgs: 3, run: runListInboundRouteDeliveries},
	{name: "replay-inbound-route-delivery", args: "<delivery-id>", note: "re-queue one inbound route delivery", minArgs: 2, maxArgs: 2, run: runReplayInboundRouteDelivery},
	{name: "replay-inbound-route-dead-letters", args: "<route-id>", note: "re-queue all dead-letter deliveries for a route", minArgs: 2, maxArgs: 2, run: runReplayInboundRouteDLQ},
	{name: "dispatch-inbound-routes", args: "[limit]", note: "run an immediate inbound route outbox dispatch sweep", minArgs: 1, maxArgs: 2, run: runDispatchInboundRoutes},
}

func init() {
	commands = append(commands, inboundRouteCommands...)
}

func redactCLIInboundRoute(r directory.InboundRoute) directory.InboundRoute {
	r.SecretSet = r.SecretSet || r.Secret != ""
	r.Secret = ""
	r.PrevSecret = ""
	r.AuthHeaderSet = r.AuthHeaderSet || strings.TrimSpace(r.AuthHeader) != ""
	r.AuthHeader = ""
	r.CustomHeadersSet = r.CustomHeadersSet || strings.TrimSpace(r.CustomHeaders) != ""
	r.CustomHeaders = ""
	return r
}

func printInboundJSON(v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: marshal json: %v", err)
	}
	outln(string(raw))
}

func runListInboundRoutes(c *cmdContext) {
	list, err := c.dir.ListInboundRoutes(true, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-inbound-routes: %v", err)
	}
	out := make([]directory.InboundRoute, len(list))
	for i := range list {
		out[i] = redactCLIInboundRoute(list[i])
	}
	printInboundJSON(out)
}

func runShowInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-inbound-route")
	r, found, err := c.dir.GetInboundRoute(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: show-inbound-route: found=%t err=%v", found, err)
	}
	printInboundJSON(redactCLIInboundRoute(r))
}

func applyInboundRouteFlag(arg string, r *directory.InboundRoute) error {
	if handled, err := applyInboundRouteStrFlag(arg, r); handled {
		return err
	}
	if handled, err := applyInboundRouteBoolFlag(arg, r); handled {
		return err
	}
	if v, ok := strings.CutPrefix(arg, "--priority="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		r.Priority = n
		return err
	}
	if v, ok := strings.CutPrefix(arg, "--max-attempts="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		r.MaxAttempts = n
		return err
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func applyInboundRouteStrFlag(arg string, r *directory.InboundRoute) (bool, error) {
	flags := []struct {
		prefix string
		dst    *string
	}{
		{"--name=", &r.Name},
		{"--pattern=", &r.RecipientPattern},
		{"--sender=", &r.SenderPattern},
		{"--subject=", &r.SubjectPattern},
		{"--mode=", &r.DeliveryMode},
		{"--url=", &r.TargetURL},
		{"--template=", &r.Template},
		{"--template-config=", &r.TemplateConfig},
		{"--attach=", &r.AttachmentMode},
		{"--auth=", &r.AuthHeader},
		{"--headers=", &r.CustomHeaders},
	}
	for i := range flags {
		if v, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			*flags[i].dst = v
			return true, nil
		}
	}
	return false, nil
}

func applyInboundRouteBoolFlag(arg string, r *directory.InboundRoute) (bool, error) {
	flags := []struct {
		prefix string
		dst    *bool
	}{
		{"--skip-spam=", &r.SkipSpam},
		{"--require-attachment=", &r.RequireAttachment},
		{"--stop=", &r.StopProcessing},
		{"--enabled=", &r.Enabled},
		{"--allow-internal=", &r.AllowInternal},
	}
	for i := range flags {
		if v, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseCLIBool(v)
			*flags[i].dst = b
			return true, err
		}
	}
	return false, nil
}

func runCreateInboundRoute(c *cmdContext) {
	domName := strings.ToLower(strings.TrimSpace(c.args[1]))
	domID, _, found, err := c.dir.DomainScope(domName)
	if err != nil || !found {
		log.Fatalf("hermex-admin: create-inbound-route: domain %q not found (err=%v)", domName, err)
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		log.Fatalf("hermex-admin: create-inbound-route: %v", err)
	}
	route := directory.InboundRoute{
		DomainID: domID, DomainName: domName, Name: c.args[2], RecipientPattern: c.args[3], TargetURL: c.args[4],
		DeliveryMode: directory.InboundDeliveryModeCopy, Template: directory.InboundTemplateGeneric,
		AttachmentMode: directory.InboundAttachMetadataOnly, SkipSpam: true, Enabled: true, Secret: sec,
	}
	for _, arg := range c.args[5:] {
		if fErr := applyInboundRouteFlag(arg, &route); fErr != nil {
			log.Fatalf("hermex-admin: create-inbound-route: %v", fErr)
		}
	}
	if vErr := inboundroute.ValidateRouteConfig(route); vErr != nil {
		log.Fatalf("hermex-admin: create-inbound-route: %v", vErr)
	}
	id, err := c.dir.CreateInboundRoute(route)
	if err != nil {
		log.Fatalf("hermex-admin: create-inbound-route: %v", err)
	}
	printInboundJSON(map[string]any{"id": id, "secret": sec})
}

func runUpdateInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-inbound-route")
	cur, found, err := c.dir.GetInboundRoute(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-inbound-route: found=%t err=%v", found, err)
	}
	for _, arg := range c.args[2:] {
		if fErr := applyInboundRouteFlag(arg, &cur); fErr != nil {
			log.Fatalf("hermex-admin: update-inbound-route: %v", fErr)
		}
	}
	if vErr := inboundroute.ValidateRouteConfig(cur); vErr != nil {
		log.Fatalf("hermex-admin: update-inbound-route: %v", vErr)
	}
	if _, err = c.dir.UpdateInboundRoute(cur); err != nil {
		log.Fatalf("hermex-admin: update-inbound-route: %v", err)
	}
	printInboundJSON(redactCLIInboundRoute(cur))
}

func runDeleteInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-inbound-route")
	ok, err := c.dir.DeleteInboundRoute(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-inbound-route: ok=%t err=%v", ok, err)
	}
	outf("deleted inbound route %d\n", id)
}

func runRotateInboundRouteSecret(c *cmdContext) {
	id := parseCLIID(c.args[1], "rotate-inbound-route-secret")
	grace := directory.DefaultWebhookSecretGraceHours
	if len(c.args) > 2 {
		n, err := strconv.Atoi(c.args[2])
		if err != nil || n <= 0 {
			log.Fatalf("hermex-admin: rotate-inbound-route-secret: invalid grace hours %q", c.args[2])
		}
		grace = n
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		log.Fatalf("hermex-admin: rotate-inbound-route-secret: %v", err)
	}
	exp := time.Now().Add(time.Duration(grace) * time.Hour).Unix()
	if ok, rErr := c.dir.RotateInboundRouteSecret(id, sec, exp); rErr != nil || !ok {
		log.Fatalf("hermex-admin: rotate-inbound-route-secret: ok=%t err=%v", ok, rErr)
	}
	printInboundJSON(map[string]any{"id": id, "secret": sec, "prev_expires_at": exp})
}

func runPauseInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "pause-inbound-route")
	reason := "paused via CLI"
	if len(c.args) > 2 {
		reason = c.args[2]
	}
	if ok, err := c.dir.SetInboundRoutePaused(id, true, reason); err != nil || !ok {
		log.Fatalf("hermex-admin: pause-inbound-route: ok=%t err=%v", ok, err)
	}
	outf("paused inbound route %d\n", id)
}

func runResumeInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "resume-inbound-route")
	if ok, err := c.dir.SetInboundRoutePaused(id, false, ""); err != nil || !ok {
		log.Fatalf("hermex-admin: resume-inbound-route: ok=%t err=%v", ok, err)
	}
	outf("resumed inbound route %d\n", id)
}

func runTestInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "test-inbound-route")
	route, found, err := c.dir.GetInboundRoute(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: test-inbound-route: found=%t err=%v", found, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	status, preview, tErr := inboundroute.SendTest(ctx, route, time.Now().Unix())
	if tErr != nil {
		log.Fatalf("hermex-admin: test-inbound-route: status=%d err=%v", status, tErr)
	}
	printInboundJSON(map[string]any{"status_code": status, "preview": preview, "ok": true})
}

func runSimulateInboundRoute(c *cmdContext) {
	id := parseCLIID(c.args[1], "simulate-inbound-route")
	route, found, err := c.dir.GetInboundRoute(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: simulate-inbound-route: found=%t err=%v", found, err)
	}
	raw, err := os.ReadFile(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: simulate-inbound-route: %v", err)
	}
	rcpt := route.RecipientPattern
	if len(c.args) > 3 {
		rcpt = c.args[3]
	}
	res, err := inboundroute.SimulateRoute(route, raw, "sender@example.com", rcpt, false, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: simulate-inbound-route: %v", err)
	}
	printInboundJSON(res)
}

func runListInboundRouteDeliveries(c *cmdContext) {
	flt := directory.InboundRouteDeliveryFilter{All: true, Limit: 100}
	if len(c.args) > 1 {
		flt.RouteID = parseCLIID(c.args[1], "list-inbound-route-deliveries")
	}
	if len(c.args) > 2 {
		flt.Status = c.args[2]
	}
	list, err := c.dir.ListInboundRouteDeliveries(flt)
	if err != nil {
		log.Fatalf("hermex-admin: list-inbound-route-deliveries: %v", err)
	}
	printInboundJSON(list)
}

func runReplayInboundRouteDelivery(c *cmdContext) {
	id := parseCLIID(c.args[1], "replay-inbound-route-delivery")
	if ok, err := c.dir.ReplayInboundRouteDelivery(id, time.Now().Unix()); err != nil || !ok {
		log.Fatalf("hermex-admin: replay-inbound-route-delivery: ok=%t err=%v", ok, err)
	}
	outf("replayed inbound route delivery %d\n", id)
}

func runReplayInboundRouteDLQ(c *cmdContext) {
	id := parseCLIID(c.args[1], "replay-inbound-route-dead-letters")
	count, err := c.dir.ReplayInboundRouteDeadLetters(id, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: replay-inbound-route-dead-letters: %v", err)
	}
	outf("replayed %d dead-letter deliveries for inbound route %d\n", count, id)
}

func runDispatchInboundRoutes(c *cmdContext) {
	limit := 50
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil || n <= 0 {
			log.Fatalf("hermex-admin: dispatch-inbound-routes: invalid limit %q", c.args[1])
		}
		limit = n
	}
	rep, err := inboundroute.DispatchDue(context.Background(), c.dir, limit, 4, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: dispatch-inbound-routes: %v", err)
	}
	printInboundJSON(rep)
}
