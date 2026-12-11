package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/webhooks"
)

var webhookCommands = []command{
	{
		name:    "list-webhook-events",
		note:    "list supported webhook event types and wildcard patterns",
		minArgs: 0, maxArgs: 0,
		run: runListWebhookEventsCLI,
	},
	{
		name:    "list-webhooks",
		note:    "list configured event webhook subscriptions (with secrets redacted)",
		minArgs: 0, maxArgs: 0,
		run: runListWebhooksCLI,
	},
	{
		name:    "show-webhook",
		args:    "<id>",
		note:    "show one webhook subscription by id (with secrets redacted)",
		minArgs: 2, maxArgs: 2,
		run: runShowWebhookCLI,
	},
	{
		name:    "create-webhook",
		args:    "[options]...",
		note:    "create an event webhook subscription (--name= --scope=global|domain --domain= --url= --events= --secret= --headers= --enabled= --allow-internal= --include-subject= --max-attempts=)",
		minArgs: 1, maxArgs: 0,
		run: runCreateWebhookCLI,
	},
	{
		name:    "update-webhook",
		args:    "<id> [options]...",
		note:    "update a webhook subscription by id",
		minArgs: 2, maxArgs: 0,
		run: runUpdateWebhookCLI,
	},
	{
		name:    "delete-webhook",
		args:    "<id>",
		note:    "delete a webhook subscription and its queued deliveries",
		minArgs: 2, maxArgs: 2,
		run: runDeleteWebhookCLI,
	},
	{
		name:    "rotate-webhook-secret",
		args:    "<id> [options]...",
		note:    "rotate webhook signing secret (--grace-hours=24)",
		minArgs: 2, maxArgs: 0,
		run: runRotateWebhookSecretCLI,
	},
	{
		name:    "pause-webhook",
		args:    "<id> [options]...",
		note:    "pause a webhook subscription (--reason=...)",
		minArgs: 2, maxArgs: 0,
		run: runPauseWebhookCLI,
	},
	{
		name:    "resume-webhook",
		args:    "<id>",
		note:    "resume a paused webhook subscription",
		minArgs: 2, maxArgs: 2,
		run: runResumeWebhookCLI,
	},
	{
		name:    "test-webhook",
		args:    "<id>",
		note:    "send an immediate synthetic webhook.test event",
		minArgs: 2, maxArgs: 2,
		run: runTestWebhookCLI,
	},
	{
		name:    "list-webhook-deliveries",
		args:    "[options]...",
		note:    "list outbox and dead-letter deliveries (--subscription-id= --status= --event-type= --limit=)",
		minArgs: 1, maxArgs: 0,
		run: runListWebhookDeliveriesCLI,
	},
	{
		name:    "replay-webhook-delivery",
		args:    "<id>",
		note:    "re-queue one webhook delivery for immediate dispatch",
		minArgs: 2, maxArgs: 2,
		run: runReplayWebhookDeliveryCLI,
	},
	{
		name:    "replay-webhook-dead-letters",
		args:    "<id>",
		note:    "re-queue all dead-letter deliveries for a subscription",
		minArgs: 2, maxArgs: 2,
		run: runReplayWebhookDeadLettersCLI,
	},
	{
		name:    "dispatch-webhooks",
		args:    "[options]...",
		note:    "run an immediate webhook outbox dispatch sweep (--limit=50)",
		minArgs: 1, maxArgs: 0,
		run: runDispatchWebhooksCLI,
	},
}

func init() {
	commands = append(commands, webhookCommands...)
}

func redactWebhookCLI(s directory.WebhookSubscription) directory.WebhookSubscription {
	s.SecretSet = s.SecretSet || s.Secret != ""
	s.Secret = ""
	s.PrevSecret = ""
	s.CustomHeadersSet = s.CustomHeadersSet || strings.TrimSpace(s.CustomHeaders) != ""
	s.CustomHeaders = ""
	return s
}

func runListWebhookEventsCLI(_ *cmdContext) {
	printCLIJSON(map[string]any{
		"events":   directory.AllWebhookEventTypes(),
		"patterns": directory.AllWebhookPatterns(),
	})
}

func runListWebhooksCLI(c *cmdContext) {
	subs, err := c.dir.ListWebhookSubscriptions(true, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-webhooks: %v", err)
	}
	for i := range subs {
		subs[i] = redactWebhookCLI(subs[i])
	}
	printCLIJSON(subs)
}

func runShowWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-webhook")
	sub, found, err := c.dir.GetWebhookSubscription(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-webhook: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-webhook: subscription %d not found", id)
	}
	printCLIJSON(redactWebhookCLI(sub))
}

type webhookCLIOpts struct {
	sub       directory.WebhookSubscription
	domainRef string
	clearHdrs bool
}

func runCreateWebhookCLI(c *cmdContext) {
	opts := webhookCLIOpts{
		sub: directory.WebhookSubscription{
			ScopeType:   directory.WebhookScopeGlobal,
			Enabled:     true,
			MaxAttempts: directory.DefaultWebhookMaxAttempts,
		},
	}
	for _, arg := range c.args[1:] {
		if err := applyWebhookFlag(arg, &opts); err != nil {
			log.Fatalf("hermex-admin: create-webhook: %v", err)
		}
	}
	resolveWebhookCLIDomain(c.dir, &opts)
	if opts.sub.Secret == "" {
		sec, err := webhooks.GenerateSecret()
		if err != nil {
			log.Fatalf("hermex-admin: create-webhook: generate secret: %v", err)
		}
		opts.sub.Secret = sec
	}
	if err := webhooks.ValidateSubscriptionConfig(opts.sub); err != nil {
		log.Fatalf("hermex-admin: create-webhook: %v", err)
	}
	id, err := c.dir.CreateWebhookSubscription(opts.sub)
	if err != nil {
		log.Fatalf("hermex-admin: create-webhook: %v", err)
	}
	opts.sub.ID = id
	printCLIJSON(map[string]any{
		"subscription": redactWebhookCLI(opts.sub),
		"secret":       opts.sub.Secret,
	})
}

func runUpdateWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-webhook")
	cur, found, err := c.dir.GetWebhookSubscription(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-webhook: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-webhook: subscription %d not found", id)
	}
	opts := webhookCLIOpts{sub: cur, domainRef: cur.DomainName}
	for _, arg := range c.args[2:] {
		if ferr := applyWebhookFlag(arg, &opts); ferr != nil {
			log.Fatalf("hermex-admin: update-webhook: %v", ferr)
		}
	}
	resolveWebhookCLIDomain(c.dir, &opts)
	if opts.clearHdrs {
		opts.sub.CustomHeaders = ""
		opts.sub.CustomHeadersSet = false
	}
	if verr := webhooks.ValidateSubscriptionConfig(opts.sub); verr != nil {
		log.Fatalf("hermex-admin: update-webhook: %v", verr)
	}
	if _, uerr := c.dir.UpdateWebhookSubscription(opts.sub); uerr != nil {
		log.Fatalf("hermex-admin: update-webhook: %v", uerr)
	}
	updated, ok, gerr := c.dir.GetWebhookSubscription(id)
	if gerr != nil || !ok {
		printCLIJSON(redactWebhookCLI(opts.sub))
		return
	}
	printCLIJSON(redactWebhookCLI(updated))
}

func resolveWebhookCLIDomain(dir *directory.SQLDirectory, opts *webhookCLIOpts) {
	if opts.sub.ScopeType == directory.WebhookScopeGlobal {
		if strings.TrimSpace(opts.domainRef) == "" {
			opts.sub.DomainID = 0
			opts.sub.DomainName = ""
			return
		}
		opts.sub.ScopeType = directory.WebhookScopeDomain
	}
	if opts.sub.ScopeType != directory.WebhookScopeDomain {
		log.Fatalf("hermex-admin: invalid --scope %q (want global or domain)", opts.sub.ScopeType)
	}
	domains, err := dir.ListDomains()
	if err != nil {
		log.Fatalf("hermex-admin: list domains: %v", err)
	}
	ref := strings.TrimSpace(opts.domainRef)
	for i := range domains {
		if strings.EqualFold(domains[i].Name, ref) || fmt.Sprintf("%d", domains[i].ID) == ref || (ref == "" && domains[i].ID == opts.sub.DomainID) {
			opts.sub.DomainID = domains[i].ID
			opts.sub.DomainName = domains[i].Name
			return
		}
	}
	log.Fatalf("hermex-admin: webhook domain %q not found", opts.domainRef)
}

func applyWebhookFlag(arg string, opts *webhookCLIOpts) error {
	if handled, err := applyWebhookStrFlag(arg, opts); handled || err != nil {
		return err
	}
	if handled, err := applyWebhookBoolFlag(arg, opts); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--max-attempts="); ok {
		return parseIntIntoCLI(val, &opts.sub.MaxAttempts, "max-attempts")
	}
	if arg == "--clear-headers" {
		opts.clearHdrs = true
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyWebhookStrFlag(arg string, opts *webhookCLIOpts) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		opts.sub.Name = strings.TrimSpace(strings.TrimPrefix(arg, "--name="))
	case strings.HasPrefix(arg, "--scope="):
		opts.sub.ScopeType = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--scope=")))
	case strings.HasPrefix(arg, "--domain="):
		opts.domainRef = strings.TrimSpace(strings.TrimPrefix(arg, "--domain="))
	case strings.HasPrefix(arg, "--url="):
		opts.sub.URL = strings.TrimSpace(strings.TrimPrefix(arg, "--url="))
	case strings.HasPrefix(arg, "--secret="):
		opts.sub.Secret = strings.TrimSpace(strings.TrimPrefix(arg, "--secret="))
		opts.sub.SecretSet = opts.sub.Secret != ""
	case strings.HasPrefix(arg, "--headers="):
		opts.sub.CustomHeaders = strings.TrimSpace(strings.TrimPrefix(arg, "--headers="))
		opts.sub.CustomHeadersSet = opts.sub.CustomHeaders != ""
	case strings.HasPrefix(arg, "--events="):
		opts.sub.Events = splitWebhookEventsCLI(strings.TrimPrefix(arg, "--events="))
	default:
		return false, nil
	}
	return true, nil
}

func applyWebhookBoolFlag(arg string, opts *webhookCLIOpts) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--enabled="), &opts.sub.Enabled)
	case strings.HasPrefix(arg, "--allow-internal="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--allow-internal="), &opts.sub.AllowInternal)
	case strings.HasPrefix(arg, "--include-subject="):
		return setBoolFromCLI(strings.TrimPrefix(arg, "--include-subject="), &opts.sub.IncludeSubject)
	default:
		return false, nil
	}
}

func splitWebhookEventsCLI(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func runDeleteWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-webhook")
	deleted, err := c.dir.DeleteWebhookSubscription(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-webhook: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-webhook: subscription %d not found", id)
	}
	outln(fmt.Sprintf("deleted webhook subscription %d", id))
}

func runRotateWebhookSecretCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "rotate-webhook-secret")
	graceHours := directory.DefaultWebhookSecretGraceHours
	for _, arg := range c.args[2:] {
		if val, ok := strings.CutPrefix(arg, "--grace-hours="); ok {
			if err := parseIntIntoCLI(val, &graceHours, "grace-hours"); err != nil {
				log.Fatalf("hermex-admin: rotate-webhook-secret: %v", err)
			}
			continue
		}
		log.Fatalf("hermex-admin: rotate-webhook-secret: unknown option %q", arg)
	}
	if graceHours < 0 {
		graceHours = 0
	}
	if graceHours > 168 {
		graceHours = 168
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		log.Fatalf("hermex-admin: rotate-webhook-secret: %v", err)
	}
	exp := time.Now().Unix() + int64(graceHours)*3600
	ok, rerr := c.dir.RotateWebhookSecret(id, sec, exp)
	if rerr != nil {
		log.Fatalf("hermex-admin: rotate-webhook-secret: %v", rerr)
	}
	if !ok {
		log.Fatalf("hermex-admin: rotate-webhook-secret: subscription %d not found", id)
	}
	printCLIJSON(map[string]any{"id": id, "secret": sec, "prev_expires_at": exp})
}

func runPauseWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "pause-webhook")
	reason := "paused by administrator"
	for _, arg := range c.args[2:] {
		if val, ok := strings.CutPrefix(arg, "--reason="); ok {
			reason = strings.TrimSpace(val)
			continue
		}
		log.Fatalf("hermex-admin: pause-webhook: unknown option %q", arg)
	}
	ok, err := c.dir.SetWebhookPaused(id, true, reason)
	if err != nil {
		log.Fatalf("hermex-admin: pause-webhook: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: pause-webhook: subscription %d not found", id)
	}
	outln(fmt.Sprintf("paused webhook subscription %d", id))
}

func runResumeWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "resume-webhook")
	ok, err := c.dir.SetWebhookPaused(id, false, "")
	if err != nil {
		log.Fatalf("hermex-admin: resume-webhook: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: resume-webhook: subscription %d not found", id)
	}
	outln(fmt.Sprintf("resumed webhook subscription %d", id))
}

func runTestWebhookCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "test-webhook")
	sub, found, err := c.dir.GetWebhookSubscription(id)
	if err != nil {
		log.Fatalf("hermex-admin: test-webhook: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: test-webhook: subscription %d not found", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, preview, serr := webhooks.SendTest(ctx, sub, time.Now().Unix())
	resp := map[string]any{"ok": serr == nil, "status_code": status, "response_preview": preview}
	if serr != nil {
		resp["error"] = serr.Error()
		printCLIJSON(resp)
		log.Fatalf("hermex-admin: test-webhook failed: %v", serr)
	}
	printCLIJSON(resp)
}

func runListWebhookDeliveriesCLI(c *cmdContext) {
	flt := directory.WebhookDeliveryFilter{All: true, Limit: 100}
	for _, arg := range c.args[1:] {
		if err := applyDeliveryFilterFlag(arg, &flt); err != nil {
			log.Fatalf("hermex-admin: list-webhook-deliveries: %v", err)
		}
	}
	list, err := c.dir.ListWebhookDeliveries(flt)
	if err != nil {
		log.Fatalf("hermex-admin: list-webhook-deliveries: %v", err)
	}
	printCLIJSON(list)
}

func applyDeliveryFilterFlag(arg string, flt *directory.WebhookDeliveryFilter) error {
	switch {
	case strings.HasPrefix(arg, "--subscription-id="):
		flt.SubscriptionID = parseCLIID(strings.TrimPrefix(arg, "--subscription-id="), "list-webhook-deliveries")
	case strings.HasPrefix(arg, "--status="):
		flt.Status = strings.TrimSpace(strings.TrimPrefix(arg, "--status="))
	case strings.HasPrefix(arg, "--event-type="):
		flt.EventType = strings.TrimSpace(strings.TrimPrefix(arg, "--event-type="))
	case strings.HasPrefix(arg, "--limit="):
		return parseIntIntoCLI(strings.TrimPrefix(arg, "--limit="), &flt.Limit, "limit")
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runReplayWebhookDeliveryCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "replay-webhook-delivery")
	ok, err := c.dir.ReplayWebhookDelivery(id, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: replay-webhook-delivery: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: replay-webhook-delivery: delivery %d not found", id)
	}
	outln(fmt.Sprintf("replayed webhook delivery %d", id))
}

func runReplayWebhookDeadLettersCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "replay-webhook-dead-letters")
	count, err := c.dir.ReplaySubscriptionDeadLetters(id, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: replay-webhook-dead-letters: %v", err)
	}
	printCLIJSON(map[string]any{"subscription_id": id, "replayed_count": count})
}

func runDispatchWebhooksCLI(c *cmdContext) {
	limit := 50
	for _, arg := range c.args[1:] {
		if val, ok := strings.CutPrefix(arg, "--limit="); ok {
			if err := parseIntIntoCLI(val, &limit, "limit"); err != nil {
				log.Fatalf("hermex-admin: dispatch-webhooks: %v", err)
			}
			continue
		}
		log.Fatalf("hermex-admin: dispatch-webhooks: unknown option %q", arg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := webhooks.DispatchDue(ctx, c.dir, limit, 4, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: dispatch-webhooks: %v", err)
	}
	printCLIJSON(rep)
}
