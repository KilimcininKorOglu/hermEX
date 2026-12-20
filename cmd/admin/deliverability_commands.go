package main

import (
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type delivObsCLIOpts struct {
	days      int
	domainID  int64
	direction string
	protocol  string
}

var (
	validDelivDays       = []int{1, 7, 30, 90}
	validDelivDirections = []string{"inbound", "outbound", "client"}
	validDelivProtocols  = []string{"smtp", "submission", "relay", "https", "imap", "pop3", "sieve", "implicit_tls"}
)

var delivObsCommands = []command{
	{
		name:    "deliverability-observatory",
		args:    "[--days=1|7|30|90] [--domain-id=ID] [--direction=inbound|outbound|client] [--protocol=smtp|submission|relay|https|imap|pop3|sieve]",
		note:    "show TLS versions, X25519MLKEM768 share, DANE/MTA-STS rates, RFC 3463 bounce categories, and warmup IP health",
		minArgs: 1,
		maxArgs: 5,
		run:     runDeliverabilityObservatory,
	},
}

func init() {
	commands = append(commands, delivObsCommands...)
}

func runDeliverabilityObservatory(c *cmdContext) {
	opts, err := parseDelivObsFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: deliverability-observatory: %v", err)
	}
	rep, err := c.dir.GetDeliverabilityObservatory(directory.DeliverabilityFilter{
		Days:          opts.days,
		AllScopes:     true,
		DomainID:      opts.domainID,
		Direction:     opts.direction,
		Protocol:      opts.protocol,
		IncludeWarmup: true,
	})
	if err != nil {
		log.Fatalf("hermex-admin: deliverability-observatory: %v", err)
	}
	printCLIJSON(rep)
}

func parseDelivObsFlags(args []string) (delivObsCLIOpts, error) {
	opts := delivObsCLIOpts{days: 7}
	for i := range args {
		if err := applyDelivObsArg(&opts, args[i]); err != nil {
			return delivObsCLIOpts{}, err
		}
	}
	return opts, nil
}

func applyDelivObsArg(opts *delivObsCLIOpts, arg string) error {
	if val, ok := strings.CutPrefix(arg, "--days="); ok {
		d, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || !slices.Contains(validDelivDays, d) {
			return fmt.Errorf("invalid --days value %q (expected 1, 7, 30, or 90)", val)
		}
		opts.days = d
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--domain-id="); ok {
		id, err := parsePosID64("domain-id", strings.TrimSpace(val))
		if err != nil {
			return err
		}
		opts.domainID = id
		return nil
	}
	return applyDelivObsStringArg(opts, arg)
}

func applyDelivObsStringArg(opts *delivObsCLIOpts, arg string) error {
	if val, ok := strings.CutPrefix(arg, "--direction="); ok {
		clean := strings.ToLower(strings.TrimSpace(val))
		if !slices.Contains(validDelivDirections, clean) {
			return fmt.Errorf("invalid --direction value %q", val)
		}
		opts.direction = clean
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--protocol="); ok {
		clean := strings.ToLower(strings.TrimSpace(val))
		if !slices.Contains(validDelivProtocols, clean) {
			return fmt.Errorf("invalid --protocol value %q", val)
		}
		opts.protocol = clean
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}
