package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var smtpConnectorCommands = []command{
	{
		name:    "list-smtp-connectors",
		args:    "[--type=outbound_partner|inbound_partner|direct_send]",
		note:    "list partner and Direct Send SMTP connectors as JSON",
		minArgs: 1, maxArgs: 2,
		run: runListSMTPConnectorsCLI,
	},
	{
		name:    "show-smtp-connector",
		args:    "<id>",
		note:    "show one SMTP connector as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowSMTPConnectorCLI,
	},
	{
		name:    "create-smtp-connector",
		args:    "--name=NAME --type=TYPE [--enabled=on|off] [--priority=N] [--domain=DOM] [--match-domains=CSV] [--source-cidrs=CSV] [--allowed-senders=CSV] [--allowed-recipients=CSV] [--smarthost-host=H] [--smarthost-port=P] [--smarthost-enc=starttls|tls|none] [--smarthost-user=U] [--smarthost-pass=PASS] [--require-tls=on|off] [--require-auth=on|off] [--require-cert=on|off] [--cert-fingerprints=CSV] [--cert-sans=CSV] [--allow-external=on|off] [--hourly-quota=N] [--note=TEXT]",
		note:    "create a partner or Direct Send SMTP connector",
		minArgs: 3, maxArgs: 23,
		run: runCreateSMTPConnectorCLI,
	},
	{
		name:    "update-smtp-connector",
		args:    "<id> [--name=NAME] [--type=TYPE] [--enabled=on|off] [--priority=N] [--domain=DOM] [--match-domains=CSV] [--source-cidrs=CSV] [--allowed-senders=CSV] [--allowed-recipients=CSV] [--smarthost-host=H] [--smarthost-port=P] [--smarthost-enc=starttls|tls|none] [--smarthost-user=U] [--smarthost-pass=PASS] [--require-tls=on|off] [--require-auth=on|off] [--require-cert=on|off] [--cert-fingerprints=CSV] [--cert-sans=CSV] [--allow-external=on|off] [--hourly-quota=N] [--note=TEXT]",
		note:    "update an SMTP connector",
		minArgs: 2, maxArgs: 24,
		run: runUpdateSMTPConnectorCLI,
	},
	{
		name:    "delete-smtp-connector",
		args:    "<id>",
		note:    "delete an SMTP connector",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSMTPConnectorCLI,
	},
}

func init() {
	commands = append(commands, smtpConnectorCommands...)
}

func runListSMTPConnectorsCLI(c *cmdContext) {
	connType := ""
	if len(c.args) > 1 {
		k, v, ok := strings.Cut(c.args[1], "=")
		if !ok || k != "--type" {
			log.Fatalf("hermex-admin: list-smtp-connectors: expected --type=VALUE")
		}
		connType = strings.TrimSpace(v)
	}
	items, err := c.dir.ListSMTPConnectors(connType)
	if err != nil {
		log.Fatalf("hermex-admin: list-smtp-connectors: %v", err)
	}
	if items == nil {
		items = []directory.SMTPConnector{}
	}
	printJSONCLI("list-smtp-connectors", map[string]any{"connectors": items})
}

func runShowSMTPConnectorCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-smtp-connector")
	item, found, err := c.dir.GetSMTPConnector(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-smtp-connector: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-smtp-connector: connector %d not found", id)
	}
	printJSONCLI("show-smtp-connector", item)
}

func applySMTPConnectorFlag(c *cmdContext, in *directory.SMTPConnectorInput, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	if handled, err := applySMTPConnectorBoolFlag(in, k, v); handled {
		return err
	}
	if handled, err := applySMTPConnectorIntFlag(in, k, v); handled {
		return err
	}
	return applySMTPConnectorStrFlag(c, in, k, v)
}

func applySMTPConnectorBoolFlag(in *directory.SMTPConnectorInput, k, v string) (bool, error) {
	targets := map[string]*bool{
		"--enabled":        &in.Enabled,
		"--require-tls":    &in.RequireTLS,
		"--require-auth":   &in.RequireAuth,
		"--require-cert":   &in.RequireCert,
		"--allow-external": &in.AllowExternalRelay,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	b, err := parseOnOffBool(v)
	if err != nil {
		return true, err
	}
	*dst = b
	return true, nil
}

func applySMTPConnectorIntFlag(in *directory.SMTPConnectorInput, k, v string) (bool, error) {
	targets := map[string]*int{
		"--priority":       &in.Priority,
		"--smarthost-port": &in.SmarthostPort,
		"--hourly-quota":   &in.HourlyQuota,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true, fmt.Errorf("invalid integer for %s: %q", k, v)
	}
	*dst = n
	return true, nil
}

func applySMTPConnectorStrFlag(c *cmdContext, in *directory.SMTPConnectorInput, k, v string) error {
	if k == "--domain" {
		if strings.TrimSpace(v) == "" {
			in.DomainID = 0
		} else if domID := resolveOptionalGlobalDomainCLI(c, v); domID != nil {
			in.DomainID = *domID
		}
		return nil
	}
	targets := map[string]*string{
		"--name":           &in.Name,
		"--type":           &in.ConnectorType,
		"--smarthost-host": &in.SmarthostHost,
		"--smarthost-enc":  &in.SmarthostEncrypt,
		"--smarthost-user": &in.SmarthostUsername,
	}
	if dst, ok := targets[k]; ok {
		*dst = strings.TrimSpace(v)
		return nil
	}
	if k == "--smarthost-pass" {
		in.SmarthostPassword = v
		return nil
	}
	if k == "--note" {
		in.Note = v
		return nil
	}
	return applySMTPConnectorListFlag(in, k, v)
}

func applySMTPConnectorListFlag(in *directory.SMTPConnectorInput, k, v string) error {
	targets := map[string]*[]string{
		"--match-domains":      &in.MatchDomains,
		"--source-cidrs":       &in.SourceCIDRs,
		"--allowed-senders":    &in.AllowedSenders,
		"--allowed-recipients": &in.AllowedRecipients,
		"--cert-fingerprints":  &in.CertFingerprints,
		"--cert-sans":          &in.CertSANs,
	}
	dst, ok := targets[k]
	if !ok {
		return fmt.Errorf("unknown option %q", k)
	}
	*dst = splitCLICSV(v)
	return nil
}

func runCreateSMTPConnectorCLI(c *cmdContext) {
	in := directory.SMTPConnectorInput{Enabled: true, Priority: 100, RequireTLS: true, SmarthostEncrypt: directory.GatewaySTARTTLS}
	for _, arg := range c.args[1:] {
		if err := applySMTPConnectorFlag(c, &in, arg); err != nil {
			log.Fatalf("hermex-admin: create-smtp-connector: %v", err)
		}
	}
	created, err := c.dir.CreateSMTPConnector(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-smtp-connector: %v", err)
	}
	printJSONCLI("create-smtp-connector", created)
}

func runUpdateSMTPConnectorCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-smtp-connector")
	cur, found, err := c.dir.GetSMTPConnector(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-smtp-connector: connector %d not found", id)
	}
	in := directory.SMTPConnectorInput{
		Name: cur.Name, ConnectorType: cur.ConnectorType, Enabled: cur.Enabled, Priority: cur.Priority,
		OrgID: cur.OrgID, DomainID: cur.DomainID, MatchDomains: cur.MatchDomains, SourceCIDRs: cur.SourceCIDRs,
		AllowedSenders: cur.AllowedSenders, AllowedRecipients: cur.AllowedRecipients,
		SmarthostHost: cur.SmarthostHost, SmarthostPort: cur.SmarthostPort, SmarthostEncrypt: cur.SmarthostEncrypt,
		SmarthostUsername: cur.SmarthostUsername, KeepExistingPassword: true,
		RequireTLS: cur.RequireTLS, RequireAuth: cur.RequireAuth, RequireCert: cur.RequireCert,
		CertFingerprints: cur.CertFingerprints, CertSANs: cur.CertSANs,
		AllowExternalRelay: cur.AllowExternalRelay, HourlyQuota: cur.HourlyQuota, Note: cur.Note,
	}
	for _, arg := range c.args[2:] {
		if fErr := applySMTPConnectorFlag(c, &in, arg); fErr != nil {
			log.Fatalf("hermex-admin: update-smtp-connector: %v", fErr)
		}
	}
	updated, ok, err := c.dir.UpdateSMTPConnector(id, in)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-smtp-connector: %v", err)
	}
	printJSONCLI("update-smtp-connector", updated)
}

func runDeleteSMTPConnectorCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-smtp-connector")
	deleted, err := c.dir.DeleteSMTPConnector(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-smtp-connector: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-smtp-connector: connector %d not found", id)
	}
	printJSONCLI("delete-smtp-connector", map[string]any{"id": id, "deleted": true})
}
