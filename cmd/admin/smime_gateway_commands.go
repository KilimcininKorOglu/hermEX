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
	"hermex/internal/observability"
	"hermex/internal/smimelife"
)

var smimeGatewayCommands = []command{
	{name: "list-smime-issuers", args: "[domain_id]", note: "list automated S/MIME issuer profiles (secrets redacted)", minArgs: 1, maxArgs: 2, run: runListSMIMEIssuers},
	{name: "create-smime-issuer", args: "<json-or-@file>", note: "create an automated S/MIME issuer profile from JSON", minArgs: 2, maxArgs: 2, run: runCreateSMIMEIssuer},
	{name: "update-smime-issuer", args: "<json-or-@file>", note: "update an automated S/MIME issuer profile from JSON", minArgs: 2, maxArgs: 2, run: runUpdateSMIMEIssuer},
	{name: "delete-smime-issuer", args: "<id>", note: "delete an automated S/MIME issuer profile", minArgs: 2, maxArgs: 2, run: runDeleteSMIMEIssuer},
	{name: "list-smime-user-certs", args: "[--domain-id=ID] [--status=S] [--limit=N]", note: "list managed user S/MIME certificate statuses", minArgs: 1, maxArgs: 4, run: runListSMIMEUserCerts},
	{name: "enroll-smime-user", args: "<email> [--profile-id=ID] [--force]", note: "enroll or renew a user S/MIME certificate", minArgs: 2, maxArgs: 4, run: runEnrollSMIMEUser},
	{name: "list-gateway-encryption-rules", args: "[domain_id]", note: "list outbound gateway encryption rules", minArgs: 1, maxArgs: 2, run: runListGatewayRules},
	{name: "create-gateway-encryption-rule", args: "<json-or-@file>", note: "create an outbound gateway encryption rule from JSON", minArgs: 2, maxArgs: 2, run: runCreateGatewayRule},
	{name: "update-gateway-encryption-rule", args: "<json-or-@file>", note: "update an outbound gateway encryption rule from JSON", minArgs: 2, maxArgs: 2, run: runUpdateGatewayRule},
	{name: "delete-gateway-encryption-rule", args: "<id>", note: "delete an outbound gateway encryption rule", minArgs: 2, maxArgs: 2, run: runDeleteGatewayRule},
	{name: "list-gateway-partner-keys", args: "[--domain-id=ID] [--kind=K]", note: "list pinned partner S/MIME certs and OpenPGP keys", minArgs: 1, maxArgs: 3, run: runListGatewayPartnerKeys},
	{name: "upsert-gateway-partner-key", args: "<json-or-@file>", note: "upsert a pinned partner key from JSON", minArgs: 2, maxArgs: 2, run: runUpsertGatewayPartnerKey},
	{name: "delete-gateway-partner-key", args: "<id>", note: "delete a pinned partner key", minArgs: 2, maxArgs: 2, run: runDeleteGatewayPartnerKey},
	{name: "list-gateway-encryption-events", args: "[--domain-id=ID] [--limit=N]", note: "list recent outbound gateway encryption events", minArgs: 1, maxArgs: 3, run: runListGatewayEvents},
}

func init() {
	commands = append(commands, smimeGatewayCommands...)
}

func decodeSMIMEJSONArg(arg string, dst any) error {
	raw := strings.TrimSpace(arg)
	data := []byte(raw)
	if after, ok := strings.CutPrefix(raw, "@"); ok {
		// #nosec G304 -- operator CLI @file argument
		buf, err := os.ReadFile(after)
		if err != nil {
			return err
		}
		data = buf
	}
	return json.Unmarshal(data, dst)
}

func parseRequiredCLIInt64(raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid id %q", raw)
	}
	return v, nil
}

func runListSMIMEIssuers(c *cmdContext) {
	domID, err := parseCLIOptionalID(c.args, 1)
	if err != nil {
		log.Fatalf("hermex-admin: list-smime-issuers: %v", err)
	}
	list, lerr := c.dir.ListSMIMEIssuerProfiles(domID)
	if lerr != nil {
		log.Fatalf("hermex-admin: list-smime-issuers: %v", lerr)
	}
	red := make([]directory.SMIMEIssuerProfile, 0, len(list))
	for i := range list {
		red = append(red, list[i].Redacted())
	}
	printMobilePushJSON(map[string]any{"issuers": red})
}

func runCreateSMIMEIssuer(c *cmdContext) {
	var in directory.SMIMEIssuerProfile
	if err := decodeSMIMEJSONArg(c.args[1], &in); err != nil {
		log.Fatalf("hermex-admin: create-smime-issuer: %v", err)
	}
	saved, err := c.dir.CreateSMIMEIssuerProfile(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-smime-issuer: %v", err)
	}
	printMobilePushJSON(saved.Redacted())
}

func runUpdateSMIMEIssuer(c *cmdContext) {
	var in directory.SMIMEIssuerProfile
	if err := decodeSMIMEJSONArg(c.args[1], &in); err != nil {
		log.Fatalf("hermex-admin: update-smime-issuer: %v", err)
	}
	saved, found, err := c.dir.UpdateSMIMEIssuerProfile(in)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-smime-issuer: found=%v err=%v", found, err)
	}
	printMobilePushJSON(saved.Redacted())
}

func runDeleteSMIMEIssuer(c *cmdContext) {
	id, err := parseRequiredCLIInt64(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-smime-issuer: %v", err)
	}
	deleted, derr := c.dir.DeleteSMIMEIssuerProfile(id)
	if derr != nil {
		log.Fatalf("hermex-admin: delete-smime-issuer: %v", derr)
	}
	printMobilePushJSON(map[string]bool{"deleted": deleted})
}

func runListSMIMEUserCerts(c *cmdContext) {
	domID, status, limit, err := parseSMIMEStatusFlags(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: list-smime-user-certs: %v", err)
	}
	list, lerr := c.dir.ListSMIMEUserCerts(domID, status, limit)
	if lerr != nil {
		log.Fatalf("hermex-admin: list-smime-user-certs: %v", lerr)
	}
	red := make([]directory.SMIMEUserCert, 0, len(list))
	for i := range list {
		red = append(red, list[i].Redacted())
	}
	printMobilePushJSON(map[string]any{"certs": red})
}

func parseSMIMEStatusFlags(args []string) (domainID int64, status string, limit int, err error) {
	limit = 100
	for i := 1; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--domain-id="); ok {
			domainID, err = strconv.ParseInt(v, 10, 64)
		} else if v, ok := strings.CutPrefix(args[i], "--status="); ok {
			status = v
		} else if v, ok := strings.CutPrefix(args[i], "--limit="); ok {
			limit, err = strconv.Atoi(v)
		} else {
			err = fmt.Errorf("unknown flag %q", args[i])
		}
		if err != nil {
			return 0, "", 0, err
		}
	}
	return domainID, status, limit, nil
}

func runEnrollSMIMEUser(c *cmdContext) {
	email := strings.ToLower(strings.TrimSpace(c.args[1]))
	profID, force, err := parseEnrollFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: enroll-smime-user: %v", err)
	}
	domID, derr := cliEmailDomainID(c.dir, email)
	if derr != nil {
		log.Fatalf("hermex-admin: enroll-smime-user: %v", derr)
	}
	mgr := &smimelife.Manager{
		Dir:            c.dir,
		Accounts:       c.dir,
		WebmailSecret:  []byte(c.cfg.WebmailSecret),
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cert, eerr := mgr.EnrollUser(ctx, email, domID, profID, force)
	if eerr != nil {
		log.Fatalf("hermex-admin: enroll-smime-user: %v", eerr)
	}
	printMobilePushJSON(cert.Redacted())
}

func parseEnrollFlags(args []string) (profileID int64, force bool, err error) {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--profile-id="); ok {
			profileID, err = strconv.ParseInt(v, 10, 64)
		} else if a == "--force" {
			force = true
		} else {
			err = fmt.Errorf("unknown flag %q", a)
		}
		if err != nil {
			return 0, false, err
		}
	}
	return profileID, force, nil
}

func cliEmailDomainID(dir *directory.SQLDirectory, email string) (int64, error) {
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok {
		return 0, fmt.Errorf("invalid email %q", email)
	}
	doms, err := dir.ListDomains()
	if err != nil {
		return 0, err
	}
	for _, d := range doms {
		if strings.EqualFold(d.Name, dom) {
			return d.ID, nil
		}
	}
	return 0, nil
}

func runListGatewayRules(c *cmdContext) {
	domID, err := parseCLIOptionalID(c.args, 1)
	if err != nil {
		log.Fatalf("hermex-admin: list-gateway-encryption-rules: %v", err)
	}
	list, lerr := c.dir.ListGatewayEncryptionRules(domID)
	if lerr != nil {
		log.Fatalf("hermex-admin: list-gateway-encryption-rules: %v", lerr)
	}
	printMobilePushJSON(map[string]any{"rules": list})
}

func runCreateGatewayRule(c *cmdContext) {
	var in directory.GatewayEncryptionRule
	if err := decodeSMIMEJSONArg(c.args[1], &in); err != nil {
		log.Fatalf("hermex-admin: create-gateway-encryption-rule: %v", err)
	}
	saved, err := c.dir.CreateGatewayEncryptionRule(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-gateway-encryption-rule: %v", err)
	}
	printMobilePushJSON(saved)
}

func runUpdateGatewayRule(c *cmdContext) {
	var in directory.GatewayEncryptionRule
	if err := decodeSMIMEJSONArg(c.args[1], &in); err != nil {
		log.Fatalf("hermex-admin: update-gateway-encryption-rule: %v", err)
	}
	saved, found, err := c.dir.UpdateGatewayEncryptionRule(in)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-gateway-encryption-rule: found=%v err=%v", found, err)
	}
	printMobilePushJSON(saved)
}

func runDeleteGatewayRule(c *cmdContext) {
	id, err := parseRequiredCLIInt64(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-gateway-encryption-rule: %v", err)
	}
	deleted, derr := c.dir.DeleteGatewayEncryptionRule(id)
	if derr != nil {
		log.Fatalf("hermex-admin: delete-gateway-encryption-rule: %v", derr)
	}
	printMobilePushJSON(map[string]bool{"deleted": deleted})
}

func runListGatewayPartnerKeys(c *cmdContext) {
	domID, kind, err := parsePartnerKeyFlags(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: list-gateway-partner-keys: %v", err)
	}
	list, lerr := c.dir.ListGatewayPartnerKeys(domID, kind)
	if lerr != nil {
		log.Fatalf("hermex-admin: list-gateway-partner-keys: %v", lerr)
	}
	printMobilePushJSON(map[string]any{"keys": list})
}

func parsePartnerKeyFlags(args []string) (domainID int64, kind string, err error) {
	for i := 1; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--domain-id="); ok {
			domainID, err = strconv.ParseInt(v, 10, 64)
		} else if v, ok := strings.CutPrefix(args[i], "--kind="); ok {
			kind = v
		} else {
			err = fmt.Errorf("unknown flag %q", args[i])
		}
		if err != nil {
			return 0, "", err
		}
	}
	return domainID, kind, nil
}

func runUpsertGatewayPartnerKey(c *cmdContext) {
	var in directory.GatewayPartnerKey
	if err := decodeSMIMEJSONArg(c.args[1], &in); err != nil {
		log.Fatalf("hermex-admin: upsert-gateway-partner-key: %v", err)
	}
	saved, err := c.dir.UpsertGatewayPartnerKey(in)
	if err != nil {
		log.Fatalf("hermex-admin: upsert-gateway-partner-key: %v", err)
	}
	printMobilePushJSON(saved)
}

func runDeleteGatewayPartnerKey(c *cmdContext) {
	id, err := parseRequiredCLIInt64(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-gateway-partner-key: %v", err)
	}
	deleted, derr := c.dir.DeleteGatewayPartnerKey(id)
	if derr != nil {
		log.Fatalf("hermex-admin: delete-gateway-partner-key: %v", derr)
	}
	printMobilePushJSON(map[string]bool{"deleted": deleted})
}

func runListGatewayEvents(c *cmdContext) {
	domID, ignoredStatus, limit, err := parseSMIMEStatusFlags(c.args)
	if err != nil || ignoredStatus != "" {
		log.Fatalf("hermex-admin: list-gateway-encryption-events: invalid flags %v", err)
	}
	list, lerr := c.dir.ListGatewayEncryptionEvents(domID, limit)
	if lerr != nil {
		log.Fatalf("hermex-admin: list-gateway-encryption-events: %v", lerr)
	}
	printMobilePushJSON(map[string]any{"events": list})
}
