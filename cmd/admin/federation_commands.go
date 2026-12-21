package main

import (
	"context"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
)

var federationCommands = []command{
	{name: "show-federation-settings", args: "", note: "show global Free/Busy federation settings", minArgs: 0, maxArgs: 0, run: runShowFederationSettings},
	{name: "set-federation-settings", args: "[--enabled=bool] [--token-ttl=SEC] [--clock-skew=SEC] [--max-window-days=DAYS] [--allow-internal=bool]", note: "update global Free/Busy federation settings", minArgs: 1, maxArgs: 6, run: runSetFederationSettings},
	{name: "rotate-federation-key", args: "", note: "rotate the local Ed25519 federation signing key", minArgs: 0, maxArgs: 0, run: runRotateFederationKey},
	{name: "list-federation-relationships", args: "", note: "list cross-org Free/Busy federation relationships", minArgs: 0, maxArgs: 0, run: runListFederationRelationships},
	{name: "create-federation-relationship", args: "<name> <source-domain> <partner-domain> [--enabled=bool] [--target-type=local|hermex|exchange_ews] [--endpoint=URL] [--auth-mode=hmac|ed25519|ews_basic|ews_bearer] [--outbound-detail=LVL] [--inbound-detail=LVL] [--shared-secret=SEC] [--jwks-url=URL] [--public-key-pem=PEM] [--ews-user=USER] [--ews-cred=VAL] [--note=TEXT]", note: "create a Free/Busy federation relationship", minArgs: 4, maxArgs: 16, run: runCreateFederationRelationship},
	{name: "update-federation-relationship", args: "<id> [--name=TEXT] [--source-domain=DOM] [--partner-domain=DOM] [--enabled=bool] [--target-type=TYPE] [--endpoint=URL] [--auth-mode=MODE] [--outbound-detail=LVL] [--inbound-detail=LVL] [--shared-secret=SEC] [--jwks-url=URL] [--public-key-pem=PEM] [--ews-user=USER] [--ews-cred=VAL] [--note=TEXT]", note: "update a Free/Busy federation relationship", minArgs: 2, maxArgs: 17, run: runUpdateFederationRelationship},
	{name: "delete-federation-relationship", args: "<id>", note: "delete a Free/Busy federation relationship", minArgs: 2, maxArgs: 2, run: runDeleteFederationRelationship},
	{name: "rotate-federation-secret", args: "<id>", note: "rotate the HMAC shared secret for a relationship", minArgs: 2, maxArgs: 2, run: runRotateFederationSecret},
	{name: "test-federation-relationship", args: "<id>", note: "probe a Free/Busy federation relationship", minArgs: 2, maxArgs: 2, run: runTestFederationRelationship},
	{name: "list-federation-logs", args: "[--relationship-id=ID] [--limit=N]", note: "list recent Free/Busy federation query logs", minArgs: 1, maxArgs: 3, run: runListFederationLogs},
}

func init() {
	commands = append(commands, federationCommands...)
}

func runShowFederationSettings(c *cmdContext) {
	st, err := c.dir.GetFederationSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-federation-settings: %v", err)
	}
	printCLIJSON(st)
}

func runSetFederationSettings(c *cmdContext) {
	st, err := c.dir.GetFederationSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-federation-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applyFedSettingFlag(&st, arg); err != nil {
			log.Fatalf("hermex-admin: set-federation-settings: %v", err)
		}
	}
	if err := c.dir.SetFederationSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-federation-settings: %v", err)
	}
	updated, err := c.dir.GetFederationSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-federation-settings: %v", err)
	}
	printCLIJSON(updated)
}

func applyFedSettingFlag(st *directory.FederationSettings, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return errBadFlag(arg)
	}
	if k == "--enabled" || k == "--allow-internal" {
		return applyFedBoolSetting(st, k, v)
	}
	return applyFedIntSetting(st, k, v, arg)
}

func applyFedBoolSetting(st *directory.FederationSettings, k, v string) error {
	b, err := strconv.ParseBool(v)
	if err != nil {
		return err
	}
	if k == "--enabled" {
		st.Enabled = b
		return nil
	}
	st.AllowInternal = b
	return nil
}

func applyFedIntSetting(st *directory.FederationSettings, k, v, arg string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return err
	}
	switch k {
	case "--token-ttl":
		st.TokenTTLSeconds = n
	case "--clock-skew":
		st.ClockSkewSeconds = n
	case "--max-window-days":
		st.MaxWindowDays = n
	default:
		return errBadFlag(arg)
	}
	return nil
}

func runRotateFederationKey(c *cmdContext) {
	st, err := c.dir.RotateFederationSigningKey()
	if err != nil {
		log.Fatalf("hermex-admin: rotate-federation-key: %v", err)
	}
	printCLIJSON(st)
}

func runListFederationRelationships(c *cmdContext) {
	list, err := c.dir.ListFederationRelationships(true, nil)
	if err != nil {
		log.Fatalf("hermex-admin: list-federation-relationships: %v", err)
	}
	if list == nil {
		list = []directory.FederationRelationship{}
	}
	printCLIJSON(list)
}

func runCreateFederationRelationship(c *cmdContext) {
	in := directory.FederationRelationshipInput{
		Name:           c.args[1],
		SourceDomain:   c.args[2],
		PartnerDomain:  c.args[3],
		Enabled:        true,
		TargetType:     directory.FederationTargetLocal,
		AuthMode:       directory.FederationAuthHMAC,
		OutboundDetail: directory.FederationDetailAvailabilityOnly,
		InboundDetail:  directory.FederationDetailAvailabilityOnly,
	}
	if err := applyFedRelFlags(&in, c.args[4:]); err != nil {
		log.Fatalf("hermex-admin: create-federation-relationship: %v", err)
	}
	id, err := c.dir.CreateFederationRelationship(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-federation-relationship: %v", err)
	}
	saved, found, err := c.dir.GetFederationRelationship(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: create-federation-relationship: reload failed")
	}
	printCLIJSON(saved)
}

func runUpdateFederationRelationship(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-federation-relationship: invalid id")
	}
	cur, found, err := c.dir.GetFederationRelationship(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-federation-relationship: relationship not found")
	}
	in := directory.FederationRelationshipInput{
		Name: cur.Name, SourceOrgID: cur.SourceOrgID, SourceDomain: cur.SourceDomain, PartnerDomain: cur.PartnerDomain,
		Enabled: cur.Enabled, TargetType: cur.TargetType, TargetEndpoint: cur.TargetEndpoint, AuthMode: cur.AuthMode,
		OutboundDetail: cur.OutboundDetail, InboundDetail: cur.InboundDetail, PartnerJWKSURL: cur.PartnerJWKSURL,
		PartnerPublicKeyPEM: cur.PartnerPublicKeyPEM, EWSAuthUser: cur.EWSAuthUser, Note: cur.Note,
	}
	if err := applyFedRelFlags(&in, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-federation-relationship: %v", err)
	}
	if _, err := c.dir.UpdateFederationRelationship(id, in); err != nil {
		log.Fatalf("hermex-admin: update-federation-relationship: %v", err)
	}
	saved, found, err := c.dir.GetFederationRelationship(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-federation-relationship: reload failed")
	}
	printCLIJSON(saved)
}

func applyFedRelFlags(in *directory.FederationRelationshipInput, args []string) error {
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return errBadFlag(arg)
		}
		if err := applyOneFedRelFlag(in, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneFedRelFlag(in *directory.FederationRelationshipInput, k, v string) error {
	switch k {
	case "--name":
		in.Name = v
	case "--source-domain":
		in.SourceDomain = v
	case "--partner-domain":
		in.PartnerDomain = v
	case "--enabled":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		in.Enabled = b
	case "--target-type":
		in.TargetType = v
	case "--endpoint":
		in.TargetEndpoint = v
	case "--auth-mode":
		in.AuthMode = v
	default:
		return applyFedRelExtraFlag(in, k, v)
	}
	return nil
}

func applyFedRelExtraFlag(in *directory.FederationRelationshipInput, k, v string) error {
	switch k {
	case "--outbound-detail":
		in.OutboundDetail = v
	case "--inbound-detail":
		in.InboundDetail = v
	case "--shared-secret":
		in.SharedSecret = &v
	case "--jwks-url":
		in.PartnerJWKSURL = v
	case "--public-key-pem":
		in.PartnerPublicKeyPEM = v
	case "--ews-user":
		in.EWSAuthUser = v
	case "--ews-cred":
		in.EWSCredential = &v
	case "--note":
		in.Note = v
	default:
		return errBadFlag(k + "=" + v)
	}
	return nil
}

func runDeleteFederationRelationship(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-federation-relationship: invalid id")
	}
	deleted, err := c.dir.DeleteFederationRelationship(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-federation-relationship: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": deleted, "id": id})
}

func runRotateFederationSecret(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: rotate-federation-secret: invalid id")
	}
	secret, found, err := c.dir.RotateFederationRelationshipSecret(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: rotate-federation-secret: failed")
	}
	printCLIJSON(map[string]any{"id": id, "shared_secret": secret})
}

func runTestFederationRelationship(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: test-federation-relationship: invalid id")
	}
	svc := federation.NewService(c.dir, c.dir, ews.FederationCalendarReader)
	res := svc.TestRelationship(context.Background(), id)
	printCLIJSON(res)
}

func runListFederationLogs(c *cmdContext) {
	var relID int64
	limit := 100
	for _, arg := range c.args[1:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			log.Fatalf("hermex-admin: list-federation-logs: %v", errBadFlag(arg))
		}
		switch k {
		case "--relationship-id":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				log.Fatalf("hermex-admin: list-federation-logs: invalid relationship-id")
			}
			relID = n
		case "--limit":
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: list-federation-logs: invalid limit")
			}
			limit = n
		default:
			log.Fatalf("hermex-admin: list-federation-logs: %v", errBadFlag(arg))
		}
	}
	logs, err := c.dir.ListFederationLogs(relID, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-federation-logs: %v", err)
	}
	if logs == nil {
		logs = []directory.FederationLog{}
	}
	printCLIJSON(logs)
}
