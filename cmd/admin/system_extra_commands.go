package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/logging"
	"hermex/internal/sieve"
)

var systemExtraCommands = []command{
	{
		name:    "show-system-settings",
		note:    "show all global system settings as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowSystemSettings,
	},
	{
		name:    "set-default-syncpolicy",
		args:    "[policy-json]",
		note:    "get, set, or clear ('none') global default ActiveSync device policy",
		minArgs: 1, maxArgs: 2,
		run: runSetDefaultSyncPolicy,
	},
	{
		name:    "set-defaults",
		args:    "[options]...",
		note:    "get or set global creation defaults: --max-users=N --quota=MiB --lang= --web=on|off --eas=on|off",
		minArgs: 1, maxArgs: 0,
		run: runSetDefaults,
	},
	{
		name:    "set-fetch-policy",
		args:    "[--allow-internal=on|off]",
		note:    "get or set fetchmail internal-address source policy",
		minArgs: 1, maxArgs: 2,
		run: runSetFetchPolicy,
	},
	{
		name:    "set-log-spill",
		args:    "[mb]",
		note:    "get or set local disk log-spill limit in MB",
		minArgs: 1, maxArgs: 2,
		run: runSetLogSpill,
	},
	{
		name:    "set-spam-retention",
		args:    "[count]",
		note:    "get or set spam verdict history retention count",
		minArgs: 1, maxArgs: 2,
		run: runSetSpamRetention,
	},
	{
		name:    "set-mail-report-retention",
		args:    "[--aggregate-days=N] [--failure-days=N]",
		note:    "get or set DMARC/TLS-RPT aggregate and failure report retention days",
		minArgs: 1, maxArgs: 3,
		run: runSetMailReportRetention,
	},
	{
		name:    "set-dmarc-sending",
		args:    "[on|off]",
		note:    "enable, disable, or inspect DMARC aggregate report sending",
		minArgs: 1, maxArgs: 2,
		run: runSetDMARCSending,
	},
	{
		name:    "set-tlsrpt-sending",
		args:    "[on|off]",
		note:    "enable, disable, or inspect outbound SMTP TLS-RPT (RFC 8460) report sending",
		minArgs: 1, maxArgs: 2,
		run: runSetTLSRPTSending,
	},
	{
		name:    "show-mail-report",
		args:    "<dmarc|tlsrpt|failure> <id>",
		note:    "show full details of a DMARC, TLS-RPT, or failure report",
		minArgs: 3, maxArgs: 3,
		run: runShowMailReport,
	},
	{
		name:    "list-health-targets",
		note:    "list configured daemon health check targets",
		minArgs: 0, maxArgs: 0,
		run: runListHealthTargets,
	},
	{
		name:    "delete-health-target",
		args:    "<id>",
		note:    "delete a daemon health check target by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteHealthTarget,
	},
	{
		name:    "list-all-devices",
		note:    "list all active mobile/webmail sessions across the server",
		minArgs: 0, maxArgs: 0,
		run: runListAllDevices,
	},
	{
		name:    "device-inventory",
		args:    "[options]...",
		note:    "list or export MDM-compliant ActiveSync device inventory (--domain, --user, --compliance, --os, --format=table|json|csv, --output=PATH)",
		minArgs: 1, maxArgs: 0,
		run: runDeviceInventory,
	},
	{
		name:    "taskq-status",
		note:    "list recent background admin tasks and their status",
		minArgs: 0, maxArgs: 0,
		run: runTaskqStatus,
	},
	{
		name:    "list-mailbox-failures",
		note:    "list mailboxes with permanent delivery database failures",
		minArgs: 0, maxArgs: 0,
		run: runListMailboxFailures,
	},
	{
		name:    "set-autoreply-settings",
		args:    "[prefix|default]",
		note:    "get or set global out-of-office subject prefix",
		minArgs: 1, maxArgs: 2,
		run: runSetAutoReplySettings,
	},
	{
		name:    "set-relay-settings",
		args:    "[options]...",
		note:    "get or set outbound relay retry, lane, SMTP extension (FUTURERELEASE/DELIVERBY/LIMITS/RRVS/NO-SOLICITING/XCLIENT/greet_pause) settings",
		minArgs: 1, maxArgs: 0,
		run: runSetRelaySettings,
	},
	{
		name:    "set-digest-settings",
		args:    "[--enable|--disable] [--interval=N] [--base-url=URL]",
		note:    "get or set quarantine digest notification settings",
		minArgs: 1, maxArgs: 4,
		run: runSetDigestSettings,
	},
	{
		name:    "set-size-limits",
		args:    "[options]...",
		note:    "get or set protocol request/line size limits (--imap-literal-mb=, --ews-request-mb=, etc.)",
		minArgs: 1, maxArgs: 0,
		run: runSetSizeLimits,
	},
	{
		name:    "set-sieve-settings",
		args:    "[options]...",
		note:    "get or set global Sieve rule mode and script limits (--rule-mode=, --min-vacation-seconds=, --max-vacation-seconds=, --default-imapsieve-script=, --enotify-max-per-message=, --enotify-webhook-enabled=on|off, --enotify-webhook-allow-internal=on|off, etc.)",
		minArgs: 1, maxArgs: 0,
		run: runSetSieveSettings,
	},
	{
		name:    "list-sieve-global-scripts",
		args:    "[--domain=DOMAIN]",
		note:    "list system-wide or per-domain global Sieve scripts",
		minArgs: 1, maxArgs: 2,
		run: runListSieveGlobalScripts,
	},
	{
		name:    "set-sieve-global-script",
		args:    "--name=NAME [options]...",
		note:    "create or replace a system-wide or per-domain global Sieve script (--domain=, --script= | --file=)",
		minArgs: 2, maxArgs: 0,
		run: runSetSieveGlobalScript,
	},
	{
		name:    "delete-sieve-global-script",
		args:    "--name=NAME [--domain=DOMAIN]",
		note:    "delete a system-wide or per-domain global Sieve script",
		minArgs: 2, maxArgs: 3,
		run: runDeleteSieveGlobalScript,
	},
	{
		name:    "set-jmap-settings",
		args:    "[options]...",
		note:    "get or set global JMAP limits (--max-request-bytes=, --max-upload-bytes=, --max-concurrent=, --max-calls=, --max-objects-get=, --max-objects-set=, --max-size-blob-set=, --max-push-subscriptions=, --push-enabled=on|off, --websocket-enabled=on|off)",
		minArgs: 1, maxArgs: 0,
		run: runSetJMAPSettings,
	},
}

func init() {
	commands = append(commands, systemExtraCommands...)
}

type cliSettingEntry struct {
	key string
	fn  func() (any, error)
}

func optSysSetting[T any](fn func() (T, bool, error)) func() (any, error) {
	return func() (any, error) {
		v, found, err := fn()
		if err != nil {
			return nil, err
		}
		return map[string]any{"configured": found, "value": v}, nil
	}
}

func valSysSetting[T any](fn func() (T, error)) func() (any, error) {
	return func() (any, error) {
		return fn()
	}
}

func readRedactedGlobalGatewayCLI(dir *directory.SQLDirectory) func() (any, error) {
	return func() (any, error) {
		gw, found, err := dir.GetSMTPGateway(directory.GlobalGateway)
		if err != nil {
			return nil, err
		}
		hasPass := gw.Password != ""
		gw.Password = ""
		return map[string]any{"configured": found, "password_set": hasPass, "value": gw}, nil
	}
}

func collectCLISystemSettings(dir *directory.SQLDirectory) (map[string]any, error) {
	entries := []cliSettingEntry{
		{"antispam", optSysSetting(dir.GetAntispamSettings)},
		{"greylist_enabled", valSysSetting(dir.GetGreylistEnabled)},
		{"greylist_timings", optSysSetting(dir.GetGreylistTimings)},
		{"message_size", optSysSetting(dir.GetMessageSizeSettings)},
		{"inbound_rate", optSysSetting(dir.GetRateLimitSettings)},
		{"outbound_rate", optSysSetting(dir.GetOutboundSettings)},
		{"global_gateway", readRedactedGlobalGatewayCLI(dir)},
		{"autoreply", optSysSetting(dir.GetAutoReplySettings)},
		{"relay", optSysSetting(dir.GetRelaySettings)},
		{"digest", optSysSetting(dir.GetDigestSettings)},
		{"conn_limits", optSysSetting(dir.GetConnLimitSettings)},
		{"http_limits", optSysSetting(dir.GetHTTPRateLimitSettings)},
		{"login_lockout", optSysSetting(dir.GetLoginLockoutSettings)},
		{"min_password_length", optSysSetting(dir.GetMinPasswordLength)},
		{"fetch_policy", optSysSetting(dir.GetFetchSettings)},
		{"migration_settings", optSysSetting(dir.GetMigrationSettings)},
		{"calendar_sharing", optSysSetting(dir.GetCalendarSharingSettings)},
		{"unsubscribe_settings", optSysSetting(dir.GetUnsubscribeSettings)},
		{"rss_settings", optSysSetting(dir.GetRSSSettings)},
		{"team_ooo_settings", optSysSetting(dir.GetTeamOOOSettings)},
		{"kanban_settings", optSysSetting(dir.GetKanbanSettings)},
		{"privacy_proxy_settings", optSysSetting(dir.GetPrivacyProxySettings)},
		{"document_preview_settings", readRedactedDocPreviewCLI(dir)},
		{"recurring_mail_settings", optSysSetting(dir.GetRecurringMailSettings)},
		{"structured_card_settings", optSysSetting(dir.GetStructuredCardSettings)},
		{"meeting_poll_settings", optSysSetting(dir.GetMeetingPollSettings)},
		{"voting_button_settings", optSysSetting(dir.GetVotingButtonSettings)},
		{"masked_email_settings", optSysSetting(dir.GetMaskedEmailSettings)},
		{"mail_merge_settings", optSysSetting(dir.GetMailMergeSettings)},
		{"size_limits", optSysSetting(dir.GetSizeLimits)},
		{"sieve_settings", optSysSetting(dir.GetSieveSettings)},
		{"jmap_settings", optSysSetting(dir.GetJMAPSettings)},
		{"lmtp_settings", optSysSetting(dir.GetLMTPSettings)},
		{"irm_settings", optSysSetting(dir.GetIRMSettings)},
		{"log_retention_days", optSysSetting(dir.GetLogRetentionDays)},
		{"audit_settings", optSysSetting(dir.GetAuditSettings)},
		{"log_spill_limit_mb", valSysSetting(dir.GetLogSpillLimitMB)},
		{"dumpster_retention", optSysSetting(dir.GetRecoverableSettings)},
		{"spam_retention", optSysSetting(dir.GetSpamHistorySettings)},
		{"mail_report_retention", optSysSetting(dir.GetMailReportSettings)},
		{"dmarc_sending", optSysSetting(dir.GetDMARCReportSettings)},
		{"tlsrpt_sending", optSysSetting(dir.GetTLSRPTReportSettings)},
		{"default_syncpolicy", valSysSetting(dir.GetDefaultSyncPolicy)},
		{"create_defaults", optSysSetting(func() (directory.CreateDefaults, bool, error) { return dir.GetCreateDefaults(0) })},
		{"tls_settings", optSysSetting(dir.GetTLSSettings)},
		{"mtasts", optSysSetting(dir.GetMTASTSSettings)},
		{"observability", readRedactedObservabilityCLI(dir)},
	}
	out := make(map[string]any, len(entries))
	for idx := range entries {
		v, err := entries[idx].fn()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entries[idx].key, err)
		}
		out[entries[idx].key] = v
	}
	return out, nil
}

func runShowSystemSettings(c *cmdContext) {
	out, err := collectCLISystemSettings(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: show-system-settings: %v", err)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-system-settings: %v", err)
	}
	outln(string(raw))
}

func runSetDefaultSyncPolicy(c *cmdContext) {
	if len(c.args) < 2 {
		pol, err := c.dir.GetDefaultSyncPolicy()
		if err != nil {
			log.Fatalf("hermex-admin: set-default-syncpolicy: %v", err)
		}
		raw, err := json.MarshalIndent(pol, "", "  ")
		if err != nil {
			log.Fatalf("hermex-admin: set-default-syncpolicy: %v", err)
		}
		outln(string(raw))
		return
	}
	var pol easpolicy.Policy
	if c.args[1] != "none" && c.args[1] != "clear" {
		if err := json.Unmarshal([]byte(c.args[1]), &pol); err != nil {
			log.Fatalf("hermex-admin: set-default-syncpolicy: invalid JSON: %v", err)
		}
		if err := pol.Validate(); err != nil {
			log.Fatalf("hermex-admin: set-default-syncpolicy: %v", err)
		}
	}
	if err := c.dir.SetDefaultSyncPolicy(pol); err != nil {
		log.Fatalf("hermex-admin: set-default-syncpolicy: %v", err)
	}
	outln("global default sync policy updated")
}

func runSetDefaults(c *cmdContext) {
	cd, found, err := c.dir.GetCreateDefaults(0)
	if err != nil {
		log.Fatalf("hermex-admin: set-defaults: %v", err)
	}
	if len(c.args) == 1 {
		if !found {
			outln("no global creation defaults configured")
			return
		}
		raw, err := json.MarshalIndent(cd, "", "  ")
		if err != nil {
			log.Fatalf("hermex-admin: set-defaults: %v", err)
		}
		outln(string(raw))
		return
	}
	for idx := range c.args[1:] {
		if err := parseGlobalDefaultFlag(c.args[1+idx], &cd); err != nil {
			log.Fatalf("hermex-admin: set-defaults: %v", err)
		}
	}
	if err := c.dir.SetCreateDefaults(0, cd); err != nil {
		log.Fatalf("hermex-admin: set-defaults: %v", err)
	}
	outln("global creation defaults updated")
}

func parseGlobalDefaultFlag(arg string, cd *directory.CreateDefaults) error {
	if handled, err := parseGlobalDefaultQuotaFlag(arg, cd); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--lang="); ok {
		cd.User.Lang = &val
		return nil
	}
	return parseGlobalDefaultBoolFlag(arg, &cd.User)
}

func parseGlobalDefaultQuotaFlag(arg string, cd *directory.CreateDefaults) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--max-users="); ok {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid max-users %q", val)
		}
		cd.Domain.MaxUser = n
		return true, nil
	}
	quotas := []struct {
		prefix string
		target **int64
	}{
		{"--quota=", &cd.User.StorageKB},
		{"--storage-mb=", &cd.User.StorageKB},
		{"--receive-quota=", &cd.User.ReceiveKB},
		{"--receive-mb=", &cd.User.ReceiveKB},
		{"--send-quota=", &cd.User.SendKB},
		{"--send-mb=", &cd.User.SendKB},
	}
	for idx := range quotas {
		if val, ok := strings.CutPrefix(arg, quotas[idx].prefix); ok {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return true, fmt.Errorf("invalid quota %q", val)
			}
			kb := n * 1024
			*quotas[idx].target = &kb
			return true, nil
		}
	}
	return false, nil
}

func parseGlobalDefaultBoolFlag(arg string, u *directory.UserCreateDefaults) error {
	flags := []struct {
		prefix string
		target **bool
	}{
		{"--pop3-imap=", &u.POP3IMAP},
		{"--smtp=", &u.SMTP},
		{"--chgpasswd=", &u.ChgPasswd},
		{"--web=", &u.Web},
		{"--eas=", &u.EAS},
		{"--dav=", &u.DAV},
		{"--sieve=", &u.Sieve},
		{"--jmap=", &u.JMAP},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*flags[idx].target = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runSetSieveSettings(c *cmdContext) {
	st, found, err := c.dir.GetSieveSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-settings: %v", err)
	}
	st = applyDefaultSieveSettingsCLI(st, found)
	if len(c.args) == 1 {
		printJSONCLI("set-sieve-settings", st)
		return
	}
	for idx := range c.args[1:] {
		if err := parseSieveFlagCLI(c.args[1+idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-sieve-settings: %v", err)
		}
	}
	if err := validateSieveSettingsCLI(st); err != nil {
		log.Fatalf("hermex-admin: set-sieve-settings: %v", err)
	}
	if err := c.dir.SetSieveSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-sieve-settings: %v", err)
	}
	outln("Sieve settings updated")
}

func validateSieveSettingsCLI(st directory.SieveSettings) error {
	if st.DefaultIMAPSieveScript != "" {
		if err := directory.ValidateGlobalSieveScriptName(st.DefaultIMAPSieveScript); err != nil {
			return err
		}
	}
	if st.MinVacationSeconds < 0 || st.MaxVacationSeconds < st.MinVacationSeconds || st.MaxVacationSeconds > sieve.MaxAllowedVacationSeconds {
		return fmt.Errorf("invalid vacation seconds bounds %d..%d", st.MinVacationSeconds, st.MaxVacationSeconds)
	}
	if st.ENotifyMaxPerMessage < 1 || st.ENotifyMaxPerMessage > directory.MaxAllowedENotifyPerMessage {
		return fmt.Errorf("invalid enotify-max-per-message %d (want 1..%d)", st.ENotifyMaxPerMessage, directory.MaxAllowedENotifyPerMessage)
	}
	return nil
}

func applyDefaultSieveSettingsCLI(st directory.SieveSettings, found bool) directory.SieveSettings {
	if !found {
		return directory.SieveSettings{
			RuleMode:             directory.DefaultSieveRuleMode,
			MaxScriptBytes:       directory.DefaultSieveMaxScriptBytes,
			MaxScripts:           directory.DefaultSieveMaxScripts,
			MaxActions:           directory.DefaultSieveMaxActions,
			MaxRedirects:         directory.DefaultSieveMaxRedirects,
			MinVacationSeconds:   sieve.DefaultMinVacationSeconds,
			MaxVacationSeconds:   sieve.DefaultMaxVacationSeconds,
			ENotifyMaxPerMessage: directory.DefaultENotifyMaxPerMessage,
		}
	}
	if st.MaxVacationSeconds <= 0 {
		st.MinVacationSeconds = sieve.DefaultMinVacationSeconds
		st.MaxVacationSeconds = sieve.DefaultMaxVacationSeconds
	}
	if st.ENotifyMaxPerMessage <= 0 {
		st.ENotifyMaxPerMessage = directory.DefaultENotifyMaxPerMessage
	}
	return st
}

func parseSieveFlagCLI(arg string, st *directory.SieveSettings) error {
	if handled, err := parseSieveStringAndBytesFlagCLI(arg, st); handled {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--min-vacation-seconds="); ok {
		n, err := parseNonNegIntCLI(val, "min-vacation-seconds")
		if err != nil {
			return err
		}
		st.MinVacationSeconds = n
		return nil
	}
	if handled, err := parseSieveENotifyFlagCLI(arg, st); handled {
		return err
	}
	return parseSieveCountFlagCLI(arg, st)
}

func parseSieveENotifyFlagCLI(arg string, st *directory.SieveSettings) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--enotify-max-per-message="); ok {
		n, err := parseNonNegIntCLI(val, "enotify-max-per-message")
		if err != nil || n < 1 || n > directory.MaxAllowedENotifyPerMessage {
			return true, fmt.Errorf("invalid enotify-max-per-message %q", val)
		}
		st.ENotifyMaxPerMessage = n
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--enotify-webhook-enabled="); ok {
		b, err := parseOnOffBool(val)
		if err == nil {
			st.ENotifyWebhookEnabled = b
		}
		return true, err
	}
	if val, ok := strings.CutPrefix(arg, "--enotify-webhook-allow-internal="); ok {
		b, err := parseOnOffBool(val)
		if err == nil {
			st.ENotifyWebhookAllowInternal = b
		}
		return true, err
	}
	return false, nil
}

func parseSieveStringAndBytesFlagCLI(arg string, st *directory.SieveSettings) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--rule-mode="); ok {
		if !directory.ValidSieveRuleMode(val) {
			return true, fmt.Errorf("invalid rule mode %q", val)
		}
		st.RuleMode = strings.TrimSpace(val)
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--max-script-bytes="); ok {
		n, err := parsePositiveInt64CLI(val)
		if err == nil {
			st.MaxScriptBytes = n
		}
		return true, err
	}
	if val, ok := strings.CutPrefix(arg, "--default-imapsieve-script="); ok {
		trimmed := strings.TrimSpace(val)
		if trimmed != "" {
			if err := directory.ValidateGlobalSieveScriptName(trimmed); err != nil {
				return true, err
			}
		}
		st.DefaultIMAPSieveScript = trimmed
		return true, nil
	}
	return false, nil
}

func parseNonNegIntCLI(raw, label string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s %q", label, raw)
	}
	return n, nil
}

func parseSieveCountFlagCLI(arg string, st *directory.SieveSettings) error {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-scripts=", &st.MaxScripts},
		{"--max-actions=", &st.MaxActions},
		{"--max-redirects=", &st.MaxRedirects},
		{"--max-vacation-seconds=", &st.MaxVacationSeconds},
	}
	return applyPositiveIntFlagCLI(arg, flags)
}

func runSetJMAPSettings(c *cmdContext) {
	st, found, err := c.dir.GetJMAPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-jmap-settings: %v", err)
	}
	st = applyDefaultJMAPSettingsCLI(st, found)
	if len(c.args) == 1 {
		printJSONCLI("set-jmap-settings", st)
		return
	}
	for idx := range c.args[1:] {
		if err := parseJMAPFlagCLI(c.args[1+idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-jmap-settings: %v", err)
		}
	}
	if err := c.dir.SetJMAPSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-jmap-settings: %v", err)
	}
	outln("JMAP settings updated")
}

func applyDefaultJMAPSettingsCLI(st directory.JMAPSettings, found bool) directory.JMAPSettings {
	if !found {
		return directory.JMAPSettings{
			MaxRequestBytes:       directory.DefaultJMAPMaxRequestBytes,
			MaxUploadBytes:        directory.DefaultJMAPMaxUploadBytes,
			MaxConcurrentRequests: directory.DefaultJMAPMaxConcurrentReq,
			MaxCallsInRequest:     directory.DefaultJMAPMaxCallsInRequest,
			MaxObjectsInGet:       directory.DefaultJMAPMaxObjectsInGet,
			MaxObjectsInSet:       directory.DefaultJMAPMaxObjectsInSet,
			PushEnabled:           directory.DefaultJMAPPushEnabled,
			WebSocketEnabled:      directory.DefaultJMAPWebSocketEnabled,
			MaxSizeBlobSet:        directory.DefaultJMAPMaxSizeBlobSet,
			MaxPushSubscriptions:  directory.DefaultJMAPMaxPushSubscriptions,
		}
	}
	return st
}

func parseJMAPFlagCLI(arg string, st *directory.JMAPSettings) error {
	boolFlags := []struct {
		prefix string
		target *bool
	}{
		{"--push-enabled=", &st.PushEnabled},
		{"--websocket-enabled=", &st.WebSocketEnabled},
	}
	for idx := range boolFlags {
		if val, ok := strings.CutPrefix(arg, boolFlags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*boolFlags[idx].target = *b
			return nil
		}
	}
	int64Flags := []struct {
		prefix string
		target *int64
	}{
		{"--max-request-bytes=", &st.MaxRequestBytes},
		{"--max-upload-bytes=", &st.MaxUploadBytes},
		{"--max-size-blob-set=", &st.MaxSizeBlobSet},
	}
	for idx := range int64Flags {
		if val, ok := strings.CutPrefix(arg, int64Flags[idx].prefix); ok {
			n, err := parsePositiveInt64CLI(val)
			if err != nil {
				return err
			}
			*int64Flags[idx].target = n
			return nil
		}
	}
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-concurrent=", &st.MaxConcurrentRequests},
		{"--max-calls=", &st.MaxCallsInRequest},
		{"--max-objects-get=", &st.MaxObjectsInGet},
		{"--max-objects-set=", &st.MaxObjectsInSet},
		{"--max-push-subscriptions=", &st.MaxPushSubscriptions},
	}
	return applyPositiveIntFlagCLI(arg, flags)
}

func parsePositiveInt64CLI(val string) (int64, error) {
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid positive integer %q", val)
	}
	return n, nil
}

func applyPositiveIntFlagCLI(arg string, flags []struct {
	prefix string
	target *int
}) error {
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return fmt.Errorf("invalid positive integer %q", val)
			}
			*flags[idx].target = n
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func printJSONCLI(cmdName string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	outln(string(raw))
}

func runSetFetchPolicy(c *cmdContext) {
	st, found, err := c.dir.GetFetchSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-fetch-policy: %v", err)
	}
	if len(c.args) == 1 {
		outf("fetch policy: allow_internal_sources=%t (configured=%t)\n", found && st.AllowInternalSources, found)
		return
	}
	val, ok := strings.CutPrefix(c.args[1], "--allow-internal=")
	if !ok {
		log.Fatalf("hermex-admin: set-fetch-policy: unknown option %q", c.args[1])
	}
	b, err := parseOnOffFlag(val)
	if err != nil {
		log.Fatalf("hermex-admin: set-fetch-policy: %v", err)
	}
	if err := c.dir.SetFetchSettings(directory.FetchSettings{AllowInternalSources: *b}); err != nil {
		log.Fatalf("hermex-admin: set-fetch-policy: %v", err)
	}
	outf("fetch policy updated: allow_internal_sources=%t\n", *b)
}

func runSetLogSpill(c *cmdContext) {
	if len(c.args) == 1 {
		mb, err := c.dir.GetLogSpillLimitMB()
		if err != nil {
			log.Fatalf("hermex-admin: set-log-spill: %v", err)
		}
		outf("log spill limit: %d MB\n", mb)
		return
	}
	mb, err := strconv.Atoi(c.args[1])
	if err != nil || mb < 0 {
		log.Fatalf("hermex-admin: set-log-spill: invalid MB %q", c.args[1])
	}
	if err := c.dir.SetLogSpillLimitMB(mb); err != nil {
		log.Fatalf("hermex-admin: set-log-spill: %v", err)
	}
	outf("log spill limit set to %d MB\n", mb)
}

func runSetSpamRetention(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetSpamHistorySettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-spam-retention: %v", err)
		}
		outf("spam history retention: %d verdicts (configured=%t)\n", st.Retain, found)
		return
	}
	retain, err := strconv.Atoi(c.args[1])
	if err != nil || retain < 1 {
		log.Fatalf("hermex-admin: set-spam-retention: invalid count %q", c.args[1])
	}
	if err := c.dir.SetSpamHistorySettings(directory.SpamHistorySettings{Retain: retain}); err != nil {
		log.Fatalf("hermex-admin: set-spam-retention: %v", err)
	}
	outf("spam history retention set to %d verdicts\n", retain)
}

func parseMailReportRetentionFlag(arg string, rs *directory.MailReportSettings) error {
	switch {
	case strings.HasPrefix(arg, "--aggregate-days="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--aggregate-days="))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid aggregate-days %q", arg)
		}
		rs.AggregateDays = n
	case strings.HasPrefix(arg, "--failure-days="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--failure-days="))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid failure-days %q", arg)
		}
		rs.FailureDays = n
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetMailReportRetention(c *cmdContext) {
	rs, found, err := c.dir.GetMailReportSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-mail-report-retention: %v", err)
	}
	if !found {
		rs = directory.MailReportSettings{
			AggregateDays: directory.DefaultMailReportAggregateDays,
			FailureDays:   directory.DefaultMailReportFailureDays,
		}
	}
	if len(c.args) == 1 {
		outf("mail report retention: aggregate=%d days, failure=%d days\n", rs.AggregateDays, rs.FailureDays)
		return
	}
	for idx := range c.args[1:] {
		if err := parseMailReportRetentionFlag(c.args[1+idx], &rs); err != nil {
			log.Fatalf("hermex-admin: set-mail-report-retention: %v", err)
		}
	}
	if err := c.dir.SetMailReportSettings(rs); err != nil {
		log.Fatalf("hermex-admin: set-mail-report-retention: %v", err)
	}
	outf("mail report retention updated: aggregate=%d days, failure=%d days\n", rs.AggregateDays, rs.FailureDays)
}

func runSetDMARCSending(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetDMARCReportSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-dmarc-sending: %v", err)
		}
		outf("DMARC aggregate sending: %t\n", found && st.Enabled)
		return
	}
	b, err := parseOnOffFlag(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-dmarc-sending: %v", err)
	}
	if err := c.dir.SetDMARCReportSettings(directory.DMARCReportSettings{Enabled: *b}); err != nil {
		log.Fatalf("hermex-admin: set-dmarc-sending: %v", err)
	}
	outf("DMARC aggregate sending set to %t\n", *b)
}

func runSetTLSRPTSending(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetTLSRPTReportSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-tlsrpt-sending: %v", err)
		}
		outf("SMTP TLS-RPT sending: %t\n", !found || st.Enabled)
		return
	}
	b, err := parseOnOffFlag(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-tlsrpt-sending: %v", err)
	}
	if err := c.dir.SetTLSRPTReportSettings(directory.TLSRPTReportSettings{Enabled: *b}); err != nil {
		log.Fatalf("hermex-admin: set-tlsrpt-sending: %v", err)
	}
	outf("SMTP TLS-RPT sending set to %t\n", *b)
}

func runShowMailReport(c *cmdContext) {
	kind := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: show-mail-report: invalid id %q", c.args[2])
	}
	var payload any
	var found bool
	switch kind {
	case "dmarc":
		payload, found, err = c.dir.GetDMARCReport(id)
	case "tlsrpt":
		payload, found, err = c.dir.GetTLSReport(id)
	case "failure":
		payload, found, err = c.dir.GetDMARCFailure(id)
	default:
		log.Fatalf("hermex-admin: show-mail-report: unknown kind %q", kind)
	}
	if err != nil {
		log.Fatalf("hermex-admin: show-mail-report: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-mail-report: %s report %d not found", kind, id)
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-mail-report: %v", err)
	}
	outln(string(raw))
}

func runListHealthTargets(c *cmdContext) {
	targets, err := c.dir.ListHealthTargets()
	if err != nil {
		log.Fatalf("hermex-admin: list-health-targets: %v", err)
	}
	if len(targets) == 0 {
		outln("no health targets configured")
		return
	}
	outf("%-6s %-20s %s\n", "ID", "NAME", "URL")
	for idx := range targets {
		t := targets[idx]
		outf("%-6d %-20s %s\n", t.ID, t.Name, t.URL)
	}
}

func runDeleteHealthTarget(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-health-target: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteHealthTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-health-target: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-health-target: target %d not found", id)
	}
	outf("health target %d deleted\n", id)
}

func runListAllDevices(c *cmdContext) {
	recs, err := c.dir.ListActiveSessions(time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: list-all-devices: %v", err)
	}
	if len(recs) == 0 {
		outln("no active sessions found")
		return
	}
	outf("%-12s %-28s %-18s %-15s %-15s %s\n", "ID", "USER", "DEVICE-ID", "TYPE", "IP", "LAST-UPDATE")
	for idx := range recs {
		s := recs[idx]
		outf("%-12s %-28s %-18s %-15s %-15s %s\n", s.ID, s.Username, s.DeviceID, s.DeviceType, s.IP, time.Unix(s.LastUpdate, 0).UTC().Format(time.RFC3339))
	}
}

func runTaskqStatus(c *cmdContext) {
	tasks, err := c.dir.ListTasks(100)
	if err != nil {
		log.Fatalf("hermex-admin: taskq-status: %v", err)
	}
	if len(tasks) == 0 {
		outln("no background tasks found")
		return
	}
	outf("%-6s %-22s %-12s %-25s %s\n", "ID", "TYPE", "STATUS", "CREATED BY", "MESSAGE")
	for idx := range tasks {
		t := tasks[idx]
		outf("%-6d %-22s %-12s %-25s %s\n", t.ID, t.Type, t.Status, t.CreatedBy, t.Message)
	}
}

func runListMailboxFailures(c *cmdContext) {
	dsn := c.cfg.LogDSN()
	if dsn == "" {
		log.Fatal("hermex-admin: list-mailbox-failures: central log DSN disabled or not configured")
	}
	reader, err := logging.NewReader(dsn)
	if err != nil {
		log.Fatalf("hermex-admin: list-mailbox-failures: %v", err)
	}
	defer closeLogged("log reader", reader)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entries, err := reader.RecentByEvent(ctx, "delivery.mailbox_unusable", 200)
	if err != nil {
		log.Fatalf("hermex-admin: list-mailbox-failures: %v", err)
	}
	if len(entries) == 0 {
		outln("no permanent mailbox failures found")
		return
	}
	outf("%-20s %-30s %s\n", "TIME (UTC)", "USER", "ERROR")
	for idx := range entries {
		e := entries[idx]
		outf("%-20s %-30s %s\n", e.Time.UTC().Format("2006-01-02 15:04:05"), e.User, e.Err)
	}
}

func runSetAutoReplySettings(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetAutoReplySettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-autoreply-settings: %v", err)
		}
		prefix := directory.DefaultAutoReplySubjectPrefix
		if found && st.SubjectPrefix != "" {
			prefix = st.SubjectPrefix
		}
		outf("auto-reply subject prefix: %q\n", prefix)
		return
	}
	prefix := strings.TrimSpace(c.args[1])
	if prefix == "default" || prefix == "" {
		prefix = directory.DefaultAutoReplySubjectPrefix
	}
	if err := c.dir.SetAutoReplySettings(directory.AutoReplySettings{SubjectPrefix: prefix}); err != nil {
		log.Fatalf("hermex-admin: set-autoreply-settings: %v", err)
	}
	outf("auto-reply subject prefix set to %q\n", prefix)
}

func parseRelaySettingFlag(arg string, st *directory.RelaySettings) error {
	if handled, err := parseRelayRetryFlag(arg, st); handled {
		return err
	}
	if handled, err := parseRelayLaneFlag(arg, st); handled {
		return err
	}
	if handled, err := parseRelaySMTPExtFlag(arg, st); handled {
		return err
	}
	if handled, err := parseRelayInboundFlag(arg, st); handled {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseRelayInboundFlag(arg string, st *directory.RelaySettings) (bool, error) {
	if handled, err := parseRelayInboundBoolFlag(arg, st); handled {
		return true, err
	}
	return parseRelayInboundValueFlag(arg, st)
}

func parseRelayInboundBoolFlag(arg string, st *directory.RelaySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--rrvs="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--rrvs="))
		if err != nil {
			return true, err
		}
		st.RRVSEnabled = &v
		return true, nil
	case strings.HasPrefix(arg, "--rrvs-reject-unknown="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--rrvs-reject-unknown="))
		if err != nil {
			return true, err
		}
		st.RRVSRejectUnknown = v
		return true, nil
	case strings.HasPrefix(arg, "--no-soliciting="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--no-soliciting="))
		if err != nil {
			return true, err
		}
		st.NoSolicitingEnabled = v
		return true, nil
	case strings.HasPrefix(arg, "--xclient-allow-login="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--xclient-allow-login="))
		if err != nil {
			return true, err
		}
		st.XClientAllowLogin = v
		return true, nil
	default:
		return false, nil
	}
}

func parseRelayInboundValueFlag(arg string, st *directory.RelaySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--no-soliciting-keywords="):
		st.NoSolicitingKeywords = splitCLICSV(strings.TrimPrefix(arg, "--no-soliciting-keywords="))
		return true, nil
	case strings.HasPrefix(arg, "--xclient-trusted-cidrs="):
		st.XClientTrustedCIDRs = splitCLICSV(strings.TrimPrefix(arg, "--xclient-trusted-cidrs="))
		return true, nil
	case strings.HasPrefix(arg, "--greet-pause-exempt-cidrs="):
		st.GreetPauseExemptCIDRs = splitCLICSV(strings.TrimPrefix(arg, "--greet-pause-exempt-cidrs="))
		return true, nil
	case strings.HasPrefix(arg, "--greet-pause-ms="):
		return true, parseRelayNonNegFlag(arg, "--greet-pause-ms=", &st.GreetPauseMS)
	default:
		return false, nil
	}
}

func parseRelaySMTPExtFlag(arg string, st *directory.RelaySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--future-release="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--future-release="))
		if err != nil {
			return true, err
		}
		st.FutureReleaseEnabled = &v
		return true, nil
	case strings.HasPrefix(arg, "--deliverby="):
		v, err := parseOnOffBool(strings.TrimPrefix(arg, "--deliverby="))
		if err != nil {
			return true, err
		}
		st.DeliverByEnabled = &v
		return true, nil
	default:
		return parseRelaySMTPExtIntFlag(arg, st)
	}
}

func parseRelaySMTPExtIntFlag(arg string, st *directory.RelaySettings) (bool, error) {
	intFlags := []struct {
		prefix string
		dst    *int
	}{
		{"--future-release-max=", &st.FutureReleaseMaxSeconds},
		{"--future-release-user-quota=", &st.FutureReleaseUserQuota},
		{"--future-release-system-quota=", &st.FutureReleaseSystemQuota},
		{"--deliverby-min=", &st.DeliverByMinSeconds},
		{"--smtp-mail-max=", &st.SMTPMailMax},
		{"--smtp-rcpt-max=", &st.SMTPRcptMax},
		{"--smtp-rcpt-domain-max=", &st.SMTPRcptDomainMax},
	}
	for _, f := range intFlags {
		if strings.HasPrefix(arg, f.prefix) {
			return true, parseRelayPosFlag(arg, f.prefix, f.dst)
		}
	}
	return false, nil
}

func parseRelayRetryFlag(arg string, st *directory.RelaySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--backoff="):
		return true, parseRelayPosFlag(arg, "--backoff=", &st.BackoffSeconds)
	case strings.HasPrefix(arg, "--attempts="):
		return true, parseRelayPosFlag(arg, "--attempts=", &st.MaxAttempts)
	case strings.HasPrefix(arg, "--dsn-delay="):
		return true, parseRelayNonNegFlag(arg, "--dsn-delay=", &st.DSNDelaySeconds)
	default:
		return false, nil
	}
}

func parseRelayLaneFlag(arg string, st *directory.RelaySettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--high-weight="):
		return true, parseRelayNonNegFlag(arg, "--high-weight=", &st.LaneHighWeight)
	case strings.HasPrefix(arg, "--normal-weight="):
		return true, parseRelayNonNegFlag(arg, "--normal-weight=", &st.LaneNormalWeight)
	case strings.HasPrefix(arg, "--bulk-weight="):
		return true, parseRelayNonNegFlag(arg, "--bulk-weight=", &st.LaneBulkWeight)
	case strings.HasPrefix(arg, "--high-backoff="):
		return true, parseRelayPosFlag(arg, "--high-backoff=", &st.HighBackoffSeconds)
	case strings.HasPrefix(arg, "--bulk-backoff="):
		return true, parseRelayPosFlag(arg, "--bulk-backoff=", &st.BulkBackoffSeconds)
	default:
		return false, nil
	}
}

func parseRelayNonNegFlag(arg, prefix string, dst *int) error {
	n, err := strconv.Atoi(strings.TrimPrefix(arg, prefix))
	if err != nil || n < 0 {
		return fmt.Errorf("invalid %s", arg)
	}
	*dst = n
	return nil
}

func parseRelayPosFlag(arg, prefix string, dst *int) error {
	n, err := strconv.Atoi(strings.TrimPrefix(arg, prefix))
	if err != nil || n < 1 {
		return fmt.Errorf("invalid %s", arg)
	}
	*dst = n
	return nil
}

func runSetRelaySettings(c *cmdContext) {
	st, found, err := c.dir.GetRelaySettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-relay-settings: %v", err)
	}
	if !found {
		st = directory.NormalizeRelaySettings(directory.RelaySettings{
			BackoffSeconds: directory.DefaultRelayBackoffSeconds,
			MaxAttempts:    directory.DefaultRelayMaxAttempts,
		})
	} else {
		st = directory.NormalizeRelaySettings(st)
	}
	if len(c.args) == 1 {
		outf("relay settings: backoff=%ds max_attempts=%d dsn_delay=%ds weights=%d/%d/%d high_backoff=%ds bulk_backoff=%ds future_release=%t(max=%ds,quota=%d/%d) deliverby=%t(min=%ds) limits=mail:%d/rcpt:%d/domain:%d rrvs=%t(reject_unknown=%t) no_soliciting=%t(%s) xclient_cidrs=%s(allow_login=%t) greet_pause=%dms(%s) (configured=%t)\n",
			st.BackoffSeconds, st.MaxAttempts, st.DSNDelaySeconds,
			st.LaneHighWeight, st.LaneNormalWeight, st.LaneBulkWeight,
			st.HighBackoffSeconds, st.BulkBackoffSeconds,
			st.IsFutureReleaseEnabled(), st.FutureReleaseMaxSeconds, st.FutureReleaseUserQuota, st.FutureReleaseSystemQuota,
			st.IsDeliverByEnabled(), st.DeliverByMinSeconds,
			st.SMTPMailMax, st.SMTPRcptMax, st.SMTPRcptDomainMax,
			st.IsRRVSEnabled(), st.RRVSRejectUnknown,
			st.NoSolicitingEnabled, strings.Join(st.NoSolicitingKeywords, ","),
			strings.Join(st.XClientTrustedCIDRs, ","), st.XClientAllowLogin,
			st.GreetPauseMS, strings.Join(st.GreetPauseExemptCIDRs, ","), found)
		return
	}
	for idx := range c.args[1:] {
		if err := parseRelaySettingFlag(c.args[1+idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-relay-settings: %v", err)
		}
	}
	if err := directory.ValidateRelaySettings(st); err != nil {
		log.Fatalf("hermex-admin: set-relay-settings: %v", err)
	}
	if err := c.dir.SetRelaySettings(st); err != nil {
		log.Fatalf("hermex-admin: set-relay-settings: %v", err)
	}
	outf("relay settings updated: backoff=%ds max_attempts=%d dsn_delay=%ds weights=%d/%d/%d high_backoff=%ds bulk_backoff=%ds future_release=%t(max=%ds,quota=%d/%d) deliverby=%t(min=%ds) limits=mail:%d/rcpt:%d/domain:%d rrvs=%t(reject_unknown=%t) no_soliciting=%t(%s) xclient_cidrs=%s(allow_login=%t) greet_pause=%dms(%s)\n",
		st.BackoffSeconds, st.MaxAttempts, st.DSNDelaySeconds,
		st.LaneHighWeight, st.LaneNormalWeight, st.LaneBulkWeight,
		st.HighBackoffSeconds, st.BulkBackoffSeconds,
		st.IsFutureReleaseEnabled(), st.FutureReleaseMaxSeconds, st.FutureReleaseUserQuota, st.FutureReleaseSystemQuota,
		st.IsDeliverByEnabled(), st.DeliverByMinSeconds,
		st.SMTPMailMax, st.SMTPRcptMax, st.SMTPRcptDomainMax,
		st.IsRRVSEnabled(), st.RRVSRejectUnknown,
		st.NoSolicitingEnabled, strings.Join(st.NoSolicitingKeywords, ","),
		strings.Join(st.XClientTrustedCIDRs, ","), st.XClientAllowLogin,
		st.GreetPauseMS, strings.Join(st.GreetPauseExemptCIDRs, ","))
}

func validateDigestSettings(st directory.DigestSettings) error {
	if st.IntervalHours < 1 {
		return fmt.Errorf("interval must be at least 1 hour")
	}
	if st.BaseURL != "" {
		u, err := url.Parse(st.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid base-url %q (must be http:// or https://)", st.BaseURL)
		}
	}
	if st.Enabled && st.BaseURL == "" {
		return fmt.Errorf("base-url is required when digest is enabled")
	}
	return nil
}

func runSetDigestSettings(c *cmdContext) {
	st, found, err := c.dir.GetDigestSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-digest-settings: %v", err)
	}
	if !found && st.IntervalHours == 0 {
		st.IntervalHours = 24
	}
	if len(c.args) == 1 {
		outf("digest settings: enabled=%t interval=%dh base_url=%q\n", st.Enabled, st.IntervalHours, st.BaseURL)
		return
	}
	for idx := range c.args[1:] {
		if err := parseDigestFlag(c.args[1+idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-digest-settings: %v", err)
		}
	}
	if err := validateDigestSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-digest-settings: %v", err)
	}
	if err := c.dir.SetDigestSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-digest-settings: %v", err)
	}
	outf("digest settings updated: enabled=%t interval=%dh base_url=%q\n", st.Enabled, st.IntervalHours, st.BaseURL)
}

func parseDigestFlag(arg string, st *directory.DigestSettings) error {
	switch {
	case arg == "--enable":
		st.Enabled = true
	case arg == "--disable":
		st.Enabled = false
	case strings.HasPrefix(arg, "--interval="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--interval="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid interval %q", arg)
		}
		st.IntervalHours = n
	case strings.HasPrefix(arg, "--base-url="):
		st.BaseURL = strings.TrimSpace(strings.TrimPrefix(arg, "--base-url="))
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetSizeLimits(c *cmdContext) {
	sl, found, err := c.dir.GetSizeLimits()
	if err != nil {
		log.Fatalf("hermex-admin: set-size-limits: %v", err)
	}
	if len(c.args) == 1 {
		if !found {
			outln("using default protocol size limits (no overrides saved)")
			return
		}
		raw, err := json.MarshalIndent(sl, "", "  ")
		if err != nil {
			log.Fatalf("hermex-admin: set-size-limits: %v", err)
		}
		outln(string(raw))
		return
	}
	for idx := range c.args[1:] {
		if err := parseSizeLimitFlag(c.args[1+idx], &sl); err != nil {
			log.Fatalf("hermex-admin: set-size-limits: %v", err)
		}
	}
	if err := c.dir.SetSizeLimits(sl); err != nil {
		log.Fatalf("hermex-admin: set-size-limits: %v", err)
	}
	outln("protocol size limits updated")
}

func parseSizeLimitFlag(arg string, sl *directory.SizeLimits) error {
	if handled, err := parseSizeLimitMBFlag(arg, sl); handled || err != nil {
		return err
	}
	if handled, err := parseSizeLimitBoolFlag(arg, sl); handled || err != nil {
		return err
	}
	return parseSizeLimitCountFlag(arg, sl)
}

func parseSizeLimitBoolFlag(arg string, sl *directory.SizeLimits) (bool, error) {
	val, ok := strings.CutPrefix(arg, "--imap-literal-plus=")
	if !ok {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "on", "true", "1":
		sl.IMAPLiteralPlus = true
		return true, nil
	case "off", "false", "0":
		sl.IMAPLiteralPlus = false
		return true, nil
	default:
		return true, fmt.Errorf("invalid boolean value %q for --imap-literal-plus (use on or off)", val)
	}
}

func parseSizeLimitMBFlag(arg string, sl *directory.SizeLimits) (bool, error) {
	mbFlags := []struct {
		prefix string
		target *int64
	}{
		{"--imap-literal-mb=", &sl.IMAPLiteralBytes},
		{"--ews-request-mb=", &sl.EWSRequestBytes},
		{"--activesync-request-mb=", &sl.ActiveSyncRequestBytes},
		{"--dav-ical-mb=", &sl.DAVICalBytes},
		{"--dav-vcard-mb=", &sl.DAVVCardBytes},
		{"--webmail-request-mb=", &sl.WebmailRequestBytes},
		{"--mapi-request-mb=", &sl.MapiRequestBytes},
		{"--mapi-upload-mb=", &sl.MapiUploadMessageBytes},
		{"--webmail-preview-mb=", &sl.WebmailPreviewMaxBytes},
		{"--tlsrpt-mb=", &sl.TLSReportBytes},
		{"--dav-attachment-mb=", &sl.DAVMaxAttachmentBytes},
	}
	for idx := range mbFlags {
		if val, ok := strings.CutPrefix(arg, mbFlags[idx].prefix); ok {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return true, fmt.Errorf("invalid MB value %q", val)
			}
			*mbFlags[idx].target = n * 1024 * 1024
			return true, nil
		}
	}
	return false, nil
}

func parseSizeLimitCountFlag(arg string, sl *directory.SizeLimits) error {
	countFlags := []struct {
		prefix string
		target *int64
	}{
		{"--freebusy-max-targets=", &sl.FreeBusyMaxTargets},
		{"--imap-line-bytes=", &sl.IMAPCommandLineBytes},
		{"--imap-message-limit=", &sl.IMAPMessageLimit},
		{"--pop3-line-bytes=", &sl.POP3CommandLineBytes},
		{"--smtp-line-bytes=", &sl.SMTPCommandLineBytes},
		{"--ews-sub-timeout=", &sl.EWSSubscriptionTimeoutMinutes},
		{"--dav-attachments-per-resource=", &sl.DAVMaxAttachmentsPerResource},
	}
	for idx := range countFlags {
		if val, ok := strings.CutPrefix(arg, countFlags[idx].prefix); ok {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid numeric value %q", val)
			}
			*countFlags[idx].target = n
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func resolveOptionalGlobalDomainCLI(c *cmdContext, domain string) *int64 {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}
	id, err := resolveDomainID(c.dir, domain)
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", c.args[0], err)
	}
	return &id
}

func runListSieveGlobalScripts(c *cmdContext) {
	var domain string
	for _, arg := range c.args[1:] {
		val, ok := strings.CutPrefix(arg, "--domain=")
		if !ok {
			log.Fatalf("hermex-admin: list-sieve-global-scripts: unknown option %q", arg)
		}
		domain = val
	}
	items, err := c.dir.ListSieveGlobalScripts(resolveOptionalGlobalDomainCLI(c, domain))
	if err != nil {
		log.Fatalf("hermex-admin: list-sieve-global-scripts: %v", err)
	}
	if items == nil {
		items = []directory.SieveGlobalScript{}
	}
	printJSONCLI("list-sieve-global-scripts", items)
}

func runSetSieveGlobalScript(c *cmdContext) {
	name, domain, script, err := parseSetSieveGlobalFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-global-script: %v", err)
	}
	if _, perr := sieve.Parse(script); perr != nil {
		log.Fatalf("hermex-admin: set-sieve-global-script: invalid sieve script: %v", perr)
	}
	var domID int64
	if ptr := resolveOptionalGlobalDomainCLI(c, domain); ptr != nil {
		domID = *ptr
	}
	if err := c.dir.UpsertSieveGlobalScript(domID, name, script); err != nil {
		log.Fatalf("hermex-admin: set-sieve-global-script: %v", err)
	}
	outln("global Sieve script saved")
}

func parseSetSieveGlobalFlags(args []string) (name, domain, script string, err error) {
	for _, arg := range args {
		if handled, herr := applyGlobalScriptFlag(arg, &name, &domain, &script); handled {
			if herr != nil {
				return "", "", "", herr
			}
			continue
		}
		return "", "", "", fmt.Errorf("unknown option %q", arg)
	}
	if name == "" || strings.TrimSpace(script) == "" {
		return "", "", "", fmt.Errorf("--name and --script or --file are required")
	}
	return name, domain, script, nil
}

func applyGlobalScriptFlag(arg string, name, domain, script *string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		*name = strings.TrimSpace(strings.TrimPrefix(arg, "--name="))
	case strings.HasPrefix(arg, "--domain="):
		*domain = strings.TrimSpace(strings.TrimPrefix(arg, "--domain="))
	case strings.HasPrefix(arg, "--script="):
		*script = strings.TrimPrefix(arg, "--script=")
	case strings.HasPrefix(arg, "--file="):
		raw, err := os.ReadFile(strings.TrimPrefix(arg, "--file=")) // #nosec G304 -- operator-supplied local script file
		if err != nil {
			return true, err
		}
		*script = string(raw)
	default:
		return false, nil
	}
	return true, nil
}

func runDeleteSieveGlobalScript(c *cmdContext) {
	var name, domain string
	for _, arg := range c.args[1:] {
		if v, ok := strings.CutPrefix(arg, "--name="); ok {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(arg, "--domain="); ok {
			domain = strings.TrimSpace(v)
		} else {
			log.Fatalf("hermex-admin: delete-sieve-global-script: unknown option %q", arg)
		}
	}
	if name == "" {
		log.Fatalf("hermex-admin: delete-sieve-global-script: --name is required")
	}
	var domID int64
	if ptr := resolveOptionalGlobalDomainCLI(c, domain); ptr != nil {
		domID = *ptr
	}
	deleted, err := c.dir.DeleteSieveGlobalScript(domID, name)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sieve-global-script: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sieve-global-script: script not found")
	}
	outln("global Sieve script deleted")
}
