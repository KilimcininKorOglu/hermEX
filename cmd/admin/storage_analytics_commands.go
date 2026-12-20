package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/storageanalytics"
)

var storageAnalyticsCommands = []command{
	{name: "storage-analytics-overview", args: "[--org-id=] [--domain-id=] [--days=] [--inactive-days=] [--account-kind=] [--top=] [--live=true|false]", note: "show quota growth trends, top attachments, inactive accounts, and volume", minArgs: 1, maxArgs: 8, run: runStorageAnalyticsOverview},
	{name: "storage-analytics-chargeback", args: "[--org-id=] [--days=] [--format=json|csv]", note: "generate organization chargeback report as JSON or CSV", minArgs: 1, maxArgs: 4, run: runStorageAnalyticsChargeback},
	{name: "run-storage-snapshot", note: "collect daily storage usage and attachment snapshot now", minArgs: 0, maxArgs: 0, run: runStorageSnapshotCLI},
	{name: "list-chargeback-rates", note: "list global and organization chargeback rate plans", minArgs: 0, maxArgs: 0, run: runListChargebackRates},
	{name: "set-chargeback-rate", args: "<org-id> [--currency=] [--mailbox-cents=] [--shared-cents=] [--included-gib=] [--gib-cents=] [--outbound-1k-cents=]", note: "create or update a chargeback rate plan (0 = global default)", minArgs: 2, maxArgs: 8, run: runSetChargebackRate},
	{name: "delete-chargeback-rate", args: "<org-id>", note: "delete a chargeback rate plan override", minArgs: 2, maxArgs: 2, run: runDeleteChargebackRate},
	{name: "show-storage-analytics-settings", note: "show storage analytics schedule, inactivity, and retention settings", minArgs: 0, maxArgs: 0, run: runShowStorageAnalyticsSettings},
	{name: "set-storage-analytics-settings", args: "[--enabled=true|false] [--hour-utc=] [--inactive-days=] [--retention-days=]", note: "update storage analytics schedule, inactivity, and retention settings", minArgs: 1, maxArgs: 5, run: runSetStorageAnalyticsSettings},
}

func init() {
	commands = append(commands, storageAnalyticsCommands...)
}

func printPrettyJSON(prefix string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", prefix, err)
	}
	outln(string(raw))
}

func parseStorageOverviewCLIFlags(args []string) (storageanalytics.OverviewOptions, error) {
	opts := storageanalytics.OverviewOptions{Days: 30, TopLimit: 10}
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return opts, fmt.Errorf("invalid option %q", args[i])
		}
		if err := applyStorageOverviewCLIFlag(k, v, &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyStorageOverviewCLIFlag(k, v string, opts *storageanalytics.OverviewOptions) error {
	switch k {
	case "--org-id", "--domain-id":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid %s value %q", k, v)
		}
		if k == "--org-id" {
			opts.OrgID = n
		} else {
			opts.DomainID = n
		}
	case "--days", "--inactive-days", "--top":
		return applyStorageOverviewIntFlag(k, v, opts)
	case "--account-kind":
		opts.AccountKind = strings.ToLower(strings.TrimSpace(v))
	case "--live":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		opts.Live = b
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func applyStorageOverviewIntFlag(k, v string, opts *storageanalytics.OverviewOptions) error {
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fmt.Errorf("invalid %s value %q", k, v)
	}
	switch k {
	case "--days":
		opts.Days = n
	case "--inactive-days":
		opts.InactiveDays = n
	case "--top":
		opts.TopLimit = n
	}
	return nil
}

func runStorageAnalyticsOverview(c *cmdContext) {
	opts, err := parseStorageOverviewCLIFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: storage-analytics-overview: %v", err)
	}
	ms := c.mailboxStore()
	rep, bErr := storageanalytics.BuildOverview(c.dir, ms.GetStorageAnalytics, opts, time.Now().UTC())
	if bErr != nil {
		log.Fatalf("hermex-admin: storage-analytics-overview: %v", bErr)
	}
	printPrettyJSON("storage-analytics-overview", rep)
}

func runStorageAnalyticsChargeback(c *cmdContext) {
	var orgID int64
	days := 30
	format := "json"
	for i := 1; i < len(c.args); i++ {
		k, v, ok := strings.Cut(c.args[i], "=")
		if !ok {
			log.Fatalf("hermex-admin: storage-analytics-chargeback: invalid option %q", c.args[i])
		}
		if err := applyChargebackCLIFlag(k, v, &orgID, &days, &format); err != nil {
			log.Fatalf("hermex-admin: storage-analytics-chargeback: %v", err)
		}
	}
	rep, err := storageanalytics.BuildChargebackReport(c.dir, orgID, days, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: storage-analytics-chargeback: %v", err)
	}
	if format == "csv" {
		raw, cErr := storageanalytics.RenderChargebackCSV(rep)
		if cErr != nil {
			log.Fatalf("hermex-admin: storage-analytics-chargeback: %v", cErr)
		}
		outln(strings.TrimRight(string(raw), "\r\n"))
		return
	}
	printPrettyJSON("storage-analytics-chargeback", rep)
}

func applyChargebackCLIFlag(k, v string, orgID *int64, days *int, format *string) error {
	switch k {
	case "--org-id":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid org-id %q", v)
		}
		*orgID = n
	case "--days":
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid days %q", v)
		}
		*days = n
	case "--format":
		f := strings.ToLower(strings.TrimSpace(v))
		if f != "json" && f != "csv" {
			return fmt.Errorf("invalid format %q", v)
		}
		*format = f
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func runStorageSnapshotCLI(c *cmdContext) {
	ms := c.mailboxStore()
	res, err := storageanalytics.CollectSnapshot(c.dir, ms.GetStorageAnalytics, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: run-storage-snapshot: %v", err)
	}
	printPrettyJSON("run-storage-snapshot", res)
}

func runListChargebackRates(c *cmdContext) {
	plans, err := c.dir.ListChargebackRatePlans()
	if err != nil {
		log.Fatalf("hermex-admin: list-chargeback-rates: %v", err)
	}
	printPrettyJSON("list-chargeback-rates", plans)
}

func parseChargebackRateCLIFlags(args []string, plan *directory.ChargebackRatePlan) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return fmt.Errorf("invalid option %q", args[i])
		}
		if err := applyChargebackRateCLIFlag(k, v, plan); err != nil {
			return err
		}
	}
	return directory.ValidateChargebackRatePlan(*plan)
}

func applyChargebackRateCLIFlag(k, v string, plan *directory.ChargebackRatePlan) error {
	if k == "--currency" {
		plan.Currency = strings.ToUpper(strings.TrimSpace(v))
		return nil
	}
	if k == "--included-gib" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return err
		}
		plan.IncludedGiBPerMailbox = f
		return nil
	}
	intMap := map[string]*int64{
		"--mailbox-cents":     &plan.PricePerMailboxCents,
		"--shared-cents":      &plan.PricePerSharedCents,
		"--gib-cents":         &plan.PricePerGiBCents,
		"--outbound-1k-cents": &plan.PricePer1KOutboundCent,
	}
	dst, ok := intMap[k]
	if !ok {
		return fmt.Errorf("unknown option %q", k)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return err
	}
	*dst = n
	return nil
}

func runSetChargebackRate(c *cmdContext) {
	orgID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || orgID < 0 {
		log.Fatalf("hermex-admin: set-chargeback-rate: invalid org-id %q", c.args[1])
	}
	plan, found, err := c.dir.GetChargebackRatePlan(orgID)
	if err != nil {
		log.Fatalf("hermex-admin: set-chargeback-rate: %v", err)
	}
	if !found {
		plan = directory.ChargebackRatePlan{OrgID: orgID, Currency: "USD"}
	}
	if err := parseChargebackRateCLIFlags(c.args[2:], &plan); err != nil {
		log.Fatalf("hermex-admin: set-chargeback-rate: %v", err)
	}
	if err := c.dir.UpsertChargebackRatePlan(plan); err != nil {
		log.Fatalf("hermex-admin: set-chargeback-rate: %v", err)
	}
	printPrettyJSON("set-chargeback-rate", plan)
}

func runDeleteChargebackRate(c *cmdContext) {
	orgID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || orgID < 0 {
		log.Fatalf("hermex-admin: delete-chargeback-rate: invalid org-id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteChargebackRatePlan(orgID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-chargeback-rate: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-chargeback-rate: rate plan %d not found", orgID)
	}
	outf("deleted chargeback rate plan for org %d\n", orgID)
}

func runShowStorageAnalyticsSettings(c *cmdContext) {
	set, configured, err := c.dir.GetStorageAnalyticsSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-storage-analytics-settings: %v", err)
	}
	if !configured {
		set = directory.DefaultStorageAnalyticsSettings()
	}
	printPrettyJSON("show-storage-analytics-settings", set)
}

func runSetStorageAnalyticsSettings(c *cmdContext) {
	set, configured, err := c.dir.GetStorageAnalyticsSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-storage-analytics-settings: %v", err)
	}
	if !configured {
		set = directory.DefaultStorageAnalyticsSettings()
	}
	for i := 1; i < len(c.args); i++ {
		if err := applyStorageSettingsFlag(c.args[i], &set); err != nil {
			log.Fatalf("hermex-admin: set-storage-analytics-settings: %v", err)
		}
	}
	if err := c.dir.SetStorageAnalyticsSettings(set); err != nil {
		log.Fatalf("hermex-admin: set-storage-analytics-settings: %v", err)
	}
	printPrettyJSON("set-storage-analytics-settings", set)
}

func applyStorageSettingsFlag(arg string, set *directory.StorageAnalyticsSettings) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("invalid option %q", arg)
	}
	if k == "--enabled" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		set.Enabled = b
		return nil
	}
	intMap := map[string]*int{
		"--hour-utc":       &set.SnapshotHourUTC,
		"--inactive-days":  &set.InactiveDaysDefault,
		"--retention-days": &set.RetentionDays,
	}
	dst, hit := intMap[k]
	if !hit {
		return fmt.Errorf("unknown option %q", k)
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return err
	}
	*dst = n
	return nil
}
