package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/contactdedup"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

var contactDedupCommands = []command{
	{name: "contact-dedup-settings", args: "[--enabled=on|off] [--allow-gal=on|off] [--allow-mail=on|off] [--allow-cross-folder=on|off] [--threshold=N] [--max-mail-scan=N] [--undo-days=N]", note: "show or update contact deduplication settings", minArgs: 1, maxArgs: 8, run: runContactDedupSettings},
	{name: "scan-contact-duplicates", args: "<email> [--cross-folder=on|off] [--threshold=N] [--json]", note: "scan a mailbox for duplicate contacts", minArgs: 2, maxArgs: 5, run: runScanContactDuplicates},
	{name: "merge-contact-duplicates", args: "<email> [options]...", note: "merge duplicate contacts (--primary=ID --secondary=ID1,ID2 or --all [--min-confidence=N] [--dry-run])", minArgs: 2, maxArgs: 0, run: runMergeContactDuplicates},
	{name: "contact-merge-history", args: "<email> [limit]", note: "list contact merge history records", minArgs: 2, maxArgs: 3, run: runContactMergeHistory},
	{name: "undo-contact-merge", args: "<email> <history-id>", note: "undo one contact merge operation", minArgs: 3, maxArgs: 3, run: runUndoContactMerge},
	{name: "enrich-contacts", args: "<email> [--apply] [--sources=gal,mail] [--max-messages=N] [--json]", note: "scan or apply local contact enrichment", minArgs: 2, maxArgs: 6, run: runEnrichContacts},
}

func init() {
	commands = append(commands, contactDedupCommands...)
}

func loadContactDedupSettingsCLI(dir *directory.SQLDirectory) (directory.ContactDedupSettings, error) {
	cur, found, err := dir.GetContactDedupSettings()
	if err != nil {
		return directory.ContactDedupSettings{}, err
	}
	if !found {
		return directory.DefaultContactDedupSettings(), nil
	}
	return cur, nil
}

func applyContactDedupFlags(args []string, cur directory.ContactDedupSettings) (directory.ContactDedupSettings, error) {
	for _, arg := range args {
		if err := applyOneContactDedupFlag(arg, &cur); err != nil {
			return directory.ContactDedupSettings{}, err
		}
	}
	if err := directory.ValidateContactDedupSettings(cur); err != nil {
		return directory.ContactDedupSettings{}, err
	}
	return cur, nil
}

func applyOneContactDedupFlag(arg string, dst *directory.ContactDedupSettings) error {
	if handled, err := applyContactDedupBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyContactDedupNumFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func applyContactDedupBoolFlag(arg string, dst *directory.ContactDedupSettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--enabled="))
		if v != nil {
			dst.Enabled = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--allow-gal="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--allow-gal="))
		if v != nil {
			dst.AllowGALEnrichment = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--allow-mail="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--allow-mail="))
		if v != nil {
			dst.AllowMailEnrichment = *v
		}
		return true, err
	case strings.HasPrefix(arg, "--allow-cross-folder="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--allow-cross-folder="))
		if v != nil {
			dst.AllowCrossFolder = *v
		}
		return true, err
	default:
		return false, nil
	}
}

func applyContactDedupNumFlag(arg string, dst *directory.ContactDedupSettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--threshold="):
		v, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--threshold="), 64)
		dst.NameSimilarityThreshold = v
		return true, err
	case strings.HasPrefix(arg, "--max-mail-scan="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-mail-scan="))
		dst.MaxMailScanMessages = v
		return true, err
	case strings.HasPrefix(arg, "--undo-days="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--undo-days="))
		dst.UndoRetentionDays = v
		return true, err
	default:
		return false, nil
	}
}

func runContactDedupSettings(c *cmdContext) {
	cur, err := loadContactDedupSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: contact-dedup-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, err := applyContactDedupFlags(c.args[1:], cur)
		if err != nil {
			log.Fatalf("hermex-admin: contact-dedup-settings: %v", err)
		}
		if err := c.dir.SetContactDedupSettings(next); err != nil {
			log.Fatalf("hermex-admin: contact-dedup-settings: %v", err)
		}
		cur, err = loadContactDedupSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: contact-dedup-settings: %v", err)
		}
	}
	outf("enabled=%t allow_gal=%t allow_mail=%t allow_cross_folder=%t threshold=%.2f max_mail_scan=%d undo_days=%d\n",
		cur.Enabled, cur.AllowGALEnrichment, cur.AllowMailEnrichment, cur.AllowCrossFolder,
		cur.NameSimilarityThreshold, cur.MaxMailScanMessages, cur.UndoRetentionDays)
}

func mustOpenCLIUserStore(c *cmdContext, email string) (directory.UserDetail, *objectstore.Store) {
	u, found, err := c.dir.GetUser(strings.ToLower(strings.TrimSpace(email)))
	if err != nil || !found {
		log.Fatalf("hermex-admin: user %q not found", email)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: open store for %q: %v", email, err)
	}
	return u, st
}

func runScanContactDuplicates(c *cmdContext) {
	u, st := mustOpenCLIUserStore(c, c.args[1])
	defer closeCLIStore(st)
	opt, asJSON := parseScanCLIOpts(c.args[2:])
	res, err := contactdedup.Scan(st, opt)
	if err != nil {
		log.Fatalf("hermex-admin: scan-contact-duplicates: %v", err)
	}
	if asJSON {
		printJSONLine(res)
		return
	}
	outf("mailbox=%s total=%d clusters=%d cross_folder=%t\n", u.Username, res.TotalContacts, len(res.Clusters), res.CrossFolder)
	for i := range res.Clusters {
		cl := res.Clusters[i]
		outf("cluster=%s confidence=%.2f primary=%d contacts=%d\n", cl.ClusterID, cl.Confidence, cl.SuggestedPrimaryID, len(cl.Contacts))
	}
}

func parseScanCLIOpts(args []string) (contactdedup.ScanOptions, bool) {
	opt := contactdedup.ScanOptions{}
	asJSON := false
	for _, arg := range args {
		switch {
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "--cross-folder="):
			if v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--cross-folder=")); err == nil && v != nil {
				opt.CrossFolder = *v
			}
		case strings.HasPrefix(arg, "--threshold="):
			if v, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--threshold="), 64); err == nil {
				opt.Threshold = v
			}
		}
	}
	return opt, asJSON
}

func runMergeContactDuplicates(c *cmdContext) {
	u, st := mustOpenCLIUserStore(c, c.args[1])
	defer closeCLIStore(st)
	primaryID, secIDs, batchAll, minConf, cross, dryRun := parseMergeCLIFlags(c.args[2:])
	if batchAll {
		res, snaps, err := contactdedup.BatchMerge(st, contactdedup.BatchMergeRequest{
			CrossFolder: cross, MinConfidence: minConf, DryRun: dryRun,
		})
		if err != nil {
			log.Fatalf("hermex-admin: merge-contact-duplicates: %v", err)
		}
		if !dryRun {
			saveCLIMergeSnaps(c.dir, u.Username, snaps)
		}
		outf("mailbox=%s clusters=%d merged=%d dry_run=%t\n", u.Username, res.ClusterCount, res.MergedCount, res.DryRun)
		return
	}
	res, snap, err := contactdedup.Merge(st, contactdedup.MergeRequest{
		PrimaryID: primaryID, SecondaryIDs: secIDs, DryRun: dryRun,
	})
	if err != nil {
		log.Fatalf("hermex-admin: merge-contact-duplicates: %v", err)
	}
	if !dryRun {
		res.HistoryID = saveOneCLIMergeSnap(c.dir, u.Username, snap)
	}
	outf("mailbox=%s primary=%d merged=%d history_id=%d dry_run=%t\n", u.Username, res.PrimaryID, len(res.SecondaryIDs), res.HistoryID, res.DryRun)
}

func parseMergeCLIFlags(args []string) (primaryID int64, secIDs []int64, batchAll bool, minConf float64, cross, dryRun bool) {
	for _, arg := range args {
		applyOneMergeCLIFlag(arg, &primaryID, &secIDs, &batchAll, &minConf, &cross, &dryRun)
	}
	return primaryID, secIDs, batchAll, minConf, cross, dryRun
}

func applyOneMergeCLIFlagsBool(arg string, batchAll, cross, dryRun *bool) bool {
	if arg == "--all" {
		*batchAll = true
		return true
	}
	if arg == "--dry-run" {
		*dryRun = true
		return true
	}
	if strings.HasPrefix(arg, "--cross-folder=") {
		if v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--cross-folder=")); err == nil && v != nil {
			*cross = *v
		}
		return true
	}
	return false
}

func applyOneMergeCLIFlag(arg string, primaryID *int64, secIDs *[]int64, batchAll *bool, minConf *float64, cross, dryRun *bool) {
	if applyOneMergeCLIFlagsBool(arg, batchAll, cross, dryRun) {
		return
	}
	if strings.HasPrefix(arg, "--min-confidence=") {
		if v, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--min-confidence="), 64); err == nil {
			*minConf = v
		}
	} else if strings.HasPrefix(arg, "--primary=") {
		if v, err := strconv.ParseInt(strings.TrimPrefix(arg, "--primary="), 10, 64); err == nil {
			*primaryID = v
		}
	} else if strings.HasPrefix(arg, "--secondary=") {
		*secIDs = parseIDList(strings.TrimPrefix(arg, "--secondary="))
	}
}

func parseIDList(raw string) []int64 {
	var out []int64
	for part := range strings.SplitSeq(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func saveCLIMergeSnaps(dir *directory.SQLDirectory, mailbox string, snaps []contactdedup.UndoSnapshot) int {
	saved := 0
	for i := range snaps {
		if id := saveOneCLIMergeSnap(dir, mailbox, snaps[i]); id > 0 {
			saved++
		}
	}
	return saved
}

func saveOneCLIMergeSnap(dir *directory.SQLDirectory, mailbox string, snap contactdedup.UndoSnapshot) int64 {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0
	}
	now := time.Now().Unix()
	id, err := dir.CreateContactMergeRecord(directory.ContactMergeRecord{
		MailboxEmail: mailbox,
		ActorEmail:   "cli",
		PrimaryID:    snap.PrimaryID,
		SecondaryIDs: snap.SecondaryIDs,
		PrimaryName:  snap.PrimaryName,
		MergedCount:  len(snap.SecondaryIDs),
		SnapshotJSON: string(raw),
		CreatedAt:    now,
		ExpiresAt:    now + int64(directory.DefaultContactDedupUndoDays)*86400,
	})
	if err != nil {
		log.Fatalf("hermex-admin: save merge history: %v", err)
	}
	return id
}

func runContactMergeHistory(c *cmdContext) {
	limit := 20
	if len(c.args) >= 3 {
		if n, err := strconv.Atoi(c.args[2]); err == nil && n > 0 {
			limit = n
		}
	}
	rows, err := c.dir.ListContactMergeRecords(c.args[1], limit)
	if err != nil {
		log.Fatalf("hermex-admin: contact-merge-history: %v", err)
	}
	for i := range rows {
		r := rows[i]
		outf("id=%d primary=%d merged=%d undone=%t name=%q\n", r.ID, r.PrimaryID, r.MergedCount, r.Undone, r.PrimaryName)
	}
}

func runUndoContactMerge(c *cmdContext) {
	hid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || hid <= 0 {
		log.Fatalf("hermex-admin: undo-contact-merge: invalid history id")
	}
	u, st := mustOpenCLIUserStore(c, c.args[1])
	defer closeCLIStore(st)
	rec, found, err := c.dir.GetContactMergeRecordForMailbox(hid, u.Username)
	if err != nil || !found {
		log.Fatalf("hermex-admin: undo-contact-merge: record %d not found", hid)
	}
	var snap contactdedup.UndoSnapshot
	if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
		log.Fatalf("hermex-admin: undo-contact-merge: %v", err)
	}
	if err := contactdedup.Undo(st, snap); err != nil {
		log.Fatalf("hermex-admin: undo-contact-merge: %v", err)
	}
	if _, err := c.dir.MarkContactMergeUndone(hid, u.Username); err != nil {
		log.Fatalf("hermex-admin: undo-contact-merge: %v", err)
	}
	outf("undone id=%d mailbox=%s\n", hid, u.Username)
}

type cliGALResolver struct{ dir *directory.SQLDirectory }

func (g cliGALResolver) LookupByEmails(caller string, emails []string) (map[string]contactdedup.GALProfile, error) {
	return contactdedup.BuildGALProfiles(caller, g.dir, g.dir, emails), nil
}

func runEnrichContacts(c *cmdContext) {
	u, st := mustOpenCLIUserStore(c, c.args[1])
	defer closeCLIStore(st)
	opt, apply, asJSON := parseEnrichCLIFlags(c.args[2:])
	res, err := contactdedup.ScanEnrichment(st, u.Username, cliGALResolver{dir: c.dir}, opt)
	if err != nil {
		log.Fatalf("hermex-admin: enrich-contacts: %v", err)
	}
	if apply {
		items := make([]contactdedup.EnrichApplyItem, len(res.Suggestions))
		for i := range res.Suggestions {
			items[i] = contactdedup.EnrichApplyItem{ContactID: res.Suggestions[i].ContactID, Changes: res.Suggestions[i].Changes}
		}
		ar, aErr := contactdedup.ApplyEnrichment(st, items)
		if aErr != nil {
			log.Fatalf("hermex-admin: enrich-contacts apply: %v", aErr)
		}
		outf("updated_contacts=%d updated_fields=%d skipped=%d\n", ar.UpdatedContacts, ar.UpdatedFields, ar.Skipped)
		return
	}
	if asJSON {
		printJSONLine(res)
		return
	}
	outf("mailbox=%s scanned_mail=%d suggestions=%d\n", u.Username, res.ScannedMail, len(res.Suggestions))
}

func parseEnrichCLIFlags(args []string) (contactdedup.EnrichScanOptions, bool, bool) {
	opt := contactdedup.EnrichScanOptions{AllowGAL: true, AllowMail: true, MaxMessages: 200}
	apply, asJSON := false, false
	for _, arg := range args {
		switch {
		case arg == "--apply":
			apply = true
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "--sources="):
			val := strings.ToLower(strings.TrimPrefix(arg, "--sources="))
			opt.AllowGAL = strings.Contains(val, "gal")
			opt.AllowMail = strings.Contains(val, "mail")
		case strings.HasPrefix(arg, "--max-messages="):
			if n, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-messages=")); err == nil && n > 0 {
				opt.MaxMessages = n
			}
		}
	}
	return opt, apply, asJSON
}

func closeCLIStore(st *objectstore.Store) {
	if err := st.Close(); err != nil {
		log.Printf("hermex-admin: close store: %v", err)
	}
}

func printJSONLine(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatalf("hermex-admin: json encode: %v", err)
	}
	outf("%s\n", string(b))
}
