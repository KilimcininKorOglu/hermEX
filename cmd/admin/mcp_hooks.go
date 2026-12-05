package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func newOperatorHooks(dir *directory.SQLDirectory, db *sql.DB, cfg *config.Config) admin.OperatorHooks {
	return admin.OperatorHooks{
		EnsureSchema:       dir.EnsureSchema,
		ExportDKIM:         func(domain string) (string, error) { return exportDKIMHook(dir, domain) },
		ProvisionMailboxes: func() (int, error) { return provisionMailboxesHook(dir) },
		CheckMailbox: func(target string, repair, recover bool) (string, error) {
			return runCheckMailboxHook(dir, target, repair, recover)
		},
		SweepContent:     func(email string) (string, error) { return sweepContentHook(dir, email) },
		PruneEML:         func(target string, days int) (string, error) { return runPruneEMLHook(dir, target, days) },
		BackfillPreviews: func(target string) (string, error) { return runBackfillHook(dir, target) },
		MoveMail: func(email, srcFolder, dstFolder string, uids []uint32, copyOnly bool) (string, error) {
			return runMoveMailHook(dir, email, srcFolder, dstFolder, uids, copyOnly)
		},
		BackupMail: func(target, destDir string) (string, error) { return runBackupMailHook(dir, cfg, target, destDir) },
		BackupDB: func(includeLogs bool, output string) (string, error) {
			return runBackupDBHook(db, cfg, includeLogs, output)
		},
	}
}

func exportDKIMHook(dir *directory.SQLDirectory, domain string) (string, error) {
	pem, selector, found, err := dir.ExportDKIMKey(domain)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("%s has no DKIM key", domain)
	}
	return fmt.Sprintf("selector: %s._domainkey.%s\n%s", selector, domain, string(pem)), nil
}

func provisionMailboxesHook(dir *directory.SQLDirectory) (int, error) {
	dirs, err := dir.Maildirs()
	if err != nil {
		return 0, err
	}
	created := 0
	for _, md := range dirs {
		if _, statErr := os.Stat(filepath.Join(md, "objects.sqlite3")); statErr == nil {
			continue
		}
		st, oErr := objectstore.Open(md)
		if oErr != nil {
			return created, oErr
		}
		if cErr := st.Close(); cErr != nil {
			return created, cErr
		}
		created++
	}
	return created, nil
}

func sweepContentHook(dir *directory.SQLDirectory, email string) (string, error) {
	md, ok := dir.Resolve(email)
	if !ok {
		return "", fmt.Errorf("unknown mailbox %s", email)
	}
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return "", err
	}
	defer closeLogged("mailbox "+md, st)
	n, err := st.SweepOrphanContent()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("swept %d orphan files", n), nil
}

func resolveMaildirsErr(dir *directory.SQLDirectory, target string) ([]string, error) {
	if target == "all" {
		return dir.Maildirs()
	}
	md, ok := dir.Resolve(target)
	if !ok {
		return nil, fmt.Errorf("unknown mailbox %s", target)
	}
	return []string{md}, nil
}

func runCheckMailboxHook(dir *directory.SQLDirectory, target string, repair, recover bool) (string, error) {
	maildirs, err := resolveMaildirsErr(dir, target)
	if err != nil {
		return "", err
	}
	var lines []string
	for _, md := range maildirs {
		line, cErr := checkOneMailboxHook(md, repair, recover)
		if cErr != nil {
			return "", cErr
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"), nil
}

func checkOneMailboxHook(md string, repair, recover bool) (string, error) {
	findings, err := objectstore.CheckMailbox(md)
	if err != nil {
		return fmt.Sprintf("%s: error %v", md, err), nil
	}
	if recover {
		if rErr := recoverMailboxHook(md, findings); rErr != nil {
			return "", rErr
		}
	}
	if repair {
		if repErr := repairMailboxHook(md); repErr != nil {
			return "", repErr
		}
	}
	if repair || recover {
		findings, err = objectstore.CheckMailbox(md)
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s: %d finding(s)", md, len(findings)), nil
}

func recoverMailboxHook(md string, findings []objectstore.Finding) error {
	var names []string
	for _, f := range findings {
		if f.Kind == objectstore.FindingCorruptDatabase || f.Kind == objectstore.FindingUnreadableDatabase {
			names = append(names, f.File)
		}
	}
	if len(names) == 0 {
		return nil
	}
	_, err := objectstore.RecoverMailboxDatabases(md, names)
	return err
}

func repairMailboxHook(md string) error {
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return err
	}
	defer closeLogged("mailbox "+md, st)
	_, err = st.RepairMailbox()
	return err
}

func runPruneEMLHook(dir *directory.SQLDirectory, target string, days int) (string, error) {
	if days <= 0 {
		days = 30
	}
	maildirs, err := resolveMaildirsErr(dir, target)
	if err != nil {
		return "", err
	}
	cutoff := retentionCutoff(time.Now(), days)
	var files, boxes int
	var reclaimed int64
	for _, md := range maildirs {
		st, oErr := objectstore.OpenExisting(md)
		if oErr != nil {
			continue
		}
		n, bytes, pErr := st.PruneEMLCache(cutoff)
		closeLogged("mailbox "+md, st)
		if pErr != nil {
			return "", pErr
		}
		files += n
		reclaimed += bytes
		if n > 0 {
			boxes++
		}
	}
	return fmt.Sprintf("pruned %d cached wire copies (%d bytes) from %d mailbox(es)", files, reclaimed, boxes), nil
}

func runBackfillHook(dir *directory.SQLDirectory, target string) (string, error) {
	maildirs, err := resolveMaildirsErr(dir, target)
	if err != nil {
		return "", err
	}
	var rows, boxes int
	for _, md := range maildirs {
		st, oErr := objectstore.OpenExisting(md)
		if oErr != nil {
			continue
		}
		n, bErr := st.BackfillPreviews()
		closeLogged("mailbox "+md, st)
		if bErr != nil {
			return "", bErr
		}
		rows += n
		if n > 0 {
			boxes++
		}
	}
	return fmt.Sprintf("filled %d message row(s) in %d mailbox(es)", rows, boxes), nil
}

func runMoveMailHook(dir *directory.SQLDirectory, email, srcFolder, dstFolder string, uids []uint32, copyOnly bool) (string, error) {
	src, err := resolveFolderArg(srcFolder)
	if err != nil {
		return "", err
	}
	dst, err := resolveFolderArg(dstFolder)
	if err != nil {
		return "", err
	}
	md, ok := dir.Resolve(email)
	if !ok {
		return "", fmt.Errorf("unknown mailbox %s", email)
	}
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return "", err
	}
	defer closeLogged("mailbox "+md, st)
	moved := relocateAll(st, src, dst, uids, copyOnly)
	return fmt.Sprintf("processed %d/%d messages", moved, len(uids)), nil
}

func runBackupMailHook(dir *directory.SQLDirectory, cfg *config.Config, target, destDir string) (string, error) {
	if strings.TrimSpace(destDir) == "" {
		return "", fmt.Errorf("dest_dir is required")
	}
	maildirs, err := resolveMaildirsErr(dir, target)
	if err != nil {
		return "", err
	}
	var sources []backupSource
	for _, md := range maildirs {
		sources = append(sources, backupSource{md, backupRel(cfg, md)})
	}
	done, opened := copyStores(sources, destDir)
	return fmt.Sprintf("backed up %d/%d stores into %s", done, opened, destDir), nil
}

func runBackupDBHook(db *sql.DB, cfg *config.Config, includeLogs bool, output string) (string, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed != "" {
		if strings.ContainsRune(trimmed, '\x00') || !filepath.IsAbs(trimmed) {
			return "", fmt.Errorf("output path must be an absolute path")
		}
		trimmed = filepath.Clean(trimmed)
	}
	res, err := runBackupDBOp(db, cfg, backupDBOpts{IncludeLogs: includeLogs, Output: trimmed})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("database backed up to %s (%d bytes, include_logs=%t)", res.Path, res.Size, res.IncludeLogs), nil
}
