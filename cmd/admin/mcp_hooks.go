package main

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"

	"hermex/internal/admin"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/mrm"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

func newOperatorHooks(dir *directory.SQLDirectory, db *sql.DB, cfg *config.Config, router *cluster.Router, bridge *podbridge.Client) admin.OperatorHooks {
	m := clusterMaint{dir: dir, cfg: cfg, router: router, bridge: bridge}
	return admin.OperatorHooks{
		EnsureSchema: dir.EnsureSchema,
		ExportDKIM:   func(domain string) (string, error) { return exportDKIMHook(dir, domain) },
		ProvisionMailboxes: func() (int, error) {
			_, _, totalCreated, _, err := m.provisionMailboxes(context.Background())
			return totalCreated, err
		},
		CheckMailbox: func(target string, repair, recover bool) (string, error) {
			return runCheckMailboxHook(m, target, repair, recover)
		},
		SweepContent: func(email string) (string, error) {
			n, err := m.sweepContent(context.Background(), email)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("swept %d orphan files", n), nil
		},
		PruneEML: func(target string, days int) (string, error) {
			files, boxes, _, reclaimed, _, err := m.pruneEML(context.Background(), target, days, nil)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("pruned %d cached wire copies (%d bytes) from %d mailbox(es)", files, reclaimed, boxes), nil
		},
		BackfillPreviews: func(target string) (string, error) {
			rows, boxes, _, _, err := m.backfillPreviews(context.Background(), target, nil)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("filled %d message row(s) in %d mailbox(es)", rows, boxes), nil
		},
		BackfillSearch: func(target string, rebuild bool) (string, error) {
			rows, boxes, _, _, err := m.backfillSearch(context.Background(), target, rebuild, nil)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("indexed %d message(s) in %d mailbox(es)", rows, boxes), nil
		},
		MoveMail: func(email, srcFolder, dstFolder string, uids []uint32, copyOnly bool) (string, error) {
			src, err := resolveFolderArg(srcFolder)
			if err != nil {
				return "", err
			}
			dst, err := resolveFolderArg(dstFolder)
			if err != nil {
				return "", err
			}
			moved, err := m.moveMail(context.Background(), email, src, dst, uids, copyOnly)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("processed %d/%d messages", moved, len(uids)), nil
		},
		BackupMail: func(target, destDir string) (string, error) {
			if strings.TrimSpace(destDir) == "" {
				return "", fmt.Errorf("dest_dir is required")
			}
			done, _, opened, _, _, err := m.backupMail(context.Background(), target, destDir)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("backed up %d/%d stores into %s", done, opened, destDir), nil
		},
		BackupDB: func(includeLogs bool, output string) (string, error) {
			return runBackupDBHook(db, cfg, includeLogs, output)
		},
		RunMRM: func(actor string, dryRun *bool) (directory.MRMRun, error) {
			return mrm.NewRunner(dir, cfg.NodeIDValue(), nil).RunOnce(context.Background(), "manual", actor, dryRun)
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

func runCheckMailboxHook(m clusterMaint, target string, repair, recover bool) (string, error) {
	var lines []string
	_, _, _, err := m.checkMailboxes(context.Background(), target, repair, recover, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		return "", err
	}
	local, _, rErr := m.resolveTargets(target)
	if rErr == nil {
		for _, md := range local {
			line, cErr := checkOneMailboxHook(md, false, false)
			if cErr != nil {
				return "", cErr
			}
			lines = append(lines, line)
		}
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
