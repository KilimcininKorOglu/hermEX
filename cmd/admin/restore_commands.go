package main

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/backup"
	"hermex/internal/objectstore"
)

var restoreCommands = []command{
	{
		name:    "restore-mail",
		args:    "<email> <snapshot-dir-or-archive> [--passphrase=PASS] [--compression=zstd|gzip]",
		note:    "restore a mailbox snapshot atomically, rotating REPLGUID and bumping IMAP UIDVALIDITY",
		minArgs: 3, maxArgs: 5,
		run: runRestoreMailCLI,
	},
	{
		name:    "restore-db",
		args:    "<sql-or-gz-or-archive> [--passphrase=PASS] [--compression=zstd|gzip] --confirm",
		note:    "restore the MariaDB directory database from a backup dump or archive",
		minArgs: 3, maxArgs: 5,
		run: runRestoreDBCLI,
	},
}

func init() {
	commands = append(commands, restoreCommands...)
}

type restoreOpts struct {
	passphrase  string
	compression string
	confirm     bool
}

func parseRestoreOpts(args []string) (restoreOpts, error) {
	var opts restoreOpts
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--passphrase="):
			opts.passphrase = strings.TrimPrefix(a, "--passphrase=")
		case strings.HasPrefix(a, "--compression="):
			opts.compression = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--compression=")))
		case a == "--confirm":
			opts.confirm = true
		default:
			return opts, fmt.Errorf("unknown option %q", a)
		}
	}
	return opts, nil
}

func runRestoreMailCLI(c *cmdContext) {
	email := strings.TrimSpace(c.args[1])
	srcArg := strings.TrimSpace(c.args[2])
	opts, err := parseRestoreOpts(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: restore-mail: %v", err)
	}
	maildir, ok := c.dir.Resolve(email)
	if !ok {
		log.Fatalf("hermex-admin: restore-mail: unknown mailbox %q", email)
	}
	res, err := restoreMailboxFromSource(email, maildir, srcArg, opts)
	if err != nil {
		log.Fatalf("hermex-admin: restore-mail: %v", err)
	}
	outf("restored %s -> %s (old_guid=%s new_guid=%s folders_uidvalidity_bumped=%d)\n",
		email, maildir, res.OldStoreGUID, res.NewStoreGUID, res.FoldersUpdated)
	outln("note: if you also restored the directory database, run `hermex-admin rebuild-oab` per [MS-OXOABK]")
}

func restoreMailboxFromSource(email, destMaildir, srcArg string, opts restoreOpts) (objectstore.RestoreResult, error) {
	info, err := os.Stat(srcArg)
	if err != nil {
		return objectstore.RestoreResult{}, fmt.Errorf("stat source %q: %w", srcArg, err)
	}
	if info.IsDir() {
		return objectstore.Restore(srcArg, destMaildir)
	}
	tmpDir, err := os.MkdirTemp("", "hermex-restore-mail-*")
	if err != nil {
		return objectstore.RestoreResult{}, err
	}
	defer func() {
		if rErr := os.RemoveAll(tmpDir); rErr != nil {
			return
		}
	}()
	comp := inferArchiveCompression(srcArg, opts.compression)
	if err := backup.UnpackArchive(srcArg, tmpDir, comp, opts.passphrase); err != nil {
		return objectstore.RestoreResult{}, err
	}
	snapDir, err := findRestoredMaildir(tmpDir, email, filepath.Base(destMaildir))
	if err != nil {
		return objectstore.RestoreResult{}, err
	}
	return objectstore.Restore(snapDir, destMaildir)
}

func findRestoredMaildir(root, email, baseDir string) (string, error) {
	var found string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || d.Name() != "objects.sqlite3" {
			return wErr
		}
		parent := filepath.Dir(p)
		if matchMaildirCandidate(parent, email, baseDir) {
			found = parent
			return filepath.SkipAll
		}
		if found == "" {
			found = parent
		}
		return nil
	})
	if err != nil && found == "" {
		return "", err
	}
	if found == "" {
		return "", fmt.Errorf("no objects.sqlite3 mailbox snapshot found inside archive for %s", email)
	}
	return found, nil
}

func matchMaildirCandidate(parent, email, baseDir string) bool {
	localPart, _, _ := strings.Cut(email, "@")
	if filepath.Base(parent) == baseDir || strings.Contains(parent, email) {
		return true
	}
	return localPart != "" && strings.Contains(parent, localPart)
}

func runRestoreDBCLI(c *cmdContext) {
	srcArg := strings.TrimSpace(c.args[1])
	opts, err := parseRestoreOpts(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: restore-db: %v", err)
	}
	if !opts.confirm {
		log.Fatal("hermex-admin: restore-db overwrites directory tables; pass --confirm to proceed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := restoreDatabaseFromSource(ctx, c, srcArg, opts); err != nil {
		log.Fatalf("hermex-admin: restore-db: %v", err)
	}
	outf("database restored from %s\n", srcArg)
	outln("reminder: run `hermex-admin rebuild-oab` so OAB matches restored directory state ([MS-OXOABK])")
}

func restoreDatabaseFromSource(ctx context.Context, c *cmdContext, srcArg string, opts restoreOpts) error {
	if isArchiveFile(srcArg) {
		tmpDir, err := os.MkdirTemp("", "hermex-restore-db-*")
		if err != nil {
			return err
		}
		defer func() {
			if rErr := os.RemoveAll(tmpDir); rErr != nil {
				return
			}
		}()
		comp := inferArchiveCompression(srcArg, opts.compression)
		if err := backup.UnpackArchive(srcArg, tmpDir, comp, opts.passphrase); err != nil {
			return err
		}
		sqlPath := filepath.Join(tmpDir, "db", "email.sql")
		return replaySQLFile(ctx, c, sqlPath, false)
	}
	gzipped := strings.HasSuffix(strings.ToLower(srcArg), ".gz")
	return replaySQLFile(ctx, c, srcArg, gzipped)
}

func replaySQLFile(ctx context.Context, c *cmdContext, path string, gzipped bool) error {
	// #nosec G304 -- explicit operator restore SQL file path
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer closeLogged("restore sql input", f)
	var r io.Reader = f
	if gzipped {
		gz, gErr := gzip.NewReader(f)
		if gErr != nil {
			return gErr
		}
		defer closeLogged("restore sql gzip", gz)
		r = gz
	}
	return backup.RestoreDatabaseSQL(ctx, c.db, r)
}

func isArchiveFile(p string) bool {
	lp := strings.ToLower(p)
	return strings.Contains(lp, ".tar.")
}

func inferArchiveCompression(path, override string) string {
	if override == backup.CompressZstd || override == backup.CompressGzip {
		return override
	}
	if strings.Contains(strings.ToLower(path), ".tar.gz") {
		return backup.CompressGzip
	}
	return backup.CompressZstd
}
