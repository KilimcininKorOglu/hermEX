package migrateops

import (
	"context"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// IMAPSyncConfig configures a one-shot imapsync-style copy from a remote IMAP
// mailbox into a hermEX objectstore.
type IMAPSyncConfig struct {
	Host          string
	Port          int
	TLSMode       string
	VerifyTLS     bool
	User          string
	Pass          string
	BatchSize     int
	DryRun        bool
	AllowInternal bool
}

// SyncIMAP connects to the remote IMAP server described by cfg and synchronizes
// folders, messages, flags, and dates into dst with Message-ID deduplication.
func SyncIMAP(ctx context.Context, dst *objectstore.Store, cfg IMAPSyncConfig, onProgress func(directory.MigrationProgress)) (directory.MigrationProgress, error) {
	var progress directory.MigrationProgress
	if err := ctx.Err(); err != nil {
		return progress, err
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = directory.DefaultMigrationIMAPBatchSize
	}
	client, err := dialIMAP(ctx, cfg.Host, cfg.Port, cfg.TLSMode, cfg.VerifyTLS, cfg.AllowInternal)
	if err != nil {
		return progress, err
	}
	defer func() {
		client.logout()
		if cerr := client.close(); cerr != nil {
			return
		}
	}()
	if err := client.login(cfg.User, cfg.Pass); err != nil {
		return progress, err
	}
	folders, err := client.listFolders()
	if err != nil {
		return progress, err
	}
	selectable := filterSelectableFolders(folders)
	progress.FoldersTotal = len(selectable)
	emitSyncProgress(&progress, onProgress)
	for _, f := range selectable {
		if err := syncSingleIMAPFolder(ctx, client, dst, f, batch, cfg.DryRun, &progress, onProgress); err != nil {
			return progress, err
		}
	}
	return progress, nil
}

func filterSelectableFolders(in []imapFolderInfo) []imapFolderInfo {
	var out []imapFolderInfo
	for _, f := range in {
		if !f.NoSelect {
			out = append(out, f)
		}
	}
	return out
}

func syncSingleIMAPFolder(ctx context.Context, client *imapClient, dst *objectstore.Store, f imapFolderInfo, batch int, dryRun bool, prog *directory.MigrationProgress, onProgress func(directory.MigrationProgress)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	segs := splitDecodedFolderPath(f)
	if len(segs) == 0 {
		prog.FoldersDone++
		return nil
	}
	prog.CurrentFolder = strings.Join(segs, "/")
	emitSyncProgress(prog, onProgress)
	dstFID, dedup, err := prepareDestFolder(dst, segs, f.SpecialUse, dryRun)
	if err != nil {
		return err
	}
	uids, err := client.examineAndSearchAll(f.RawName)
	if err != nil {
		return err
	}
	prog.TotalItems += int64(len(uids))
	if err := syncFolderUIDs(ctx, client, dst, dstFID, uids, dedup, batch, dryRun, prog, onProgress); err != nil {
		return err
	}
	prog.FoldersDone++
	emitSyncProgress(prog, onProgress)
	return nil
}

func splitDecodedFolderPath(f imapFolderInfo) []string {
	delim := f.Delim
	if delim == "" {
		delim = "/"
	}
	parts := strings.Split(f.RawName, delim)
	var out []string
	for _, p := range parts {
		decoded := strings.TrimSpace(decodeModifiedUTF7(p))
		if decoded != "" {
			out = append(out, decoded)
		}
	}
	return out
}

func prepareDestFolder(dst *objectstore.Store, segs []string, specialUse string, dryRun bool) (int64, map[string]bool, error) {
	if dryRun {
		fid, found, err := dst.ResolveFolderPath(strings.Join(segs, "/"))
		if err != nil || !found {
			return 0, map[string]bool{}, nil
		}
		keys, kErr := dst.FolderDedupKeys(fid)
		return fid, keys, kErr
	}
	fid, err := dst.EnsureMigrationFolder(segs, specialUse, "")
	if err != nil {
		return 0, nil, err
	}
	keys, err := dst.FolderDedupKeys(fid)
	return fid, keys, err
}

func syncFolderUIDs(ctx context.Context, client *imapClient, dst *objectstore.Store, dstFID int64, uids []uint32, dedup map[string]bool, batch int, dryRun bool, prog *directory.MigrationProgress, onProgress func(directory.MigrationProgress)) error {
	for off := 0; off < len(uids); off += batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := uids[off:min(off+batch, len(uids))]
		metas, err := client.fetchBatchMeta(chunk)
		if err != nil {
			return err
		}
		needUIDs := collectNonDupUIDs(metas, dedup, prog)
		if dryRun {
			prog.CopiedItems += int64(len(needUIDs))
			emitSyncProgress(prog, onProgress)
			continue
		}
		if len(needUIDs) == 0 {
			emitSyncProgress(prog, onProgress)
			continue
		}
		bodies, err := client.fetchBatchBodies(needUIDs)
		if err != nil {
			return err
		}
		appendSyncedBatch(dst, dstFID, metas, bodies, dedup, prog)
		emitSyncProgress(prog, onProgress)
	}
	return nil
}

func collectNonDupUIDs(metas []imapMsgMeta, dedup map[string]bool, prog *directory.MigrationProgress) []uint32 {
	var need []uint32
	for _, m := range metas {
		if norm := objectstore.NormalizeDedupMessageID(m.MessageID); norm != "" && dedup[norm] {
			prog.SkippedItems++
			continue
		}
		need = append(need, m.UID)
	}
	return need
}

func appendSyncedBatch(dst *objectstore.Store, dstFID int64, metas []imapMsgMeta, bodies map[uint32][]byte, dedup map[string]bool, prog *directory.MigrationProgress) {
	for _, m := range metas {
		raw, ok := bodies[m.UID]
		if !ok || len(raw) == 0 {
			continue
		}
		ts := m.InternalDate
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		if _, err := dst.AppendMessage(dstFID, raw, ts, imapFlagsToStore(m.Flags)); err != nil {
			prog.FailedItems++
			continue
		}
		if norm := objectstore.NormalizeDedupMessageID(m.MessageID); norm != "" {
			dedup[norm] = true
		}
		prog.CopiedItems++
	}
}

func imapFlagsToStore(flags []string) int64 {
	var bits int64
	for _, fl := range flags {
		switch strings.ToLower(fl) {
		case `\seen`:
			bits |= objectstore.FlagSeen
		case `\answered`:
			bits |= objectstore.FlagAnswered
		case `\flagged`:
			bits |= objectstore.FlagFlagged
		case `\draft`:
			bits |= objectstore.FlagDraft
		}
	}
	return bits
}

func emitSyncProgress(prog *directory.MigrationProgress, onProgress func(directory.MigrationProgress)) {
	if onProgress != nil {
		onProgress(*prog)
	}
}
