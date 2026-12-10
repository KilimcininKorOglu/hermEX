package migrateops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// IMAPFolderWatermark stores the last synchronized UIDVALIDITY and UID for one folder.
type IMAPFolderWatermark struct {
	UIDValidity uint32 `json:"uid_validity"`
	LastUID     uint32 `json:"last_uid"`
}

// IMAPWatermark tracks incremental delta state across folders for a recurring IMAP sync job.
type IMAPWatermark struct {
	Folders map[string]IMAPFolderWatermark `json:"folders,omitempty"`
}

// IMAPSyncConfig configures a one-shot or incremental imapsync-style copy from
// a remote IMAP mailbox into a hermEX objectstore (password, XOAUTH2, or OAUTHBEARER).
type IMAPSyncConfig struct {
	Host          string
	Port          int
	TLSMode       string
	VerifyTLS     bool
	User          string
	Pass          string
	AuthMode      string
	AccessToken   string
	TokenSource   *TokenProvider
	FolderPrefix  string
	Exclude       []string
	BatchSize     int
	DryRun        bool
	SkipDedup     bool
	AllowInternal bool
	Watermark     *IMAPWatermark
}

// SyncIMAP connects to the remote IMAP server described by cfg and synchronizes
// folders, messages, flags, and dates into dst with Message-ID deduplication.
func SyncIMAP(ctx context.Context, dst *objectstore.Store, cfg IMAPSyncConfig, onProgress func(directory.MigrationProgress)) (directory.MigrationProgress, error) {
	prog, nextWM, err := SyncIMAPWithState(ctx, dst, cfg, onProgress)
	if nextWM != nil && cfg.Watermark == nil {
		cfg.Watermark = nextWM
	}
	return prog, err
}

// SyncIMAPWithState executes SyncIMAP and returns updated UIDVALIDITY/LastUID folder watermarks.
func SyncIMAPWithState(ctx context.Context, dst *objectstore.Store, cfg IMAPSyncConfig, onProgress func(directory.MigrationProgress)) (directory.MigrationProgress, *IMAPWatermark, error) {
	var progress directory.MigrationProgress
	if err := ctx.Err(); err != nil {
		return progress, cfg.Watermark, err
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = directory.DefaultMigrationIMAPBatchSize
	}
	client, err := dialIMAP(ctx, cfg.Host, cfg.Port, cfg.TLSMode, cfg.VerifyTLS, cfg.AllowInternal)
	if err != nil {
		return progress, cfg.Watermark, err
	}
	defer func() {
		client.logout()
		if cerr := client.close(); cerr != nil {
			return
		}
	}()
	if err := authenticateIMAPClient(ctx, client, cfg); err != nil {
		return progress, cfg.Watermark, err
	}
	folders, err := client.listFolders()
	if err != nil {
		return progress, cfg.Watermark, err
	}
	selectable := filterSelectableIMAPFolders(folders, cfg.Exclude)
	wm := cloneIMAPWatermark(cfg.Watermark)
	progress.FoldersTotal = len(selectable)
	emitSyncProgress(&progress, onProgress)
	for _, f := range selectable {
		if err := syncSingleIMAPFolder(ctx, client, dst, f, cfg, batch, wm, &progress, onProgress); err != nil {
			return progress, wm, err
		}
	}
	return progress, wm, nil
}

func authenticateIMAPClient(ctx context.Context, client *imapClient, cfg IMAPSyncConfig) error {
	mode := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	switch mode {
	case "", directory.MigrationAuthPassword:
		return client.login(cfg.User, cfg.Pass)
	case directory.MigrationAuthXOAUTH2, directory.MigrationAuthOAuthBearer:
		tok, err := resolveIMAPAccessToken(ctx, cfg)
		if err != nil {
			return err
		}
		if mode == directory.MigrationAuthOAuthBearer {
			return client.authenticateOAuthBearer(cfg.User, tok)
		}
		return client.authenticateXOAUTH2(cfg.User, tok)
	default:
		return fmt.Errorf("imap: unsupported auth_mode %q", cfg.AuthMode)
	}
}

func resolveIMAPAccessToken(ctx context.Context, cfg IMAPSyncConfig) (string, error) {
	if cfg.TokenSource != nil {
		return cfg.TokenSource.AccessToken(ctx, cfg.User)
	}
	if strings.TrimSpace(cfg.AccessToken) != "" {
		return strings.TrimSpace(cfg.AccessToken), nil
	}
	if strings.TrimSpace(cfg.Pass) != "" {
		return strings.TrimSpace(cfg.Pass), nil
	}
	return "", errors.New("imap: oauth access token or token provider is required")
}

func cloneIMAPWatermark(in *IMAPWatermark) *IMAPWatermark {
	out := &IMAPWatermark{Folders: map[string]IMAPFolderWatermark{}}
	if in != nil {
		for k, v := range in.Folders {
			out.Folders[k] = v
		}
	}
	return out
}

func filterSelectableIMAPFolders(in []imapFolderInfo, exclude []string) []imapFolderInfo {
	var out []imapFolderInfo
	for _, f := range in {
		if f.NoSelect || isExcludedFolder(f.RawName, exclude) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isExcludedFolder(rawName string, exclude []string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawName))
	for _, ex := range exclude {
		p := strings.ToLower(strings.TrimSpace(ex))
		if p != "" && strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func syncSingleIMAPFolder(ctx context.Context, client *imapClient, dst *objectstore.Store, f imapFolderInfo, cfg IMAPSyncConfig, batch int, wm *IMAPWatermark, prog *directory.MigrationProgress, onProgress func(directory.MigrationProgress)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	segs := applyFolderPrefix(splitDecodedFolderPath(f), cfg.FolderPrefix)
	if len(segs) == 0 {
		prog.FoldersDone++
		return nil
	}
	prog.CurrentFolder = strings.Join(segs, "/")
	emitSyncProgress(prog, onProgress)
	dstFID, dedup, err := prepareDestFolder(dst, segs, f.SpecialUse, cfg.DryRun, cfg.SkipDedup)
	if err != nil {
		return err
	}
	prev := wm.Folders[f.RawName]
	uids, curValidity, err := client.examineAndSearchAfter(f.RawName, prev.LastUID, prev.UIDValidity)
	if err != nil {
		return err
	}
	prog.TotalItems += int64(len(uids))
	if err := syncFolderUIDs(ctx, client, dst, dstFID, uids, dedup, batch, cfg.DryRun, prog, onProgress); err != nil {
		return err
	}
	prevLast := prev.LastUID
	if curValidity != prev.UIDValidity {
		prevLast = 0
	}
	updateFolderWatermark(wm, f.RawName, curValidity, prevLast, uids, cfg.DryRun)
	prog.FoldersDone++
	emitSyncProgress(prog, onProgress)
	return nil
}

func applyFolderPrefix(segs []string, prefix string) []string {
	trimmed := strings.Trim(strings.TrimSpace(prefix), "/")
	if trimmed == "" {
		return segs
	}
	prefSegs := strings.Split(trimmed, "/")
	out := make([]string, 0, len(prefSegs)+len(segs))
	out = append(out, prefSegs...)
	out = append(out, segs...)
	return out
}

func updateFolderWatermark(wm *IMAPWatermark, rawName string, curValidity, prevLast uint32, uids []uint32, dryRun bool) {
	if wm == nil || dryRun || curValidity == 0 {
		return
	}
	maxUID := prevLast
	for _, u := range uids {
		if u > maxUID {
			maxUID = u
		}
	}
	wm.Folders[rawName] = IMAPFolderWatermark{UIDValidity: curValidity, LastUID: maxUID}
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

func prepareDestFolder(dst *objectstore.Store, segs []string, specialUse string, dryRun, skipDedup bool) (int64, map[string]bool, error) {
	if dryRun {
		fid, found, err := dst.ResolveFolderPath(strings.Join(segs, "/"))
		if err != nil || !found || skipDedup {
			return fid, map[string]bool{}, nil
		}
		keys, kErr := dst.FolderDedupKeys(fid)
		return fid, keys, kErr
	}
	fid, err := dst.EnsureMigrationFolder(segs, specialUse, "")
	if err != nil || skipDedup {
		return fid, map[string]bool{}, err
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
