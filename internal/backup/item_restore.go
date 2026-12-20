package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/objectstore"
)

// BackupMailboxEntry describes one restorable mailbox snapshot found inside a backup archive.
type BackupMailboxEntry struct {
	Label   string `json:"label"`
	Email   string `json:"email"`
	Public  bool   `json:"public"`
	PodHint string `json:"pod_hint,omitempty"`
}

// BackupBrowseResult holds folders and browsable items from one mailbox inside a backup.
type BackupBrowseResult struct {
	Mailbox string                          `json:"mailbox"`
	Folders []objectstore.BackupFolderEntry `json:"folders"`
	Items   []objectstore.BackupItemSummary `json:"items"`
}

// ItemExtractRequest selects either explicit message IDs or a folder subtree to extract.
type ItemExtractRequest struct {
	SourceMailbox     string  `json:"source_mailbox"`
	SourceMaildir     string  `json:"source_maildir,omitempty"`
	Mode              string  `json:"mode"`
	FolderID          int64   `json:"folder_id,omitempty"`
	IncludeSubfolders bool    `json:"include_subfolders,omitempty"`
	MessageIDs        []int64 `json:"message_ids,omitempty"`
}

// InspectRunMailboxes downloads a backup run into an isolated temp dir and lists every mailbox inside it.
func (r *Runner) InspectRunMailboxes(ctx context.Context, runID int64) ([]BackupMailboxEntry, error) {
	run, tgt, err := r.loadDrillRunAndTarget(runID)
	if err != nil {
		return nil, err
	}
	workDir, err := os.MkdirTemp("", "hermex-browse-mb-*")
	if err != nil {
		return nil, err
	}
	defer removeDirQuiet(workDir)
	extractDir, err := r.unpackRunToIsolatedDir(ctx, tgt, run, workDir)
	if err != nil {
		return nil, err
	}
	return ListMailboxEntriesInDir(extractDir)
}

// BrowseRunMailbox lists folders and items from one exact mailbox inside runID.
func (r *Runner) BrowseRunMailbox(ctx context.Context, runID int64, mailbox, maildir string, folderID int64, kind, query string, limit int) (BackupBrowseResult, error) {
	run, tgt, err := r.loadDrillRunAndTarget(runID)
	if err != nil {
		return BackupBrowseResult{}, err
	}
	workDir, err := os.MkdirTemp("", "hermex-browse-*")
	if err != nil {
		return BackupBrowseResult{}, err
	}
	defer removeDirQuiet(workDir)
	extractDir, err := r.unpackRunToIsolatedDir(ctx, tgt, run, workDir)
	if err != nil {
		return BackupBrowseResult{}, err
	}
	return BrowseMailboxInDir(extractDir, mailbox, maildir, folderID, kind, query, limit)
}

// ExtractRunRestoreBundle downloads runID and extracts selected items or folder subtree into a portable bundle.
func (r *Runner) ExtractRunRestoreBundle(ctx context.Context, runID int64, req ItemExtractRequest) (objectstore.ItemRestoreBundle, error) {
	run, tgt, err := r.loadDrillRunAndTarget(runID)
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	workDir, err := os.MkdirTemp("", "hermex-extract-*")
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	defer removeDirQuiet(workDir)
	extractDir, err := r.unpackRunToIsolatedDir(ctx, tgt, run, workDir)
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	return ExtractBundleFromDir(extractDir, req)
}

// ExtractArchiveRestoreBundle unpacks a local archive file or directory and extracts a portable restore bundle.
func ExtractArchiveRestoreBundle(srcPath, compression, passphrase string, req ItemExtractRequest) (objectstore.ItemRestoreBundle, error) {
	info, err := os.Stat(srcPath)
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	if info.IsDir() {
		return ExtractBundleFromDir(srcPath, req)
	}
	workDir, err := os.MkdirTemp("", "hermex-arc-extract-*")
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	defer removeDirQuiet(workDir)
	extractDir := filepath.Join(workDir, "extract")
	if err := UnpackArchive(srcPath, extractDir, compression, passphrase); err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	if err := unpackNestedPodArchives(extractDir); err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	return ExtractBundleFromDir(extractDir, req)
}

// ListMailboxEntriesInDir enumerates mailbox snapshots inside an extracted backup directory.
func ListMailboxEntriesInDir(extractDir string) ([]BackupMailboxEntry, error) {
	dirs, err := discoverMailboxSnapshots(extractDir)
	if err != nil {
		return nil, err
	}
	out := make([]BackupMailboxEntry, 0, len(dirs))
	for _, d := range dirs {
		label := relMailboxLabel(extractDir, d)
		out = append(out, inferMailboxEntry(label))
	}
	return out, nil
}

func inferMailboxEntry(label string) BackupMailboxEntry {
	entry := BackupMailboxEntry{Label: label}
	parts := strings.Split(filepath.ToSlash(label), "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "extracted-pod-") {
			entry.PodHint = strings.TrimPrefix(part, "extracted-")
		}
		if part == "user" && i+2 < len(parts) {
			entry.Email = parts[i+2] + "@" + parts[i+1]
			return entry
		}
		if part == "domain" && i+1 < len(parts) {
			entry.Email = parts[i+1]
			entry.Public = true
			return entry
		}
	}
	return entry
}

// BrowseMailboxInDir opens an exact mailbox snapshot inside extractDir and lists its folders and items.
func BrowseMailboxInDir(extractDir, mailbox, maildir string, folderID int64, kind, query string, limit int) (BackupBrowseResult, error) {
	snapDir, err := findExactMailboxSnapshot(extractDir, mailbox, maildir)
	if err != nil {
		return BackupBrowseResult{}, err
	}
	st, err := objectstore.OpenExisting(snapDir)
	if err != nil {
		return BackupBrowseResult{}, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			return
		}
	}()
	folders, err := st.InspectBackupFolders()
	if err != nil {
		return BackupBrowseResult{}, err
	}
	items, err := st.ListBackupItems(folderID, kind, query, limit)
	if err != nil {
		return BackupBrowseResult{}, err
	}
	return BackupBrowseResult{
		Mailbox: relMailboxLabel(extractDir, snapDir),
		Folders: folders,
		Items:   items,
	}, nil
}

// ExtractBundleFromDir opens an exact mailbox snapshot and exports the selected items or folder subtree.
func ExtractBundleFromDir(extractDir string, req ItemExtractRequest) (objectstore.ItemRestoreBundle, error) {
	snapDir, err := findExactMailboxSnapshot(extractDir, req.SourceMailbox, req.SourceMaildir)
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	st, err := objectstore.OpenExisting(snapDir)
	if err != nil {
		return objectstore.ItemRestoreBundle{}, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			return
		}
	}()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == objectstore.RestoreModeFolder {
		return st.ExportRestoreBundleForFolder(req.FolderID, req.IncludeSubfolders)
	}
	if mode == "" || mode == objectstore.RestoreModeItems {
		return st.ExportRestoreBundleForItems(req.MessageIDs)
	}
	return objectstore.ItemRestoreBundle{}, fmt.Errorf("backup: unsupported restore mode %q", req.Mode)
}

// findExactMailboxSnapshot matches mailbox (email/label) or maildir strictly without falling back
// to another account's snapshot, preventing cross-tenant item disclosure.
func findExactMailboxSnapshot(extractDir, mailbox, maildir string) (string, error) {
	target := strings.ToLower(strings.TrimSpace(mailbox))
	mdTail := maildirMatchTail(maildir)
	if target == "" && mdTail == "" {
		return "", errors.New("backup: source mailbox is required")
	}
	dirs, err := discoverMailboxSnapshots(extractDir)
	if err != nil {
		return "", err
	}
	var matches []string
	for _, d := range dirs {
		if snapshotMatchesTarget(extractDir, d, target, mdTail) {
			matches = append(matches, d)
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("backup: mailbox %q not found in backup archive", mailbox)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("backup: mailbox %q matched multiple snapshots (%d)", mailbox, len(matches))
	}
	return matches[0], nil
}

func maildirMatchTail(maildir string) string {
	clean := strings.Trim(strings.ToLower(filepath.ToSlash(strings.TrimSpace(maildir))), "/")
	if clean == "" {
		return ""
	}
	parts := strings.Split(clean, "/")
	if len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], "/")
	}
	return clean
}

func snapshotMatchesTarget(root, snapDir, target, mdTail string) bool {
	label := strings.ToLower(relMailboxLabel(root, snapDir))
	entry := inferMailboxEntry(label)
	if target != "" {
		if strings.ToLower(entry.Email) == target || label == target || strings.HasSuffix(label, "/"+target) {
			return true
		}
	}
	if mdTail != "" && (label == mdTail || strings.HasSuffix(label, "/"+mdTail)) {
		return true
	}
	if local, dom, ok := strings.Cut(target, "@"); ok {
		suffix := "/user/" + dom + "/" + local
		return strings.HasSuffix(label, suffix) || label == "user/"+dom+"/"+local
	}
	return false
}
