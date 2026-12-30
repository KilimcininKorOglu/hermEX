package migrateops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

const maxParityDiffDetails = 200

// VerifyOptions controls Shadow Parity verification between a migration source
// and a target hermEX mailbox store.
type VerifyOptions struct {
	SourceKind         string
	SourceRef          string
	TargetEmail        string
	Deep               bool
	SizeToleranceBytes int64
	SizeTolerancePct   float64
	FolderPrefix       string
	Exclude            []string
	IMAP               IMAPSyncConfig
	Graph              GraphConfig
	Google             GoogleConfig
	PSTReader          io.ReaderAt
	PSTSize            int64
	TargetSnapshotFunc func(ctx context.Context, deep bool, mode string) (objectstore.ParitySnapshot, error)
}

// FolderParityDiff records per-folder count and byte comparison results.
type FolderParityDiff struct {
	FolderKey           string `json:"folder_key"`
	SourcePath          string `json:"source_path,omitempty"`
	TargetPath          string `json:"target_path,omitempty"`
	Status              string `json:"status"`
	SourceCount         int    `json:"source_count"`
	TargetCount         int    `json:"target_count"`
	SourceBytes         int64  `json:"source_bytes"`
	TargetBytes         int64  `json:"target_bytes"`
	ByteDelta           int64  `json:"byte_delta"`
	SizeWithinTolerance bool   `json:"size_within_tolerance"`
}

// MessageParityMismatch describes a single missing, extra, or digest-mismatched message.
type MessageParityMismatch struct {
	FolderKey     string `json:"folder_key"`
	MessageID     string `json:"message_id,omitempty"`
	Reason        string `json:"reason"`
	SourceDigest  string `json:"source_digest,omitempty"`
	TargetDigest  string `json:"target_digest,omitempty"`
	SourceSubject string `json:"source_subject,omitempty"`
	TargetSubject string `json:"target_subject,omitempty"`
}

// ParityReport summarizes one Shadow Parity comparison between source and target mailboxes.
type ParityReport struct {
	SourceKind          string                  `json:"source_kind"`
	SourceRef           string                  `json:"source_ref,omitempty"`
	TargetEmail         string                  `json:"target_email,omitempty"`
	Status              string                  `json:"status"`
	Passed              bool                    `json:"passed"`
	DeepMode            bool                    `json:"deep_mode"`
	SizeToleranceBytes  int64                   `json:"size_tolerance_bytes"`
	SizeTolerancePct    float64                 `json:"size_tolerance_pct"`
	FoldersMatched      int                     `json:"folders_matched"`
	FoldersMissing      int                     `json:"folders_missing"`
	FoldersExtra        int                     `json:"folders_extra"`
	MessagesMatched     int                     `json:"messages_matched"`
	MessagesMissing     int                     `json:"messages_missing"`
	MessagesExtra       int                     `json:"messages_extra"`
	HashMismatches      int                     `json:"hash_mismatches"`
	SizeMismatches      int                     `json:"size_mismatches"`
	SourceBytes         int64                   `json:"source_bytes"`
	TargetBytes         int64                   `json:"target_bytes"`
	Truncated           bool                    `json:"truncated,omitempty"`
	FolderDiffs         []FolderParityDiff      `json:"folder_diffs"`
	MissingMessages     []MessageParityMismatch `json:"missing_messages"`
	ExtraMessages       []MessageParityMismatch `json:"extra_messages"`
	HashMismatchDetails []MessageParityMismatch `json:"hash_mismatch_details"`
	Warnings            []string                `json:"warnings"`
}

// VerifyMigration snapshots the configured source (imap, m365_graph, google_workspace, or pst)
// and compares it against dst (or opts.TargetSnapshotFunc for remote pods).
func VerifyMigration(ctx context.Context, dst *objectstore.Store, opts VerifyOptions) (ParityReport, error) {
	if err := validateVerifyOptions(&opts); err != nil {
		return ParityReport{}, err
	}
	srcSnap, warnings, err := buildSourceParitySnapshot(ctx, opts)
	if err != nil {
		return ParityReport{}, err
	}
	dstSnap, err := loadTargetParitySnapshot(ctx, dst, opts)
	if err != nil {
		return ParityReport{}, err
	}
	rep := CompareParitySnapshots(srcSnap, dstSnap, opts)
	if len(warnings) > 0 {
		rep.Warnings = append(rep.Warnings, warnings...)
	}
	return rep, nil
}

func validateVerifyOptions(opts *VerifyOptions) error {
	opts.SourceKind = strings.ToLower(strings.TrimSpace(opts.SourceKind))
	if !directory.ValidMigrationVerifySource(opts.SourceKind) {
		return fmt.Errorf("migrateops: unsupported verification source %q (allowed: imap, m365_graph, google_workspace, pst)", opts.SourceKind)
	}
	if opts.SizeToleranceBytes < 0 || opts.SizeTolerancePct < 0 || opts.SizeTolerancePct > 100 {
		return errors.New("migrateops: size tolerance must be non-negative and pct in [0, 100]")
	}
	return nil
}

func loadTargetParitySnapshot(ctx context.Context, dst *objectstore.Store, opts VerifyOptions) (objectstore.ParitySnapshot, error) {
	mode := objectstore.ParityModeMIME
	if opts.SourceKind == directory.MigrationVerifySourcePST {
		mode = objectstore.ParityModeMAPI
	}
	if opts.TargetSnapshotFunc != nil {
		return opts.TargetSnapshotFunc(ctx, opts.Deep, mode)
	}
	if dst == nil {
		return objectstore.ParitySnapshot{}, errors.New("migrateops: target mailbox store is required")
	}
	return dst.BuildParitySnapshotMode(opts.Deep, mode)
}

// CompareParitySnapshots compares source and target mailbox snapshots across
// normalized folder paths, message counts, sizes (with tolerance), Message-ID sets,
// and canonical message digests.
func CompareParitySnapshots(src, dst objectstore.ParitySnapshot, opts VerifyOptions) ParityReport {
	rep := ParityReport{
		SourceKind:          opts.SourceKind,
		SourceRef:           opts.SourceRef,
		TargetEmail:         strings.ToLower(strings.TrimSpace(opts.TargetEmail)),
		DeepMode:            opts.Deep,
		SizeToleranceBytes:  opts.SizeToleranceBytes,
		SizeTolerancePct:    opts.SizeTolerancePct,
		SourceBytes:         src.TotalBytes,
		TargetBytes:         dst.TotalBytes,
		FolderDiffs:         []FolderParityDiff{},
		MissingMessages:     []MessageParityMismatch{},
		ExtraMessages:       []MessageParityMismatch{},
		HashMismatchDetails: []MessageParityMismatch{},
		Warnings:            []string{},
	}
	compareParityFolders(src.Folders, dst.Folders, opts, &rep)
	compareParityMessages(src.Messages, dst.Messages, &rep)
	rep.Passed = rep.FoldersMissing == 0 &&
		rep.FoldersExtra == 0 &&
		rep.MessagesMissing == 0 &&
		rep.MessagesExtra == 0 &&
		rep.HashMismatches == 0 &&
		rep.SizeMismatches == 0
	if rep.Passed {
		rep.Status = directory.MigrationVerifyStatusPass
	} else {
		rep.Status = directory.MigrationVerifyStatusDrift
	}
	return rep
}

func aggregateParityFolders(in []objectstore.ParityFolder) map[string]objectstore.ParityFolder {
	out := make(map[string]objectstore.ParityFolder, len(in))
	for _, f := range in {
		key := objectstore.NormalizeParityFolderPath(f.Key)
		if key == "" {
			key = objectstore.NormalizeParityFolderPath(f.Path)
		}
		if key == "" {
			continue
		}
		cur, exists := out[key]
		if !exists {
			cur = objectstore.ParityFolder{Key: key, Path: f.Path}
		}
		cur.MessageCount += f.MessageCount
		cur.TotalBytes += f.TotalBytes
		out[key] = cur
	}
	return out
}

func compareParityFolders(srcFolders, dstFolders []objectstore.ParityFolder, opts VerifyOptions, rep *ParityReport) {
	srcMap := aggregateParityFolders(srcFolders)
	dstMap := aggregateParityFolders(dstFolders)
	keys := unionSortedKeys(srcMap, dstMap)
	for _, k := range keys {
		sf, hasSrc := srcMap[k]
		df, hasDst := dstMap[k]
		diff := evaluateOneFolderDiff(k, sf, hasSrc, df, hasDst, srcMap, opts, rep)
		rep.FolderDiffs = append(rep.FolderDiffs, diff)
	}
}

func evaluateOneFolderDiff(key string, sf objectstore.ParityFolder, hasSrc bool, df objectstore.ParityFolder, hasDst bool, srcMap map[string]objectstore.ParityFolder, opts VerifyOptions, rep *ParityReport) FolderParityDiff {
	diff := FolderParityDiff{
		FolderKey:           key,
		SourcePath:          sf.Path,
		TargetPath:          df.Path,
		SourceCount:         sf.MessageCount,
		TargetCount:         df.MessageCount,
		SourceBytes:         sf.TotalBytes,
		TargetBytes:         df.TotalBytes,
		ByteDelta:           absInt64(sf.TotalBytes - df.TotalBytes),
		SizeWithinTolerance: true,
	}
	if hasSrc && !hasDst {
		diff.Status = "missing"
		diff.SizeWithinTolerance = false
		rep.FoldersMissing++
		return diff
	}
	if !hasSrc && hasDst {
		status, isExtra := classifyExtraTargetFolder(key, df, srcMap)
		diff.Status = status
		if isExtra {
			diff.SizeWithinTolerance = false
			rep.FoldersExtra++
		}
		return diff
	}
	diff.SizeWithinTolerance = diff.ByteDelta <= allowedByteDelta(sf.TotalBytes, opts)
	if !diff.SizeWithinTolerance {
		rep.SizeMismatches++
	}
	if sf.MessageCount == df.MessageCount && diff.SizeWithinTolerance {
		diff.Status = "match"
		rep.FoldersMatched++
		return diff
	}
	diff.Status = "drift"
	return diff
}

func classifyExtraTargetFolder(key string, df objectstore.ParityFolder, srcMap map[string]objectstore.ParityFolder) (string, bool) {
	if df.MessageCount != 0 {
		return "extra", true
	}
	if isDefaultTargetFolder(key) {
		return "system_empty", false
	}
	if hasDescendantKey(srcMap, key) {
		return "parent_empty", false
	}
	return "extra", true
}

func hasDescendantKey(m map[string]objectstore.ParityFolder, parent string) bool {
	prefix := parent + "/"
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func isDefaultTargetFolder(key string) bool {
	switch key {
	case "archive", "conversation history", "drafts", "inbox", "junk",
		"outbox", "sent", "snoozed", "sync issues",
		"sync issues/conflicts", "sync issues/local failures", "sync issues/server failures",
		"trash":
		return true
	default:
		return false
	}
}

func allowedByteDelta(srcBytes int64, opts VerifyOptions) int64 {
	pctBytes := int64(float64(srcBytes) * opts.SizeTolerancePct / 100.0)
	return max(opts.SizeToleranceBytes, pctBytes)
}

func absInt64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

func unionSortedKeys[V any](a, b map[string]V) []string {
	seen := make(map[string]bool, len(a)+len(b))
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range b {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func messageMatchKey(m objectstore.ParityMessage) string {
	folder := objectstore.NormalizeParityFolderPath(m.FolderKey)
	if mid := objectstore.NormalizeDedupMessageID(m.MessageID); mid != "" {
		return folder + "|" + mid
	}
	return folder + "|digest:" + m.Digest
}

func groupParityMessages(msgs []objectstore.ParityMessage) map[string][]objectstore.ParityMessage {
	out := make(map[string][]objectstore.ParityMessage, len(msgs))
	for _, m := range msgs {
		k := messageMatchKey(m)
		out[k] = append(out[k], m)
	}
	for k := range out {
		slices.SortFunc(out[k], func(a, b objectstore.ParityMessage) int {
			return strings.Compare(a.Digest, b.Digest)
		})
	}
	return out
}

func compareParityMessages(srcMsgs, dstMsgs []objectstore.ParityMessage, rep *ParityReport) {
	srcMap := groupParityMessages(srcMsgs)
	dstMap := groupParityMessages(dstMsgs)
	for _, k := range unionSortedKeys(srcMap, dstMap) {
		compareMessageBucket(srcMap[k], dstMap[k], rep)
	}
}

func compareMessageBucket(srcList, dstList []objectstore.ParityMessage, rep *ParityReport) {
	paired := min(len(srcList), len(dstList))
	for i := range paired {
		sm := srcList[i]
		dm := dstList[i]
		if sm.Digest == dm.Digest {
			rep.MessagesMatched++
			continue
		}
		rep.HashMismatches++
		appendMismatch(&rep.HashMismatchDetails, MessageParityMismatch{
			FolderKey:     sm.FolderKey,
			MessageID:     sm.MessageID,
			Reason:        "hash_mismatch",
			SourceDigest:  sm.Digest,
			TargetDigest:  dm.Digest,
			SourceSubject: sm.Subject,
			TargetSubject: dm.Subject,
		}, &rep.Truncated)
	}
	for i := paired; i < len(srcList); i++ {
		sm := srcList[i]
		rep.MessagesMissing++
		appendMismatch(&rep.MissingMessages, MessageParityMismatch{
			FolderKey:     sm.FolderKey,
			MessageID:     sm.MessageID,
			Reason:        "missing",
			SourceDigest:  sm.Digest,
			SourceSubject: sm.Subject,
		}, &rep.Truncated)
	}
	for i := paired; i < len(dstList); i++ {
		dm := dstList[i]
		rep.MessagesExtra++
		appendMismatch(&rep.ExtraMessages, MessageParityMismatch{
			FolderKey:     dm.FolderKey,
			MessageID:     dm.MessageID,
			Reason:        "extra",
			TargetDigest:  dm.Digest,
			TargetSubject: dm.Subject,
		}, &rep.Truncated)
	}
}

func appendMismatch(dst *[]MessageParityMismatch, item MessageParityMismatch, truncated *bool) {
	if len(*dst) >= maxParityDiffDetails {
		*truncated = true
		return
	}
	*dst = append(*dst, item)
}
