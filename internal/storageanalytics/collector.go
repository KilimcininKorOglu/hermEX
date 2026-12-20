package storageanalytics

import (
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// StoreReader reads live analytics for one mailbox store across local or remote pods.
type StoreReader func(maildir string) (objectstore.StoreStorageAnalytics, error)

// SnapshotResult summarizes a completed snapshot collection pass.
type SnapshotResult struct {
	SnapshotDate string `json:"snapshot_date"`
	Mailboxes    int    `json:"mailboxes"`
	Skipped      int    `json:"skipped"`
	PrunedRows   int64  `json:"pruned_rows"`
}

// CollectSnapshot scans mailboxes, persists daily usage and attachment stats, and prunes aged rows.
func CollectSnapshot(dir Directory, read StoreReader, now time.Time) (SnapshotResult, error) {
	date := now.UTC().Format("2006-01-02")
	users, err := dir.ListStorageUserActivity()
	if err != nil {
		return SnapshotResult{}, err
	}
	res := SnapshotResult{SnapshotDate: date}
	for i := range users {
		u := users[i]
		stats, sErr := read(u.Maildir)
		if sErr != nil {
			res.Skipped++
			continue
		}
		if err := persistMailboxSnapshot(dir, date, u, stats, now.Unix()); err != nil {
			res.Skipped++
			continue
		}
		res.Mailboxes++
	}
	settings, _, err := dir.GetStorageAnalyticsSettings()
	if err != nil {
		settings = directory.DefaultStorageAnalyticsSettings()
	}
	cutoff := now.UTC().AddDate(0, 0, -settings.RetentionDays).Format("2006-01-02")
	pruned, pErr := dir.PruneStorageAnalytics(cutoff)
	if pErr == nil {
		res.PrunedRows = pruned
	}
	return res, nil
}

func persistMailboxSnapshot(dir Directory, date string, u directory.StorageUserActivity, stats objectstore.StoreStorageAnalytics, createdAt int64) error {
	snap := directory.StorageUsageSnapshot{
		SnapshotDate:    date,
		UserID:          u.UserID,
		UserEmail:       u.UserEmail,
		DomainID:        u.DomainID,
		OrgID:           u.OrgID,
		AccountKind:     u.AccountKind,
		UsedBytes:       stats.UsedBytes,
		QuotaBytes:      stats.QuotaBytes,
		MessageCount:    stats.MessageCount,
		AttachmentBytes: stats.AttachmentBytes,
		AttachmentCount: stats.AttachmentCount,
		LastMessageAt:   stats.LastMessageAt,
		LastLoginAt:     u.LastLoginAt,
		CreatedAt:       createdAt,
	}
	if err := dir.UpsertStorageUsageSnapshot(snap); err != nil {
		return err
	}
	attRows := make([]directory.StorageAttachmentStat, 0, len(stats.AttachmentTypes))
	for i := range stats.AttachmentTypes {
		t := stats.AttachmentTypes[i]
		attRows = append(attRows, directory.StorageAttachmentStat{
			SnapshotDate: date,
			UserID:       u.UserID,
			DomainID:     u.DomainID,
			OrgID:        u.OrgID,
			FileType:     t.FileType,
			MimeType:     t.MimeType,
			TotalBytes:   t.TotalBytes,
			ItemCount:    t.ItemCount,
		})
	}
	return dir.ReplaceStorageAttachmentStats(date, u.UserID, u.DomainID, u.OrgID, attRows)
}
