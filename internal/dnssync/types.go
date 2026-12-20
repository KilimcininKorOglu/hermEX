// Package dnssync plans and applies non-destructive DNS record synchronization
// and drift remediation against configured libdns providers.
package dnssync

import (
	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

// Record diff action constants.
const (
	ActionInSync             = "in_sync"
	ActionCreate             = "create"
	ActionUpdate             = "update"
	ActionApplied            = "applied"
	ActionOutOfZone          = "out_of_zone"
	ActionSkippedGroup       = "skipped_group"
	ActionSkippedPlaceholder = "skipped_placeholder"
	ActionSkippedUnsupported = "skipped_unsupported"
	ActionConflict           = "conflict"
	ActionError              = "error"
)

// DesiredRecord is one prescribed DNS record supplied by the directory prescription generator.
type DesiredRecord struct {
	Label string `json:"label"`
	Group string `json:"group,omitempty"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// RecordDiff captures the planned or executed outcome for one desired record.
type RecordDiff struct {
	Label    string `json:"label"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Expected string `json:"expected"`
	Actual   string `json:"actual,omitempty"`
	Action   string `json:"action"`
	Message  string `json:"message,omitempty"`
}

// SyncPlan summarizes one dry-run or live synchronization execution.
type SyncPlan struct {
	Domain         string       `json:"domain"`
	Zone           string       `json:"zone"`
	ProviderName   string       `json:"provider_name,omitempty"`
	DryRun         bool         `json:"dry_run"`
	Status         string       `json:"status"`
	InSyncCount    int          `json:"in_sync_count"`
	DriftCount     int          `json:"drift_count"`
	AppliedCount   int          `json:"applied_count"`
	SkippedCount   int          `json:"skipped_count"`
	OutOfZoneCount int          `json:"out_of_zone_count"`
	ErrorCount     int          `json:"error_count"`
	ErrorMessage   string       `json:"error_message,omitempty"`
	Diffs          []RecordDiff `json:"diffs"`
}

// SyncRequest describes one domain reconciliation run.
type SyncRequest struct {
	Domain       string
	Zone         string
	Provider     dns01.FullRecordProvider
	ProviderName string
	Groups       []string
	TTLSeconds   int
	DryRun       bool
	Desired      []DesiredRecord
}

func computeSyncStatus(plan *SyncPlan) string {
	if plan.ErrorCount > 0 {
		if plan.AppliedCount > 0 {
			return directory.DNSSyncStatusPartial
		}
		return directory.DNSSyncStatusFailed
	}
	if !plan.DryRun && plan.AppliedCount > 0 && plan.DriftCount == 0 {
		return directory.DNSSyncStatusRepaired
	}
	if plan.DriftCount > 0 {
		return directory.DNSSyncStatusDrift
	}
	if plan.InSyncCount == 0 && plan.AppliedCount == 0 && plan.SkippedCount+plan.OutOfZoneCount > 0 {
		return directory.DNSSyncStatusSkipped
	}
	return directory.DNSSyncStatusInSync
}
