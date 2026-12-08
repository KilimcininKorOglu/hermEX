package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func TestMRMRetentionStampAndFAISync(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	policyGUID := "2B8F6A10-1001-4E11-8001-000000000001"
	archiveGUID := "2B8F6A10-1001-4E11-8001-000000000007"

	mustNoErr(t, "set folder retention", s.SetFolderRetention(inbox, RetentionStamp{
		PolicyTag:       policyGUID,
		RetentionPeriod: 365,
		HasPolicyTag:    true,
		RetentionFlags:  mapi.RetentionFlagExplicitTag,
	}))
	fStamp, err := s.GetFolderRetention(inbox)
	mustNoErr(t, "get folder retention", err)
	wantEq(t, "folder policy guid", fStamp.PolicyTag, policyGUID)
	wantEq(t, "folder retention period", fStamp.RetentionPeriod, int32(365))

	start := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	raw := []byte("From: a@hermex.test\r\nTo: b@hermex.test\r\nSubject: Tagged\r\n\r\nbody\r\n")
	info, err := s.AppendMessage(inbox, raw, start, 0)
	mustNoErr(t, "append", err)

	mustNoErr(t, "set msg retention", s.SetMessageRetention(info.ID, RetentionStamp{
		PolicyTag:       policyGUID,
		RetentionPeriod: 365,
		HasPolicyTag:    true,
		ArchiveTag:      archiveGUID,
		ArchivePeriod:   90,
		HasArchiveTag:   true,
		RetentionFlags:  mapi.RetentionFlagExplicitTag | mapi.RetentionFlagExplicitArchiveTag,
		StartDate:       start,
		RetentionDate:   start.AddDate(0, 0, 365),
		ArchiveDate:     start.AddDate(0, 0, 90),
	}))
	mStamp, err := s.GetMessageRetention(info.ID)
	mustNoErr(t, "get msg retention", err)
	wantEq(t, "msg policy guid", mStamp.PolicyTag, policyGUID)
	wantEq(t, "msg archive guid", mStamp.ArchiveTag, archiveGUID)
	wantEq(t, "msg archive period", mStamp.ArchivePeriod, int32(90))
	wantEq(t, "msg start unix", mStamp.StartDate.Unix(), start.Unix())

	xmlBytes, err := oxcfg.BuildMRMConfigXML("Default MRM Policy", false, "", []oxcfg.MRMTagEntry{
		{GUID: policyGUID, Name: "1 Year", Type: "All", RetentionDays: 365, Action: "DeleteAndAllowRecovery", IsVisible: true},
	})
	mustNoErr(t, "build MRM xml", err)
	mustNoErr(t, "sync MRM FAI create", s.SyncMRMConfigFAI(xmlBytes))
	mustNoErr(t, "sync MRM FAI update", s.SyncMRMConfigFAI(xmlBytes))

	faiID, found, err := s.FindAssociatedByClass(inbox, oxcfg.MRMConfigClass)
	mustNoErr(t, "find MRM FAI", err)
	wantEq(t, "FAI found", found, true)
	wantNotEq(t, "FAI id non-zero", faiID, int64(0))
}
