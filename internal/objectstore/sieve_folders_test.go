package objectstore

import (
	"testing"

	"hermex/internal/mapi"
)

func TestSpecialUseMappingAndPaths(t *testing.T) {
	st := openSeededStore(t)

	for _, tc := range []struct {
		attr string
		want int64
	}{
		{`\Sent`, int64(mapi.PrivateFIDSentItems)},
		{`\Trash`, int64(mapi.PrivateFIDDeletedItems)},
		{`\Drafts`, int64(mapi.PrivateFIDDraft)},
		{`\Junk`, int64(mapi.PrivateFIDJunk)},
		{`\Snoozed`, int64(mapi.PrivateFIDSnoozed)},
		{`\Archive`, int64(mapi.PrivateFIDArchive)},
	} {
		fid, ok := SpecialUseFolderID(tc.attr)
		wantEq(t, "SpecialUseFolderID "+tc.attr, ok, true)
		wantEq(t, "folder ID "+tc.attr, fid, tc.want)
		wantEq(t, "FolderSpecialUse reverse", FolderSpecialUse(fid), tc.attr)
	}
	if _, ok := SpecialUseFolderID(`\Flagged`); ok {
		t.Fatal("unsupported attribute \\Flagged unexpectedly matched a folder")
	}

	inboxID, ok, err := st.ResolveFolderPath("inbox")
	mustNoErr(t, "resolve lowercase inbox", err)
	wantEq(t, "inbox found", ok, true)
	wantEq(t, "inbox FID", inboxID, int64(mapi.PrivateFIDInbox))
}

func TestEnsureFolderPathAndHostileInputs(t *testing.T) {
	st := openSeededStore(t)

	if _, ok, err := st.ResolveFolderPath("Missing/Sub"); err != nil || ok {
		t.Fatalf("missing folder should return ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	for _, bad := range []string{"", "   ", "/", "A//B", "../escape", "Bad\x00Name"} {
		if _, err := st.EnsureFolderPath(bad); err == nil {
			t.Errorf("EnsureFolderPath(%q) succeeded, want error", bad)
		}
	}

	subID, err := st.EnsureFolderPath("Projects/2026/Receipts")
	mustNoErr(t, "EnsureFolderPath deep create", err)
	if subID == 0 {
		t.Fatal("expected non-zero created folder ID")
	}
	againID, err := st.EnsureFolderPath("Projects/2026/Receipts")
	mustNoErr(t, "EnsureFolderPath idempotent", err)
	wantEq(t, "idempotent folder ID", againID, subID)

	resolvedID, ok, err := st.ResolveFolderPath("Projects/2026/Receipts")
	mustNoErr(t, "ResolveFolderPath created tree", err)
	wantEq(t, "resolved created tree", ok, true)
	wantEq(t, "resolved FID matches", resolvedID, subID)

	paths, err := st.FolderPaths()
	mustNoErr(t, "FolderPaths list", err)
	found := false
	for _, p := range paths {
		if p.ID == subID && p.Path == "Projects/2026/Receipts" {
			found = true
			break
		}
	}
	wantEq(t, "FolderPaths contains created path", found, true)
}
