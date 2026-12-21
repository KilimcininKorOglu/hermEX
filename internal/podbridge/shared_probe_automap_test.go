package podbridge

import (
	"context"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestSharedProbeReportsDelegateOwnerAndAutoMap(t *testing.T) {
	bh := newBridgeHarness(t, 1)
	st, err := objectstore.Open(bh.bobDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetStoreOwners([]string{"owner@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDelegates([]string{"del@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "aclonly@hermex.test", Rights: mapi.RightsReviewer},
	}); err != nil {
		t.Fatal(err)
	}
	off := false
	if err := st.SetDelegateSettings(objectstore.DelegateSettings{
		DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe,
		Flags:                  map[string]objectstore.DelegateFlags{"del@hermex.test": {AutoMap: &off}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	assertSharedProbeResp(t, ctx, bh, "owner@hermex.test", SharedProbeResp{CanOpen: true, IsOwner: true, AutoMap: true})
	assertSharedProbeResp(t, ctx, bh, "del@hermex.test", SharedProbeResp{CanOpen: true, IsDelegate: true, AutoMap: false})
	assertSharedProbeResp(t, ctx, bh, "aclonly@hermex.test", SharedProbeResp{CanOpen: true, AutoMap: false})
	assertSharedProbeResp(t, ctx, bh, "stranger@hermex.test", SharedProbeResp{})
}

func assertSharedProbeResp(t *testing.T, ctx context.Context, bh *bridgeHarness, caller string, want SharedProbeResp) {
	t.Helper()
	got, err := bh.client.ProbeSharedMailbox(ctx, 1, caller, "bob@hermex.test")
	if err != nil {
		t.Fatalf("ProbeSharedMailbox(%q): %v", caller, err)
	}
	if got != want {
		t.Fatalf("ProbeSharedMailbox(%q) = %+v, want %+v", caller, got, want)
	}
}
