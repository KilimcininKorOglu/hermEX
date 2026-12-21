package main

import (
	"testing"

	"hermex/internal/objectstore"
)

func TestParseAndApplyAutoMappingFlag(t *testing.T) {
	opts, err := parseDelegateSettingsFlags([]string{"--delegate=bob@hermex.test", "--auto-mapping=off"})
	if err != nil {
		t.Fatalf("parseDelegateSettingsFlags off: %v", err)
	}
	if opts.autoMapping == nil || *opts.autoMapping {
		t.Fatalf("expected autoMapping=false, got %+v", opts.autoMapping)
	}
	if _, err := parseDelegateSettingsFlags([]string{"--auto-mapping=off"}); err == nil {
		t.Fatalf("expected --auto-mapping without --delegate to fail")
	}
	if _, err := parseDelegateSettingsFlags([]string{"--delegate=bob@hermex.test", "--auto-mapping=maybe"}); err == nil {
		t.Fatalf("expected invalid --auto-mapping value to fail")
	}

	ds := objectstore.DelegateSettings{
		DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe,
		Flags: map[string]objectstore.DelegateFlags{
			"bob@hermex.test": {ReceiveCopiesOfMeetingMessages: true, ViewPrivateItems: true},
		},
	}
	applyCLIDelegateFlags(&ds, opts)
	got := ds.Flags["bob@hermex.test"]
	if got.AutoMapEnabled() || !got.ReceiveCopiesOfMeetingMessages || !got.ViewPrivateItems {
		t.Fatalf("applyCLIDelegateFlags corrupted flags: %+v", got)
	}
}
