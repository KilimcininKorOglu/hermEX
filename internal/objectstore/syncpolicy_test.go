package objectstore

import (
	"testing"

	"hermex/internal/easpolicy"
)

// TestSyncPolicyRoundTrip proves a mailbox's per-user device-policy override persists,
// reads back nil on a fresh store (so it inherits the global default), and clears.
func TestSyncPolicyRoundTrip(t *testing.T) {
	s := openTestStore(t)

	if got, err := s.GetSyncPolicy(); err != nil || got != nil {
		t.Fatalf("fresh store sync policy = %v, %v; want nil (inherit default)", got, err)
	}

	want := easpolicy.Policy{
		"DevicePasswordEnabled":                       1,
		"MinDevicePasswordLength":                     8,
		easpolicy.FieldApprovedApplicationList:        []string{"2jmj7l5rSw0yVb/vlWAYkK/YBwk="},
		easpolicy.FieldUnapprovedInROMApplicationList: []string{},
	}
	if err := s.SetSyncPolicy(want); err != nil {
		t.Fatalf("SetSyncPolicy: %v", err)
	}
	got, err := s.GetSyncPolicy()
	if err != nil {
		t.Fatalf("GetSyncPolicy: %v", err)
	}
	apps, okApps := got.List(easpolicy.FieldApprovedApplicationList)
	rom, okRom := got.List(easpolicy.FieldUnapprovedInROMApplicationList)
	assertObjectSyncPolicy(t, got, want, apps, okApps, rom, okRom)

	if err := s.SetSyncPolicy(nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	got, err = s.GetSyncPolicy()
	mustNoErr(t, "read the policy after clear", err)
	if got != nil {
		t.Errorf("after clear = %v, want nil", got)
	}
}

func assertObjectSyncPolicy(t *testing.T, got, want easpolicy.Policy, apps []string, okApps bool, rom []string, okRom bool) {
	t.Helper()
	if len(got) != 4 || got["DevicePasswordEnabled"] != 1 || got["MinDevicePasswordLength"] != 8 {
		t.Errorf("sync policy = %v, want %v", got, want)
	}
	if !okApps || len(apps) != 1 || !okRom || len(rom) != 0 {
		t.Errorf("sync policy lists = apps:%v(%v) rom:%v(%v)", apps, okApps, rom, okRom)
	}
}
