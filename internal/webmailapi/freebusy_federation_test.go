package webmailapi

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/federation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type wmMemFedDir struct {
	settings directory.FederationSettings
	rels     []directory.FederationRelationship
}

func (m *wmMemFedDir) GetFederationSettings() (directory.FederationSettings, error) {
	return m.settings, nil
}
func (m *wmMemFedDir) GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *wmMemFedDir) MatchOutboundFederation(src, dst string) (directory.FederationRelationship, bool, error) {
	return m.match(src, dst)
}
func (m *wmMemFedDir) MatchInboundFederation(tgt, partner string) (directory.FederationRelationship, bool, error) {
	return m.match(tgt, partner)
}
func (m *wmMemFedDir) match(src, dst string) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.Enabled && strings.EqualFold(r.SourceDomain, src) && strings.EqualFold(r.PartnerDomain, dst) {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *wmMemFedDir) RecordFederationLog(directory.FederationLog) error { return nil }

type wmFedAccounts struct {
	paths map[string]string
}

func (a wmFedAccounts) Resolve(email string) (string, bool) {
	p, ok := a.paths[strings.ToLower(email)]
	return p, ok
}
func (a wmFedAccounts) Exists(email string) bool { _, ok := a.Resolve(email); return ok }
func (a wmFedAccounts) Domains() []string        { return nil }

func TestWebmailFederatedFreeBusyMasking(t *testing.T) {
	mbDir := filepath.Join(t.TempDir(), "elif")
	st, err := objectstore.Open(mbDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "default", Rights: mapi.FrightsFreeBusyDetailed},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	dir := &wmMemFedDir{
		settings: directory.FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42},
		rels: []directory.FederationRelationship{
			{ID: 1, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailLimitedDetails, InboundDetail: federation.DetailLimitedDetails},
			{ID: 2, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailLimitedDetails, InboundDetail: federation.DetailLimitedDetails},
		},
	}
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	fed := federation.NewService(dir, wmFedAccounts{paths: map[string]string{"elif@beta.example": mbDir}}, func(*objectstore.Store, time.Time, time.Time, bool) ([]federation.Event, *federation.WorkingHours, error) {
		return []federation.Event{
			{StartTime: start.Format(time.RFC3339), EndTime: start.Add(time.Hour).Format(time.RFC3339), BusyType: "Busy", Status: mapi.BusyBusy, Subject: "Joint Plan", Location: "Room 1", IsPrivate: false},
			{StartTime: start.Add(time.Hour).Format(time.RFC3339), EndTime: start.Add(2 * time.Hour).Format(time.RFC3339), BusyType: "Busy", Status: mapi.BusyBusy, Subject: "Private 1:1", Location: "HQ", IsPrivate: true},
		}, &federation.WorkingHours{Timezone: "UTC", StartMinute: 540, EndMinute: 1020, WorkDays: []int{1, 2, 3, 4, 5}}, nil
	})
	srv := NewServer(nil, wmFedAccounts{}, nil, "mail.alpha.example", []byte("0123456789abcdef0123456789abcdef"), "", false)
	srv.SetFederation(fed)

	busy, wh, status, federated := srv.busyWorkHoursAndFed(sessionClaims{Email: "alice@alpha.example"}, "elif@beta.example", start, start.Add(3*time.Hour))
	assertWebmailFedBusy(t, busy, wh, status, federated)
}

func assertWebmailFedBusy(t *testing.T, busy []busyJSON, wh *workHoursJSON, status string, federated bool) {
	t.Helper()
	if status != "ok" || !federated || wh == nil || len(busy) != 2 {
		t.Fatalf("unexpected webmail federated result: status=%s fed=%v busy=%#v", status, federated, busy)
	}
	if busy[0].Subject != "Joint Plan" || busy[0].Location != "Room 1" {
		t.Fatalf("expected non-private details, got %#v", busy[0])
	}
	if busy[1].Subject != "" || busy[1].Location != "" {
		t.Fatalf("private event leaked details in webmail: %#v", busy[1])
	}
}
