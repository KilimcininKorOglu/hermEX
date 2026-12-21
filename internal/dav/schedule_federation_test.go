package dav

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

type davMemFedDir struct {
	settings directory.FederationSettings
	rels     []directory.FederationRelationship
}

func (m *davMemFedDir) GetFederationSettings() (directory.FederationSettings, error) {
	return m.settings, nil
}
func (m *davMemFedDir) GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error) {
	return directory.FederationRelationship{}, false, nil
}
func (m *davMemFedDir) MatchOutboundFederation(src, dst string) (directory.FederationRelationship, bool, error) {
	return m.match(src, dst)
}
func (m *davMemFedDir) MatchInboundFederation(tgt, partner string) (directory.FederationRelationship, bool, error) {
	return m.match(tgt, partner)
}
func (m *davMemFedDir) match(src, dst string) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.Enabled && strings.EqualFold(r.SourceDomain, src) && strings.EqualFold(r.PartnerDomain, dst) {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *davMemFedDir) RecordFederationLog(directory.FederationLog) error { return nil }

type davFedAccounts struct{ paths map[string]string }

func (a davFedAccounts) Resolve(email string) (string, bool) {
	p, ok := a.paths[strings.ToLower(email)]
	return p, ok
}
func (a davFedAccounts) Exists(email string) bool { _, ok := a.Resolve(email); return ok }
func (a davFedAccounts) Domains() []string        { return nil }

func TestCalDAVFederatedVFreeBusy(t *testing.T) {
	mbDir := filepath.Join(t.TempDir(), "elif")
	st, err := objectstore.Open(mbDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: "default", Rights: mapi.FrightsFreeBusySimple},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	dir := &davMemFedDir{
		settings: directory.FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42},
		rels: []directory.FederationRelationship{
			{ID: 1, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
			{ID: 2, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
		},
	}
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	fed := federation.NewService(dir, davFedAccounts{paths: map[string]string{"elif@beta.example": mbDir}}, func(*objectstore.Store, time.Time, time.Time, bool) ([]federation.Event, *federation.WorkingHours, error) {
		return []federation.Event{
			{StartTime: start.Format(time.RFC3339), EndTime: start.Add(time.Hour).Format(time.RFC3339), BusyType: "Busy", Status: mapi.BusyBusy},
			{StartTime: start.Add(time.Hour).Format(time.RFC3339), EndTime: start.Add(2 * time.Hour).Format(time.RFC3339), BusyType: "OOF", Status: mapi.BusyOOF},
		}, nil, nil
	})
	srv := NewServer(nil, davFedAccounts{}, "mail.alpha.example")
	srv.SetFederation(fed)

	item := srv.attendeeResponse("alice@alpha.example", "mailto:elif@beta.example", start, start.Add(3*time.Hour), true, true)
	if item.RequestStatus != "2.0;Success" || !strings.Contains(item.CalendarData, "FREEBUSY;FBTYPE=BUSY:") || !strings.Contains(item.CalendarData, "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:") {
		t.Fatalf("unexpected federated CalDAV response: %#v", item)
	}
}
