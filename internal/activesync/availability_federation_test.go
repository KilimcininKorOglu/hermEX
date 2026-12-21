package activesync

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/federation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

type asMemFedDir struct {
	settings directory.FederationSettings
	rels     []directory.FederationRelationship
}

func (m *asMemFedDir) GetFederationSettings() (directory.FederationSettings, error) {
	return m.settings, nil
}
func (m *asMemFedDir) GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error) {
	return directory.FederationRelationship{}, false, nil
}
func (m *asMemFedDir) MatchOutboundFederation(src, dst string) (directory.FederationRelationship, bool, error) {
	return m.match(src, dst)
}
func (m *asMemFedDir) MatchInboundFederation(tgt, partner string) (directory.FederationRelationship, bool, error) {
	return m.match(tgt, partner)
}
func (m *asMemFedDir) match(src, dst string) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.Enabled && strings.EqualFold(r.SourceDomain, src) && strings.EqualFold(r.PartnerDomain, dst) {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *asMemFedDir) RecordFederationLog(directory.FederationLog) error { return nil }

type asFedAccounts struct{ paths map[string]string }

func (a asFedAccounts) Resolve(email string) (string, bool) {
	p, ok := a.paths[strings.ToLower(email)]
	return p, ok
}
func (a asFedAccounts) Exists(email string) bool { _, ok := a.Resolve(email); return ok }
func (a asFedAccounts) Domains() []string        { return nil }

func TestActiveSyncResolveRecipientsFederatedAvailability(t *testing.T) {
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

	dir := &asMemFedDir{
		settings: directory.FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42},
		rels: []directory.FederationRelationship{
			{ID: 1, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
			{ID: 2, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
		},
	}
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	fed := federation.NewService(dir, asFedAccounts{paths: map[string]string{"elif@beta.example": mbDir}}, func(*objectstore.Store, time.Time, time.Time, bool) ([]federation.Event, *federation.WorkingHours, error) {
		return []federation.Event{
			{StartTime: start.Format(time.RFC3339), EndTime: start.Add(time.Hour).Format(time.RFC3339), BusyType: "Busy", Status: mapi.BusyBusy},
		}, nil, nil
	})
	win := availabilityWindow{start: start, end: start.Add(2 * time.Hour), ok: true}
	node, err := resolveOneRecipientWithFed(nil, fed, nil, nil, "elif@beta.example", pictureOpts{maxAmbiguous: 10}, certOpts{retrieval: rrCertRetrievalNone}, win, &session{user: "alice@alpha.example"}, new(int), new(int), func(string, error) {})
	if err != nil {
		t.Fatal(err)
	}
	if node.ChildText(wbxml.RRStatus) != strconv.Itoa(rrResolved) {
		t.Fatalf("expected rrResolved, got %s", node.ChildText(wbxml.RRStatus))
	}
	mfb := node.Child(wbxml.RRRecipient).Child(wbxml.RRAvailability).ChildText(wbxml.RRMergedFreeBusy)
	if mfb != "2200" {
		t.Fatalf("expected MergedFreeBusy 2200, got %q", mfb)
	}
}
