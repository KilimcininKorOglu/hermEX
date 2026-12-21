package ews

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/federation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type ewsMemFedDir struct {
	settings directory.FederationSettings
	rels     []directory.FederationRelationship
}

func (m *ewsMemFedDir) GetFederationSettings() (directory.FederationSettings, error) {
	return m.settings, nil
}
func (m *ewsMemFedDir) GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *ewsMemFedDir) MatchOutboundFederation(src, dst string) (directory.FederationRelationship, bool, error) {
	return m.match(src, dst)
}
func (m *ewsMemFedDir) MatchInboundFederation(tgt, partner string) (directory.FederationRelationship, bool, error) {
	return m.match(tgt, partner)
}
func (m *ewsMemFedDir) match(src, dst string) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.Enabled && strings.EqualFold(r.SourceDomain, src) && strings.EqualFold(r.PartnerDomain, dst) {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}
func (m *ewsMemFedDir) RecordFederationLog(directory.FederationLog) error { return nil }

type ewsFedAccounts struct {
	paths map[string]string
}

func (a ewsFedAccounts) Resolve(email string) (string, bool) {
	p, ok := a.paths[strings.ToLower(email)]
	return p, ok
}
func (a ewsFedAccounts) Exists(email string) bool { _, ok := a.Resolve(email); return ok }
func (a ewsFedAccounts) Domains() []string        { return nil }

func TestEWSFederationFallbackAndDiscoveryRoute(t *testing.T) {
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

	dir := &ewsMemFedDir{
		settings: directory.FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42},
		rels: []directory.FederationRelationship{
			{ID: 1, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
			{ID: 2, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: federation.DetailAvailabilityOnly, InboundDetail: federation.DetailAvailabilityOnly},
		},
	}
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	fed := federation.NewService(dir, ewsFedAccounts{paths: map[string]string{"elif@beta.example": mbDir}}, func(*objectstore.Store, time.Time, time.Time, bool) ([]federation.Event, *federation.WorkingHours, error) {
		return []federation.Event{{StartTime: start.Format(time.RFC3339), EndTime: start.Add(time.Hour).Format(time.RFC3339), BusyType: "Busy", Status: mapi.BusyBusy, Subject: "Hidden", IsPrivate: true}}, nil, nil
	})
	srv := NewServer(nil, ewsFedAccounts{paths: map[string]string{}}, "mail.alpha.example")
	srv.SetFederation(fed)

	fb := srv.freeBusyForTarget(&session{user: "alice@alpha.example"}, "elif@beta.example", start, start.Add(2*time.Hour), 30)
	assertFederatedEWSResponse(t, fb)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/hermex-federation", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/ews/federation/freebusy") {
		t.Fatalf("discovery route failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func assertFederatedEWSResponse(t *testing.T, fb freeBusyResponse) {
	t.Helper()
	if fb.ResponseMessage.ResponseClass != "Success" || fb.FreeBusyView == nil || fb.FreeBusyView.MergedFreeBusy != "2200" {
		t.Fatalf("unexpected federated EWS response: %#v", fb)
	}
	if fb.FreeBusyView.Events != nil && len(fb.FreeBusyView.Events.Events) == 1 && fb.FreeBusyView.Events.Events[0].Details != nil {
		t.Fatalf("availability_only leaked details: %#v", fb.FreeBusyView.Events.Events[0].Details)
	}
}
