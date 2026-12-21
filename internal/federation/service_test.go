package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type memFedDir struct {
	settings directory.FederationSettings
	rels     []directory.FederationRelationship
	logs     []directory.FederationLog
}

func (m *memFedDir) GetFederationSettings() (directory.FederationSettings, error) {
	return m.settings, nil
}

func (m *memFedDir) GetFederationRelationship(id int64) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}

func (m *memFedDir) MatchOutboundFederation(src, dst string) (directory.FederationRelationship, bool, error) {
	return m.match(src, dst)
}

func (m *memFedDir) MatchInboundFederation(tgt, partner string) (directory.FederationRelationship, bool, error) {
	return m.match(tgt, partner)
}

func (m *memFedDir) match(src, dst string) (directory.FederationRelationship, bool, error) {
	for _, r := range m.rels {
		if r.Enabled && strings.EqualFold(r.SourceDomain, src) && strings.EqualFold(r.PartnerDomain, dst) {
			return r, true, nil
		}
	}
	return directory.FederationRelationship{}, false, nil
}

func (m *memFedDir) RecordFederationLog(entry directory.FederationLog) error {
	m.logs = append(m.logs, entry)
	return nil
}

type staticAccounts struct {
	m map[string]string
}

func (a staticAccounts) Resolve(email string) (string, bool) {
	p, ok := a.m[strings.ToLower(strings.TrimSpace(email))]
	return p, ok
}

func (a staticAccounts) Exists(email string) bool {
	_, ok := a.Resolve(email)
	return ok
}

func (a staticAccounts) Domains() []string { return nil }

func seedFedMailbox(t *testing.T, defaultRights uint32) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if defaultRights != 0 {
		if err := st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
			{Op: objectstore.PermAdd, Username: "default", Rights: defaultRights},
		}); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := st.ModifyPermissions(int64(mapi.PrivateFIDCalendar), false, []objectstore.PermissionChange{
			{Op: objectstore.PermRemove, MemberID: mapi.MemberIDDefault},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func sampleCalendarReader(st *objectstore.Store, start, end time.Time, detailed bool) ([]Event, *WorkingHours, error) {
	events := []Event{
		{
			StartTime: start.UTC().Format(time.RFC3339),
			EndTime:   start.Add(time.Hour).UTC().Format(time.RFC3339),
			BusyType:  "Busy",
			Status:    mapi.BusyBusy,
			Subject:   "Public Sync",
			Location:  "Room A",
			IsPrivate: false,
		},
		{
			StartTime: start.Add(time.Hour).UTC().Format(time.RFC3339),
			EndTime:   start.Add(2 * time.Hour).UTC().Format(time.RFC3339),
			BusyType:  "Busy",
			Status:    mapi.BusyBusy,
			Subject:   "Secret HR Review",
			Location:  "Boardroom",
			IsPrivate: true,
		},
	}
	wh := &WorkingHours{Timezone: "UTC", StartMinute: 540, EndMinute: 1020, WorkDays: []int{1, 2, 3, 4, 5}}
	return MaskEvents(events, mapDetail(detailed)), wh, nil
}

func mapDetail(detailed bool) string {
	if detailed {
		return DetailLimitedDetails
	}
	return DetailAvailabilityOnly
}

func TestLocalCrossOrgMutualApprovalAndPrivacyMasking(t *testing.T) {
	mbPath := seedFedMailbox(t, mapi.FrightsFreeBusyDetailed)
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	dir := &memFedDir{
		settings: directory.FederationSettings{Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42},
		rels: []directory.FederationRelationship{
			{ID: 1, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true, TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC, OutboundDetail: DetailLimitedDetails, InboundDetail: DetailAvailabilityOnly},
		},
	}
	svc := NewService(dir, staticAccounts{m: map[string]string{"bob@beta.example": mbPath}}, sampleCalendarReader)

	// One-sided trust must fail closed.
	res := svc.QueryOutbound(context.Background(), QueryRequest{Caller: "alice@alpha.example", Target: "bob@beta.example", Start: start, End: start.Add(4 * time.Hour), Protocol: "ews"})
	if res.Allowed {
		t.Fatal("expected one-sided local cross-org query to be denied")
	}

	// Add reciprocal trust with limited_details.
	dir.rels = append(dir.rels, directory.FederationRelationship{
		ID: 2, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true,
		TargetType: directory.FederationTargetLocal, AuthMode: directory.FederationAuthHMAC,
		OutboundDetail: DetailAvailabilityOnly, InboundDetail: DetailLimitedDetails,
	})
	res = svc.QueryOutbound(context.Background(), QueryRequest{Caller: "alice@alpha.example", Target: "bob@beta.example", Start: start, End: start.Add(4 * time.Hour), Protocol: "ews"})
	if !res.Allowed || len(res.Events) != 2 {
		t.Fatalf("expected allowed with 2 events, got %#v", res)
	}
	if res.Events[0].Subject != "Public Sync" {
		t.Fatalf("expected non-private subject, got %#v", res.Events[0])
	}
	if res.Events[1].Subject != "" || res.Events[1].Location != "" {
		t.Fatalf("private event leaked details: %#v", res.Events[1])
	}

	// Calendar without default Free/Busy right must fail closed.
	noACLPath := seedFedMailbox(t, 0)
	svc.Accounts = staticAccounts{m: map[string]string{"bob@beta.example": noACLPath}}
	resDenied := svc.QueryOutbound(context.Background(), QueryRequest{Caller: "alice@alpha.example", Target: "bob@beta.example", Start: start, End: start.Add(4 * time.Hour), Protocol: "ews"})
	if resDenied.Allowed {
		t.Fatalf("expected fail-closed denial without default ACL: %#v", resDenied)
	}
}

func TestRemoteHermexEd25519JWKSAndReplay(t *testing.T) {
	pubPEM, privPEM, pub := testEd25519KeyPair(t)
	if len(pub) == 0 {
		t.Fatal("empty generated ed25519 public key")
	}
	mbPath := seedFedMailbox(t, mapi.FrightsFreeBusySimple)
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

	partnerDir := &memFedDir{
		settings: directory.FederationSettings{
			Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42,
			AllowInternal: true, Ed25519KID: "kid-p1", Ed25519PublicPEM: pubPEM, Ed25519PrivPEM: privPEM,
		},
		rels: []directory.FederationRelationship{
			{ID: 10, SourceDomain: "beta.example", PartnerDomain: "alpha.example", Enabled: true, TargetType: directory.FederationTargetHermex, AuthMode: directory.FederationAuthEd25519, OutboundDetail: DetailAvailabilityOnly, InboundDetail: DetailAvailabilityOnly},
		},
	}
	partnerSvc := NewService(partnerDir, staticAccounts{m: map[string]string{"bob@beta.example": mbPath}}, sampleCalendarReader)
	partnerSvc.HTTPClient = func(bool) *http.Client { return http.DefaultClient }

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/hermex-federation", partnerSvc.HandleDiscoveryHTTP)
	mux.HandleFunc("/ews/federation/freebusy", partnerSvc.HandleInboundHTTP)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	partnerDir.rels[0].PartnerJWKSURL = ts.URL + "/.well-known/hermex-federation"
	localDir := &memFedDir{
		settings: directory.FederationSettings{
			Enabled: true, TokenTTLSeconds: 120, ClockSkewSeconds: 60, MaxWindowDays: 42,
			AllowInternal: true, Ed25519KID: "kid-p1", Ed25519PublicPEM: pubPEM, Ed25519PrivPEM: privPEM,
		},
		rels: []directory.FederationRelationship{
			{
				ID: 11, SourceDomain: "alpha.example", PartnerDomain: "beta.example", Enabled: true,
				TargetType: directory.FederationTargetHermex, TargetEndpoint: ts.URL + "/ews/federation/freebusy",
				AuthMode: directory.FederationAuthEd25519, OutboundDetail: DetailAvailabilityOnly, InboundDetail: DetailAvailabilityOnly,
			},
		},
	}
	localSvc := NewService(localDir, staticAccounts{}, sampleCalendarReader)
	localSvc.HTTPClient = func(bool) *http.Client { return ts.Client() }

	res := localSvc.QueryOutbound(context.Background(), QueryRequest{Caller: "alice@alpha.example", Target: "bob@beta.example", Start: start, End: start.Add(3 * time.Hour), Protocol: "webmail"})
	if !res.Allowed || !res.Federated || len(res.Events) != 2 {
		t.Fatalf("remote Ed25519 query failed: %#v", res)
	}
	if res.Events[0].Subject != "" {
		t.Fatalf("availability_only leaked subject: %#v", res.Events[0])
	}

	// Verify replay rejection against inbound endpoint directly.
	now := NowUnix()
	tok, err := SignEd25519(TokenClaims{
		Issuer: "alpha.example", Audience: "beta.example",
		Subject: "alice@alpha.example", Target: "bob@beta.example",
		JTI: "replay-jti-1", IssuedAt: now, Expires: now + 60,
	}, "kid-p1", privPEM)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(remoteQueryPayload{Target: "bob@beta.example", Start: start.Format(time.RFC3339), End: start.Add(time.Hour).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	send := func() int {
		req := httptest.NewRequest(http.MethodPost, "/ews/federation/freebusy", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		partnerSvc.HandleInboundHTTP(rec, req)
		return rec.Code
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("first signed request failed with %d", code)
	}
	if code := send(); code != http.StatusUnauthorized {
		t.Fatalf("replayed JWT returned %d, want 401", code)
	}
}

func TestExchangeEWSClientAndSSRFBlock(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ews-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		if _, err := w.Write([]byte(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetUserAvailabilityResponse><FreeBusyResponseArray><FreeBusyResponse><ResponseMessage ResponseClass="Success"><ResponseCode>NoError</ResponseCode></ResponseMessage><FreeBusyView><CalendarEventArray><CalendarEvent><StartTime>2026-12-22T09:00:00Z</StartTime><EndTime>2026-12-22T10:00:00Z</EndTime><BusyType>Busy</BusyType><CalendarEventDetails><Subject>Board Call</Subject><Location>Zoom</Location><IsPrivate>false</IsPrivate></CalendarEventDetails></CalendarEvent><CalendarEvent><StartTime>2026-12-22T10:00:00Z</StartTime><EndTime>2026-12-22T11:00:00Z</EndTime><BusyType>OOF</BusyType><CalendarEventDetails><Subject>Medical</Subject><Location>Clinic</Location><IsPrivate>true</IsPrivate></CalendarEventDetails></CalendarEvent></CalendarEventArray></FreeBusyView></FreeBusyResponse></FreeBusyResponseArray></GetUserAvailabilityResponse></s:Body></s:Envelope>`)); err != nil {
			t.Errorf("write soap failed: %v", err)
		}
	}))
	defer ts.Close()

	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	rel := directory.FederationRelationship{
		TargetType: directory.FederationTargetExchangeEWS, TargetEndpoint: ts.URL,
		AuthMode: directory.FederationAuthEWSBearer, EWSCredential: "ews-tok", OutboundDetail: DetailLimitedDetails,
	}
	// SSRF guard must reject loopback when allowInternal=false.
	blocked := QueryExchangeEWS(context.Background(), ts.Client(), false, rel, QueryRequest{Target: "ext@partner.example", Start: start, End: start.Add(2 * time.Hour)})
	if blocked.Allowed || blocked.Status != "error" {
		t.Fatalf("expected SSRF block, got %#v", blocked)
	}
	okRes := QueryExchangeEWS(context.Background(), ts.Client(), true, rel, QueryRequest{Target: "ext@partner.example", Start: start, End: start.Add(2 * time.Hour)})
	if !okRes.Allowed || len(okRes.Events) != 2 {
		t.Fatalf("expected EWS SOAP success, got %#v", okRes)
	}
	if okRes.Events[0].Subject != "Board Call" || okRes.Events[1].Subject != "" {
		t.Fatalf("unexpected EWS private masking: %#v", okRes.Events)
	}
}
