package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

type fakeStatusBannerAuth struct {
	directory.StaticAccounts
	snap directory.StatusPublicSnapshot
}

func (f fakeStatusBannerAuth) BuildPublicStatusSnapshot(_ int64) (directory.StatusPublicSnapshot, error) {
	return f.snap, nil
}

func TestHandleStatusBanner(t *testing.T) {
	auth := fakeStatusBannerAuth{
		snap: directory.StatusPublicSnapshot{
			Enabled:       true,
			OverallStatus: directory.StatusCompMaintenance,
			ActiveIncidents: []directory.StatusIncident{
				{ID: 1, Kind: directory.StatusKindIncident, Title: "SMTP delay", Status: directory.StatusIncInvestigating, Impact: directory.StatusImpactMinor, Components: []string{"smtp"}, Updates: []directory.StatusIncidentUpdate{{Message: "Checking queue"}}},
			},
			Maintenances: []directory.StatusIncident{
				{ID: 2, Kind: directory.StatusKindMaintenance, Title: "IMAP upgrade", Status: directory.StatusMaintInProgress, Impact: directory.StatusImpactMaintenance, Components: []string{"imap"}},
			},
		},
	}
	out := fetchStatusBannerJSON(t, auth)
	if !out.Enabled || len(out.Incidents) != 1 || out.Incidents[0].LatestMessage != "Checking queue" || len(out.Maintenances) != 1 {
		t.Fatalf("unexpected banner payload: %+v", out)
	}

	offOut := fetchStatusBannerJSON(t, fakeStatusBannerAuth{snap: directory.StatusPublicSnapshot{Enabled: false}})
	if offOut.Enabled || len(offOut.Incidents) != 0 || len(offOut.Maintenances) != 0 {
		t.Fatalf("disabled banner leaked items: %+v", offOut)
	}
}

func fetchStatusBannerJSON(t *testing.T, auth fakeStatusBannerAuth) statusBannerResponse {
	t.Helper()
	srv := NewServer(auth, directory.StaticAccounts{}, nil, "mail.hermex.test", []byte("s"), "", false)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status/banner", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out statusBannerResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	return out
}
