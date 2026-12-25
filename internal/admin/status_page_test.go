package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestPublicStatusEndpointsAndSanitization(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 1,
		roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		healthTargets: []directory.HealthTarget{
			{ID: 1, Name: "mta", URL: "http://127.0.0.1:9999/healthz"},
		},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	incResp := authedPOST(t, ts, "/admin/status-page/incidents", session, csrf,
		`{"kind":"maintenance","title":"Kernel Patch","status":"in_progress","components":["smtp"],"message":"Brief pause"}`)
	wantStatus(t, incResp, http.StatusCreated, "create maintenance")

	htmlResp, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	htmlBody := string(readStatusBody(t, htmlResp, http.StatusOK, "public status HTML"))
	if !strings.Contains(htmlBody, "Kernel Patch") || !strings.Contains(htmlBody, "SMTP") {
		t.Fatalf("public status HTML missing expected content: %s", htmlBody)
	}
	if strings.Contains(htmlBody, "127.0.0.1:9999") || strings.Contains(htmlBody, "healthz") {
		t.Fatal("public status HTML leaked internal probe URL")
	}

	assertPublicStatusJSONAndDisable(t, ts, session, csrf)
}

func assertPublicStatusJSONAndDisable(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	jsonResp, err := http.Get(ts.URL + "/status/json")
	if err != nil {
		t.Fatal(err)
	}
	rawJSON := readStatusBody(t, jsonResp, http.StatusOK, "public status JSON")
	var snap directory.StatusPublicSnapshot
	if err := json.Unmarshal(rawJSON, &snap); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if snap.OverallStatus != directory.StatusCompMaintenance || len(snap.Maintenances) != 1 || snap.Maintenances[0].CreatedBy != "" {
		t.Fatalf("unexpected public snapshot: %+v", snap)
	}
	wantStatus(t, authedPUT(t, ts, "/admin/status-page/settings", session, csrf, `{"enabled":false}`), http.StatusOK, "disable status page")
	offResp, err := http.Get(ts.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, offResp, http.StatusNotFound, "disabled public status returns 404")
}

func TestStatusPageAutoIncidentOpenAndResolve(t *testing.T) {
	probeOK := false
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeAutoProbeReply(t, w, probeOK)
	}))
	t.Cleanup(probeSrv.Close)

	d := &fakeDir{
		authOK: true, uid: 1,
		roles:         []directory.AdminRole{{Role: directory.AdminSystem}},
		healthTargets: []directory.HealthTarget{{ID: 1, Name: "mta", URL: probeSrv.URL}},
	}
	if err := d.SetStatusPageSettings(directory.StatusPageSettings{
		Enabled: true, Title: "Status", RefreshSeconds: 60,
		AutoIncidentEnabled: true, AutoIncidentThreshold: 2, IncidentHistoryDays: 30,
	}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	mustRefreshAndAssertAuto(t, srv, d, "smtp", false, "single failure must not open incident before threshold=2")
	mustRefreshAndAssertAuto(t, srv, d, "smtp", true, "second consecutive failure must open auto-incident")
	probeOK = true
	mustRefreshAndAssertAuto(t, srv, d, "smtp", false, "recovery must resolve open auto-incident")
}

func writeAutoProbeReply(t *testing.T, w http.ResponseWriter, ok bool) {
	t.Helper()
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write([]byte(`{"ok":true,"version":"secret-internal-ver","uptime_seconds":10}`)); err != nil {
		t.Errorf("write probe response: %v", err)
	}
}

func mustRefreshAndAssertAuto(t *testing.T, srv *Server, d *fakeDir, slug string, wantOpen bool, msg string) {
	t.Helper()
	if _, err := srv.RefreshPublicStatusSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, open, err := d.FindOpenAutoIncident(slug)
	if err != nil || open != wantOpen {
		t.Fatalf("%s: open=%v want=%v err=%v", msg, open, wantOpen, err)
	}
}
