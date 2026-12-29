package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type geoipTestDir struct {
	*fakeDir
	geoipCfg   directory.GeoIPUpdateSettings
	geoipFound bool
	geoipStats []directory.GeoIPUpdateStatus
}

func (g *geoipTestDir) GetGeoIPUpdateSettings() (directory.GeoIPUpdateSettings, bool, error) {
	if !g.geoipFound {
		return directory.DefaultGeoIPUpdateSettings(), false, nil
	}
	return g.geoipCfg, true, nil
}

func (g *geoipTestDir) SetGeoIPUpdateSettings(s directory.GeoIPUpdateSettings) error {
	norm, err := directory.NormalizeAndValidateGeoIPUpdateSettings(s)
	if err != nil {
		return err
	}
	norm.HasLicenseKey = norm.LicenseKey != ""
	g.geoipCfg = norm
	g.geoipFound = true
	return nil
}

func (g *geoipTestDir) UpsertGeoIPUpdateStatus(st directory.GeoIPUpdateStatus) error {
	for i := range g.geoipStats {
		if g.geoipStats[i].NodeID == st.NodeID {
			g.geoipStats[i] = st
			return nil
		}
	}
	g.geoipStats = append(g.geoipStats, st)
	return nil
}

func (g *geoipTestDir) ListGeoIPUpdateStatuses() ([]directory.GeoIPUpdateStatus, error) {
	out := make([]directory.GeoIPUpdateStatus, len(g.geoipStats))
	copy(out, g.geoipStats)
	return out, nil
}

func TestGeoIPUpdateEndpointsAuthzMaskingAndValidation(t *testing.T) {
	srvSys, fdSys, _, sysTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdmin})
	gDir := &geoipTestDir{fakeDir: fdSys}
	srvSys.dir = gDir

	// Initial save with a license key must mask license_key in responses.
	savePayload := map[string]any{
		"enabled":        true,
		"source_mode":    "maxmind",
		"edition_id":     "GeoLite2-City",
		"account_id":     "1234",
		"license_key":    "top-secret-mm-key",
		"interval_hours": 24,
	}
	rec := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/security-center/geoip", savePayload)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "top-secret-mm-key") || !strings.Contains(rec.Body.String(), `"has_license_key":true`) {
		t.Fatalf("PUT geoip status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Updating interval with blank license_key keeps the existing secret.
	recKeep := adminAPICall(srvSys, sysTok, http.MethodPut, "/admin/security-center/geoip", map[string]any{"license_key": "", "interval_hours": 48})
	if recKeep.Code != http.StatusOK || gDir.geoipCfg.LicenseKey != "top-secret-mm-key" || gDir.geoipCfg.IntervalHours != 48 {
		t.Fatalf("blank license_key did not keep secret: status=%d cfg=%+v", recKeep.Code, gDir.geoipCfg)
	}

	assertGeoIPRESTRejections(t, srvSys, sysTok)
	assertGeoIPROAndCSRF(t, gDir)
}

func assertGeoIPRESTRejections(t *testing.T, srv *Server, sysTok string) {
	t.Helper()
	badCases := []map[string]any{
		{"enabled": true, "source_mode": "custom_url", "custom_url": "https://example.com/a.tar.gz", "checksum_url": "", "expected_sha256": ""},
		{"enabled": true, "source_mode": "custom_url", "custom_url": "http://127.0.0.1/a.mmdb", "expected_sha256": strings.Repeat("a", 64), "allow_internal_url": false},
		{"expected_sha256": "invalid"},
	}
	for i := range badCases {
		rec := adminAPICall(srv, sysTok, http.MethodPut, "/admin/security-center/geoip", badCases[i])
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad case %d status=%d body=%s, want 400", i, rec.Code, rec.Body.String())
		}
	}
}

func assertGeoIPROAndCSRF(t *testing.T, gDir *geoipTestDir) {
	t.Helper()
	srvRO, fdRO, _, roTok := setupFineGrainedServer(t, directory.Permission{Name: directory.PermSystemAdminRO})
	srvRO.dir = &geoipTestDir{fakeDir: fdRO, geoipCfg: gDir.geoipCfg, geoipFound: true}

	getRec := adminAPICall(srvRO, roTok, http.MethodGet, "/admin/security-center/geoip", nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("RO GET status=%d, want 200", getRec.Code)
	}
	var parsed map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode GET: %v", err)
	}
	if _, ok := parsed["pod_statuses"].([]any); !ok {
		t.Fatalf("pod_statuses must be a JSON array, got %T", parsed["pod_statuses"])
	}
	if rec := adminAPICall(srvRO, roTok, http.MethodPut, "/admin/security-center/geoip", map[string]any{"enabled": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("RO PUT status=%d, want 403", rec.Code)
	}

	ts := adminServer(t, &fakeDir{authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}}})
	session, csrfTok := loginCookies(t, ts)
	if csrfTok == "" {
		t.Fatal("expected csrf cookie")
	}
	req := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/security-center/geoip", strings.NewReader("geoip_enabled=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "missing csrf POST")
	defer closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d, want 403", resp.StatusCode)
	}
}
