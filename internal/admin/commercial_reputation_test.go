package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func dnsblCSRFHTTP(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		mustNoErr(t, json.NewEncoder(&buf).Encode(body), "encode dnsbl req")
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	mustNoErr(t, err, "build request")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "send request")
	return resp
}

func TestCommercialDNSBLKeyRESTAndUIParity(t *testing.T) {
	const key = "adminDqsKey12345"
	lowKey := strings.ToLower(key)
	res := fakeResolver{
		host: map[string][]string{
			"2.0.0.127." + lowKey + ".zen.dq.spamhaus.net":     {"127.0.0.2"},
			"10.100.51.198." + lowKey + ".zen.dq.spamhaus.net": {"127.0.0.2"},
		},
	}
	env := newDNSBLTestEnv(t, res, true)
	env.dir.dnsblProviders = nil
	env.dir.settings = directory.AntispamSettings{Threshold: 8, SpamhausDQSKey: key}
	env.dir.settingsFound = true

	pid := createKeyedDNSBLProviderAPI(t, env, key)
	assertProviderKeyLifecycleAPI(t, env, pid, key)
	assertSweepInheritsDQSAndRedacts(t, env, key)
}

func createKeyedDNSBLProviderAPI(t *testing.T, env *dnsblTestEnv, key string) int64 {
	t.Helper()
	resp := dnsblCSRFHTTP(t, env.ts, http.MethodPost, "/admin/dnsbl/providers", env.sysSess, env.sysCSRF, map[string]any{
		"zone":      "zen.dq.spamhaus.net",
		"name":      "Spamhaus DQS",
		"enabled":   true,
		"weight":    100,
		"query_key": key,
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create provider status=%d", resp.StatusCode)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&out), "decode id")
	return out.ID
}

func assertProviderKeyLifecycleAPI(t *testing.T, env *dnsblTestEnv, pid int64, key string) {
	t.Helper()
	list := listProvidersJSON(t, env)
	if len(list) != 1 || !list[0].HasQueryKey {
		t.Fatalf("expected has_query_key=true: %+v", list)
	}
	raw, err := json.Marshal(list)
	mustNoErr(t, err, "marshal providers")
	if strings.Contains(string(raw), key) {
		t.Fatalf("providers JSON leaked plaintext key: %s", string(raw))
	}
	// Blank update must preserve existing key.
	r1 := dnsblCSRFHTTP(t, env.ts, http.MethodPut, "/admin/dnsbl/providers/"+itoa64(pid), env.sysSess, env.sysCSRF, map[string]any{
		"name": "Spamhaus DQS 2", "query_key": "",
	})
	closeRespBody(t, r1)
	if r1.StatusCode != http.StatusNoContent {
		t.Fatalf("blank update status=%d", r1.StatusCode)
	}
	if !listProvidersJSON(t, env)[0].HasQueryKey {
		t.Fatal("blank query_key update wiped stored key")
	}
	// Clear key explicitly.
	r2 := dnsblCSRFHTTP(t, env.ts, http.MethodPut, "/admin/dnsbl/providers/"+itoa64(pid), env.sysSess, env.sysCSRF, map[string]any{
		"clear_query_key": true,
	})
	closeRespBody(t, r2)
	if r2.StatusCode != http.StatusNoContent || listProvidersJSON(t, env)[0].HasQueryKey {
		t.Fatalf("clear_query_key failed status=%d", r2.StatusCode)
	}
}

func listProvidersJSON(t *testing.T, env *dnsblTestEnv) []directory.DNSBLProvider {
	t.Helper()
	resp := dnsblHTTP(t, env.ts, http.MethodGet, "/admin/dnsbl/providers", env.sysSess, env.sysCSRF, nil)
	defer closeRespBody(t, resp)
	var list []directory.DNSBLProvider
	mustNoErr(t, json.NewDecoder(resp.Body).Decode(&list), "decode providers")
	return list
}

func assertSweepInheritsDQSAndRedacts(t *testing.T, env *dnsblTestEnv, key string) {
	t.Helper()
	run, err := env.srv.RunDNSBLSweep(context.Background(), "manual", "198.51.100.10", false, "admin@acme.test")
	mustNoErr(t, err, "RunDNSBLSweep")
	if run.IPsListed != 1 {
		t.Fatalf("expected fallback DQS key to list IP, got %+v", run)
	}
	if strings.Contains(run.ResultsJSON, key) || strings.Contains(run.Summary, key) {
		t.Fatalf("DQS key leaked in sweep run: %+v", run)
	}
}

func TestCommercialAntispamKeysFormPreserveAndClear(t *testing.T) {
	const dqs = "formDqs999"
	const abuse = "formAbuse888"
	const vt = "formVT777"
	env := newDNSBLTestEnv(t, fakeResolver{}, true)

	form := url.Values{
		"threshold":                {"10"},
		"bayes_prob":               {"0.95"},
		"sa_threshold":             {"5.0"},
		"abuseipdb_hit":            {"4"},
		"abuseipdb_min_score":      {"80"},
		"virustotal_hit":           {"5"},
		"virustotal_min_malicious": {"3"},
		"spamhaus_dqs_key":         {dqs},
		"abuseipdb_api_key":        {abuse},
		"virustotal_api_key":       {vt},
	}
	body := wantBody(t, htmxPOST(t, env.ts, "/admin/ui/antispam/settings", env.sysSess, env.sysCSRF, form), http.StatusOK, "")
	for _, secret := range []string{dqs, abuse, vt} {
		if strings.Contains(body, secret) {
			t.Fatalf("antispam HTML leaked secret %q", secret)
		}
	}
	// Saving again with blank key fields preserves stored keys.
	form.Set("spamhaus_dqs_key", "")
	form.Set("abuseipdb_api_key", "")
	form.Set("virustotal_api_key", "")
	wantBody(t, htmxPOST(t, env.ts, "/admin/ui/antispam/settings", env.sysSess, env.sysCSRF, form), http.StatusOK, "")
	if env.dir.settings.SpamhausDQSKey != dqs || env.dir.settings.AbuseIPDBAPIKey != abuse || env.dir.settings.VirusTotalAPIKey != vt {
		t.Fatalf("blank form save cleared keys: %+v", env.dir.settings)
	}
	// Clearing removes only the checked key.
	form.Set("clear_abuseipdb_api_key", "1")
	wantBody(t, htmxPOST(t, env.ts, "/admin/ui/antispam/settings", env.sysSess, env.sysCSRF, form), http.StatusOK, "")
	if env.dir.settings.AbuseIPDBAPIKey != "" || env.dir.settings.SpamhausDQSKey != dqs {
		t.Fatalf("selective clear failed: %+v", env.dir.settings)
	}
}

func TestCommercialKeysMCPSetAndRedaction(t *testing.T) {
	e := newContractEnv(t)
	tok, meta, err := e.dir.CreateMCPToken(e.sysID, "CommercialRW", directory.MCPScopeReadWrite, 0)
	if err != nil || meta.ID == 0 {
		t.Fatalf("CreateMCPToken: err=%v id=%d", err, meta.ID)
	}
	e.sess = connectMCPClient(t, e.ts.URL+"/admin/mcp", tok)
	out := e.callOK("set_antispam", map[string]any{"settings": map[string]any{
		"threshold":                11,
		"spamhaus_dqs_key":         "mcpDqsKey1",
		"abuseipdb_api_key":        "mcpAbuseKey2",
		"virustotal_api_key":       "mcpVTKey3",
		"abuseipdb_hit":            4,
		"abuseipdb_min_score":      85,
		"virustotal_hit":           6,
		"virustotal_min_malicious": 3,
	}})
	for _, secret := range []string{"mcpDqsKey1", "mcpAbuseKey2", "mcpVTKey3"} {
		if strings.Contains(out, secret) {
			t.Fatalf("MCP set_antispam leaked secret %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"has_spamhaus_dqs_key":true`) || !strings.Contains(out, `"has_abuseipdb_api_key":true`) {
		t.Fatalf("MCP missing has_*_key booleans: %s", out)
	}
	e.callOK("set_antispam", map[string]any{"settings": map[string]any{"clear_virustotal_api_key": true}})
	saved, found, err := e.dir.GetAntispamSettings()
	mustNoErr(t, err, "GetAntispamSettings")
	if !found || saved.VirusTotalAPIKey != "" || saved.SpamhausDQSKey != "mcpDqsKey1" {
		t.Fatalf("MCP clear failed: found=%t saved=%+v", found, saved)
	}
	callMustFail(e.t, e.sess, "set_antispam", map[string]any{"settings": map[string]any{"unknown_field": 1}})
}
