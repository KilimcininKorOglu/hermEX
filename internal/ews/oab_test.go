package ews

import (
	"bytes"
	"crypto/sha1" // #nosec G401 -- verifying [MS-OXWOAB] SHA-1 checksum
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/oab"
)

type fakeEWSOABAccountStore struct {
	directory.StaticAccounts
	scopes map[string]oabScopeEntry
	store  *memOABStore
}

type oabScopeEntry struct {
	scopeType string
	scopeID   int64
}

type memOABStore struct {
	settings directory.OABSettings
	scopes   []directory.OABTenantScope
	tenants  map[string]directory.OABTenantState
	oals     map[string]map[string]directory.OABOALState
	records  map[string][]directory.OABRecord
}

func (m *memOABStore) GetOABSettings() (directory.OABSettings, bool, error) {
	return m.settings, true, nil
}

func (m *memOABStore) ListOABTenantScopes() ([]directory.OABTenantScope, error) {
	return m.scopes, nil
}

func (m *memOABStore) EnsureOABTenant(scopeType string, scopeID int64) (directory.OABTenantState, error) {
	key := scopeType + ":" + string(rune('0'+scopeID))
	if st, ok := m.tenants[key]; ok {
		return st, nil
	}
	guid := "22222222-3333-4444-8555-66666666666" + string(rune('0'+len(m.tenants)+1))
	st := directory.OABTenantState{ScopeType: scopeType, ScopeID: scopeID, OABGUID: guid}
	m.tenants[key] = st
	return st, nil
}

func (m *memOABStore) GetOABTenantByScope(scopeType string, scopeID int64) (directory.OABTenantState, bool, error) {
	st, ok := m.tenants[scopeType+":"+string(rune('0'+scopeID))]
	return st, ok, nil
}

func (m *memOABStore) ListOABTenants() ([]directory.OABTenantState, error) {
	out := make([]directory.OABTenantState, 0, len(m.tenants))
	for _, st := range m.tenants {
		out = append(out, st)
	}
	return out, nil
}

func (m *memOABStore) UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error {
	for k, st := range m.tenants {
		if st.OABGUID == oabGUID {
			st.LastBuiltAt = builtAt
			st.LastError = lastErr
			m.tenants[k] = st
		}
	}
	return nil
}

func (m *memOABStore) EnsureOABOAL(oabGUID, listKey string) (directory.OABOALState, error) {
	if m.oals[oabGUID] == nil {
		m.oals[oabGUID] = map[string]directory.OABOALState{}
	}
	if st, ok := m.oals[oabGUID][listKey]; ok {
		return st, nil
	}
	idx := len(m.oals[oabGUID]) + 1
	guid := "bbbbbbbb-cccc-4ddd-8eee-fffffffffff" + string(rune('0'+idx))
	st := directory.OABOALState{OABGUID: oabGUID, ListKey: listKey, OALGUID: guid}
	m.oals[oabGUID][listKey] = st
	return st, nil
}

func (m *memOABStore) SaveOABOAL(st directory.OABOALState) error {
	if m.oals[st.OABGUID] == nil {
		m.oals[st.OABGUID] = map[string]directory.OABOALState{}
	}
	m.oals[st.OABGUID][st.ListKey] = st
	return nil
}

func (m *memOABStore) ListOABRecordsForScope(scopeType string, scopeID int64) ([]directory.OABRecord, error) {
	return append([]directory.OABRecord(nil), m.records[scopeType+":"+string(rune('0'+scopeID))]...), nil
}

func (f *fakeEWSOABAccountStore) ResolveUserOABScope(user string) (string, int64, bool, error) {
	e, ok := f.scopes[strings.ToLower(strings.TrimSpace(user))]
	if !ok {
		return "", 0, false, nil
	}
	return e.scopeType, e.scopeID, true, nil
}

func newOABTestServer(t *testing.T, enabled bool) (*httptest.Server, *memOABStore) {
	t.Helper()
	store := &memOABStore{
		settings: directory.OABSettings{Enabled: enabled, RefreshMinutes: 60, DiffRetention: 5},
		scopes: []directory.OABTenantScope{
			{ScopeType: "domain", ScopeID: 1, Name: "hermex.test"},
			{ScopeType: "domain", ScopeID: 2, Name: "other.test"},
		},
		tenants: map[string]directory.OABTenantState{},
		oals:    map[string]map[string]directory.OABOALState{},
		records: map[string][]directory.OABRecord{
			"domain:1": {{Address: testUser, DisplayName: "Alice Kaya", DisplayType: 0, Props: map[uint32]string{}}},
			"domain:2": {{Address: "bob@other.test", DisplayName: "Bob Other", DisplayType: 0, Props: map[uint32]string{}}},
		},
	}
	accs := &fakeEWSOABAccountStore{
		StaticAccounts: directory.StaticAccounts{
			testUser:         {Password: testPass, MailboxPath: provisionedDir(t)},
			"bob@other.test": {Password: "bobpass", MailboxPath: provisionedDir(t)},
		},
		scopes: map[string]oabScopeEntry{
			testUser:         {scopeType: "domain", scopeID: 1},
			"bob@other.test": {scopeType: "domain", scopeID: 2},
		},
		store: store,
	}
	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.OAB = oab.New(t.TempDir(), store, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, store
}

func TestOABAutodiscoverAndHTTPServing(t *testing.T) {
	ts, store := newOABTestServer(t, true)

	// POX Autodiscover advertises <OABUrl> on EXPR.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/autodiscover/autodiscover.xml", strings.NewReader("<Autodiscover/>"))
	mustNoErr(t, "pox req", err)
	req.SetBasicAuth(testUser, testPass)
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, "pox do", err)
	defer closeBody(t, resp)
	wantEq(t, "pox status", resp.StatusCode, http.StatusOK)
	var pox struct {
		Response struct {
			Account struct {
				Protocol []struct {
					Type   string `xml:"Type"`
					OABURL string `xml:"OABUrl"`
				} `xml:"Protocol"`
			} `xml:"Account"`
		} `xml:"Response"`
	}
	mustNoErr(t, "pox decode", xml.NewDecoder(resp.Body).Decode(&pox))
	var advertised string
	for i := range pox.Response.Account.Protocol {
		if pox.Response.Account.Protocol[i].Type == "EXPR" {
			advertised = pox.Response.Account.Protocol[i].OABURL
		}
	}
	if !strings.HasPrefix(advertised, "https://mail.hermex.test/oab/") || !strings.HasSuffix(advertised, "/") {
		t.Fatalf("advertised OABUrl = %q, want https://mail.hermex.test/oab/<guid>/", advertised)
	}

	// SOAP Autodiscover advertises InternalOABUrl and ExternalOABUrl.
	soapResp, soapBody := adSoapPost(t, ts, userSettingsEnvelope(testUser, "InternalOABUrl", "ExternalOABUrl"), true)
	wantEq(t, "soap status", soapResp.StatusCode, http.StatusOK)
	var env adReplyEnvelope
	mustNoErr(t, "soap decode", xml.Unmarshal([]byte(soapBody), &env))
	wantEq(t, "InternalOABUrl", env.Body.Reply.settingValue("InternalOABUrl"), advertised)
	wantEq(t, "ExternalOABUrl", env.Body.Reply.settingValue("ExternalOABUrl"), advertised)

	// Extract tenant GUID from advertised URL.
	guid := strings.TrimSuffix(strings.TrimPrefix(advertised, "https://mail.hermex.test/oab/"), "/")

	// Unauthenticated request rejected with 401.
	unauthResp, err := http.Get(ts.URL + "/oab/" + guid + "/oab.xml")
	mustNoErr(t, "unauth get", err)
	closeBody(t, unauthResp)
	wantEq(t, "unauth status", unauthResp.StatusCode, http.StatusUnauthorized)

	// Fetch oab.xml authenticated -> lazy-builds and serves manifest.
	mReq, err := http.NewRequest(http.MethodGet, ts.URL+"/oab/"+guid+"/oab.xml", nil)
	mustNoErr(t, "manifest req", err)
	mReq.SetBasicAuth(testUser, testPass)
	mResp, err := http.DefaultClient.Do(mReq)
	mustNoErr(t, "manifest get", err)
	mBytes, err := io.ReadAll(mResp.Body)
	closeBody(t, mResp)
	mustNoErr(t, "manifest read", err)
	wantEq(t, "manifest status", mResp.StatusCode, http.StatusOK)
	etag := mResp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag on oab.xml response")
	}

	// Conditional If-None-Match returns 304.
	condReq, err := http.NewRequest(http.MethodGet, ts.URL+"/oab/"+guid+"/oab.xml", nil)
	mustNoErr(t, "cond req", err)
	condReq.SetBasicAuth(testUser, testPass)
	condReq.Header.Set("If-None-Match", etag)
	condResp, err := http.DefaultClient.Do(condReq)
	mustNoErr(t, "cond do", err)
	closeBody(t, condResp)
	wantEq(t, "304 Not Modified", condResp.StatusCode, http.StatusNotModified)

	// Fetch Full .lzx referenced by manifest and parse OABv4 payload.
	oals, err := oab.ParseManifest(mBytes)
	mustNoErr(t, "ParseManifest", err)
	if len(oals) != 6 {
		t.Fatalf("manifest OAL count = %d, want 6", len(oals))
	}
	fReq, err := http.NewRequest(http.MethodGet, ts.URL+"/oab/"+guid+"/"+oals[0].Full.File, nil)
	mustNoErr(t, "lzx req", err)
	fReq.SetBasicAuth(testUser, testPass)
	fResp, err := http.DefaultClient.Do(fReq)
	mustNoErr(t, "lzx do", err)
	fBytes, err := io.ReadAll(fResp.Body)
	closeBody(t, fResp)
	mustNoErr(t, "lzx read", err)
	wantEq(t, "lzx status", fResp.StatusCode, http.StatusOK)
	sum := sha1.Sum(fBytes) // #nosec G401 -- verifying [MS-OXWOAB] SHA-1
	wantEq(t, "lzx sha1", hex.EncodeToString(sum[:]), oals[0].Full.SHA)
	rawV4, err := oab.UnwrapLZX(fBytes)
	mustNoErr(t, "UnwrapLZX", err)
	parsedV4, err := oab.ParseFullDetails(rawV4)
	mustNoErr(t, "ParseFullDetails", err)
	if parsedV4.TotalRecs == 0 || !bytes.Contains(rawV4, []byte(testUser)) {
		t.Fatalf("OABv4 payload missing testUser")
	}

	// Cross-tenant isolation: Bob (domain:2) cannot fetch Alice's (domain:1) OAB -> 403.
	bobReq, err := http.NewRequest(http.MethodGet, ts.URL+"/oab/"+guid+"/oab.xml", nil)
	mustNoErr(t, "bob req", err)
	bobReq.SetBasicAuth("bob@other.test", "bobpass")
	bobResp, err := http.DefaultClient.Do(bobReq)
	mustNoErr(t, "bob do", err)
	closeBody(t, bobResp)
	wantEq(t, "cross-tenant status", bobResp.StatusCode, http.StatusForbidden)

	// Path traversal & snap rejection -> 404.
	for _, bad := range []string{"/oab/" + guid + "/.snap/x.raw", "/oab/" + guid + "/../oab.xml", "/oab/not-a-guid/oab.xml"} {
		bReq, err := http.NewRequest(http.MethodGet, ts.URL+bad, nil)
		mustNoErr(t, "bad req", err)
		bReq.SetBasicAuth(testUser, testPass)
		bResp, err := http.DefaultClient.Do(bReq)
		mustNoErr(t, "bad do", err)
		closeBody(t, bResp)
		wantEq(t, "bad path "+bad, bResp.StatusCode, http.StatusNotFound)
	}

	// Disabling OAB hides /oab/ with 404.
	store.settings.Enabled = false
	disReq, err := http.NewRequest(http.MethodGet, ts.URL+"/oab/"+guid+"/oab.xml", nil)
	mustNoErr(t, "disabled req", err)
	disReq.SetBasicAuth(testUser, testPass)
	disResp, err := http.DefaultClient.Do(disReq)
	mustNoErr(t, "disabled do", err)
	closeBody(t, disResp)
	wantEq(t, "disabled status", disResp.StatusCode, http.StatusNotFound)
}
