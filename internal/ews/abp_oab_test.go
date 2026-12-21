package ews

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/oab"
)

func TestAutodiscoverReturnsSegmentedABPOABURL(t *testing.T) {
	ts, store := newOABTestServer(t, true)
	defer ts.Close()

	store.scopes = append(store.scopes, directory.OABTenantScope{ScopeType: directory.RuleScopeABP, ScopeID: 9, Name: "VIP ABP"})
	store.records["abp:9"] = []directory.OABRecord{
		{Address: testUser, DisplayName: "Alice VIP", DisplayType: 0, Props: map[uint32]string{}},
	}
	domSt, err := store.EnsureOABTenant("domain", 1)
	if err != nil {
		t.Fatal(err)
	}
	abpSt, err := store.EnsureOABTenant(directory.RuleScopeABP, 9)
	if err != nil {
		t.Fatal(err)
	}
	if domSt.OABGUID == abpSt.OABGUID {
		t.Fatalf("ABP OAB GUID collided with domain OAB GUID: %s", domSt.OABGUID)
	}

	accs := &fakeEWSOABAccountStore{
		StaticAccounts: directory.StaticAccounts{
			testUser: {Password: testPass, MailboxPath: provisionedDir(t)},
		},
		scopes: map[string]oabScopeEntry{
			testUser: {scopeType: directory.RuleScopeABP, scopeID: 9},
		},
		store: store,
	}
	srv := NewServer(accs, accs, "mail.hermex.test")
	srv.OAB = oab.New(t.TempDir(), store, nil)
	abpTS := httptest.NewServer(srv.Handler())
	defer abpTS.Close()

	body := `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>` + testUser + `</EMailAddress><AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema></Request></Autodiscover>`
	req, err := http.NewRequest(http.MethodPost, abpTS.URL+"/autodiscover/autodiscover.xml", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(testUser, testPass)
	req.Header.Set("Content-Type", "text/xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close body: %v", err)
		}
	}()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	xmlOut := buf.String()
	if !strings.Contains(xmlOut, "/oab/"+abpSt.OABGUID+"/") {
		t.Fatalf("Autodiscover missing ABP OAB GUID %s: %s", abpSt.OABGUID, xmlOut)
	}
	if strings.Contains(xmlOut, "/oab/"+domSt.OABGUID+"/") {
		t.Fatalf("Autodiscover leaked domain OAB GUID %s: %s", domSt.OABGUID, xmlOut)
	}
}
