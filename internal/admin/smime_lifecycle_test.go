package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func (f *fakeDir) nextSMIMEID() int64 {
	f.smimeNextID++
	return f.smimeNextID
}

func (f *fakeDir) CreateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, error) {
	p = directory.NormalizeSMIMEIssuerProfile(p)
	if err := directory.ValidateSMIMEIssuerProfile(p); err != nil {
		return directory.SMIMEIssuerProfile{}, err
	}
	if f.smimeIssuers == nil {
		f.smimeIssuers = map[int64]directory.SMIMEIssuerProfile{}
	}
	p.ID = f.nextSMIMEID()
	f.smimeIssuers[p.ID] = p
	return p, nil
}

func (f *fakeDir) UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error) {
	p = directory.NormalizeSMIMEIssuerProfile(p)
	if err := directory.ValidateSMIMEIssuerProfile(p); err != nil {
		return directory.SMIMEIssuerProfile{}, false, err
	}
	cur, ok := f.smimeIssuers[p.ID]
	if !ok {
		return directory.SMIMEIssuerProfile{}, false, nil
	}
	if p.ESTPassword == "" {
		p.ESTPassword = cur.ESTPassword
	}
	if p.SCEPChallengePassword == "" {
		p.SCEPChallengePassword = cur.SCEPChallengePassword
	}
	f.smimeIssuers[p.ID] = p
	return p, true, nil
}

func (f *fakeDir) GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error) {
	p, ok := f.smimeIssuers[id]
	return p, ok, nil
}

func (f *fakeDir) ListSMIMEIssuerProfiles(domainID int64) ([]directory.SMIMEIssuerProfile, error) {
	var out []directory.SMIMEIssuerProfile
	for _, p := range f.smimeIssuers {
		if domainID == 0 || p.DomainID == 0 || p.DomainID == domainID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeDir) ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error) {
	for _, p := range f.smimeIssuers {
		if p.Enabled && (p.DomainID == domainID || p.DomainID == 0) {
			return p, true, nil
		}
	}
	return directory.SMIMEIssuerProfile{}, false, nil
}

func (f *fakeDir) DeleteSMIMEIssuerProfile(id int64) (bool, error) {
	if _, ok := f.smimeIssuers[id]; !ok {
		return false, nil
	}
	delete(f.smimeIssuers, id)
	return true, nil
}

func (f *fakeDir) UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error) {
	if f.smimeCerts == nil {
		f.smimeCerts = map[string]directory.SMIMEUserCert{}
	}
	c.Username = strings.ToLower(strings.TrimSpace(c.Username))
	if c.ID == 0 {
		c.ID = f.nextSMIMEID()
	}
	f.smimeCerts[c.Username] = c
	return c, nil
}

func (f *fakeDir) GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error) {
	c, ok := f.smimeCerts[strings.ToLower(strings.TrimSpace(username))]
	return c, ok, nil
}

func (f *fakeDir) ListSMIMEUserCerts(domainID int64, status string, limit int) ([]directory.SMIMEUserCert, error) {
	var out []directory.SMIMEUserCert
	for _, c := range f.smimeCerts {
		if (domainID == 0 || c.DomainID == domainID) && (status == "" || c.Status == status) {
			out = append(out, c)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeDir) FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error) {
	c, ok := f.smimeCerts[strings.ToLower(username)]
	if ok && c.Status == directory.SMIMECertPendingACME && c.PendingChallengeFrom == strings.ToLower(challengeFrom) {
		return c, true, nil
	}
	return directory.SMIMEUserCert{}, false, nil
}

func (f *fakeDir) ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error) {
	return nil, nil
}

func (f *fakeDir) CreateGatewayEncryptionRule(r directory.GatewayEncryptionRule) (directory.GatewayEncryptionRule, error) {
	r = directory.NormalizeGatewayEncryptionRule(r)
	if err := directory.ValidateGatewayEncryptionRule(r); err != nil {
		return directory.GatewayEncryptionRule{}, err
	}
	if f.gatewayRules == nil {
		f.gatewayRules = map[int64]directory.GatewayEncryptionRule{}
	}
	r.ID = f.nextSMIMEID()
	f.gatewayRules[r.ID] = r
	return r, nil
}

func (f *fakeDir) UpdateGatewayEncryptionRule(r directory.GatewayEncryptionRule) (directory.GatewayEncryptionRule, bool, error) {
	r = directory.NormalizeGatewayEncryptionRule(r)
	if err := directory.ValidateGatewayEncryptionRule(r); err != nil {
		return directory.GatewayEncryptionRule{}, false, err
	}
	if _, ok := f.gatewayRules[r.ID]; !ok {
		return directory.GatewayEncryptionRule{}, false, nil
	}
	f.gatewayRules[r.ID] = r
	return r, true, nil
}

func (f *fakeDir) GetGatewayEncryptionRule(id int64) (directory.GatewayEncryptionRule, bool, error) {
	r, ok := f.gatewayRules[id]
	return r, ok, nil
}

func (f *fakeDir) ListGatewayEncryptionRules(domainID int64) ([]directory.GatewayEncryptionRule, error) {
	var out []directory.GatewayEncryptionRule
	for _, r := range f.gatewayRules {
		if domainID == 0 || r.DomainID == 0 || r.DomainID == domainID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (directory.GatewayEncryptionRule, bool, error) {
	rcpt := strings.ToLower(recipient)
	parts := strings.SplitN(rcpt, "@", 2)
	for _, r := range f.gatewayRules {
		if r.Enabled && (r.DomainID == 0 || r.DomainID == senderDomainID) {
			if r.PartnerEmail == rcpt || (r.PartnerEmail == "" && len(parts) == 2 && r.PartnerDomain == parts[1]) {
				return r, true, nil
			}
		}
	}
	return directory.GatewayEncryptionRule{}, false, nil
}

func (f *fakeDir) DeleteGatewayEncryptionRule(id int64) (bool, error) {
	if _, ok := f.gatewayRules[id]; !ok {
		return false, nil
	}
	delete(f.gatewayRules, id)
	return true, nil
}

func (f *fakeDir) UpsertGatewayPartnerKey(k directory.GatewayPartnerKey) (directory.GatewayPartnerKey, error) {
	if err := directory.ValidateGatewayPartnerKey(k); err != nil {
		return directory.GatewayPartnerKey{}, err
	}
	if f.gatewayPartnerKeys == nil {
		f.gatewayPartnerKeys = map[int64]directory.GatewayPartnerKey{}
	}
	k.ID = f.nextSMIMEID()
	f.gatewayPartnerKeys[k.ID] = k
	return k, nil
}

func (f *fakeDir) GetGatewayPartnerKey(id int64) (directory.GatewayPartnerKey, bool, error) {
	k, ok := f.gatewayPartnerKeys[id]
	return k, ok, nil
}

func (f *fakeDir) ListGatewayPartnerKeys(domainID int64, kind string) ([]directory.GatewayPartnerKey, error) {
	var out []directory.GatewayPartnerKey
	for _, k := range f.gatewayPartnerKeys {
		if (domainID == 0 || k.DomainID == 0 || k.DomainID == domainID) && (kind == "" || k.Kind == kind) {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeDir) ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) ([]directory.GatewayPartnerKey, error) {
	return f.ListGatewayPartnerKeys(senderDomainID, kind)
}

func (f *fakeDir) DeleteGatewayPartnerKey(id int64) (bool, error) {
	if _, ok := f.gatewayPartnerKeys[id]; !ok {
		return false, nil
	}
	delete(f.gatewayPartnerKeys, id)
	return true, nil
}

func (f *fakeDir) RecordGatewayEncryptionEvent(ev directory.GatewayEncryptionEvent) error {
	f.gatewayEvents = append(f.gatewayEvents, ev)
	return nil
}

func (f *fakeDir) ListGatewayEncryptionEvents(domainID int64, limit int) ([]directory.GatewayEncryptionEvent, error) {
	var out []directory.GatewayEncryptionEvent
	for _, ev := range f.gatewayEvents {
		if domainID == 0 || ev.DomainID == domainID {
			out = append(out, ev)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func newSMIMETestEnv(t *testing.T, perms []directory.Permission) (*fakeDir, *httptest.Server, string, string) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    1,
		perms:  perms,
		domains: []directory.DomainInfo{
			{ID: 1, Name: "alpha.test"},
			{ID: 2, Name: "beta.test"},
		},
		domainDetail: directory.DomainDetail{ID: 1, Name: "alpha.test"},
	}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret-0123456789abcdef"))
	srv.SetSMIMEWebmailSecret([]byte("0123456789abcdef0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sess, csrf := loginCookies(t, ts)
	return d, ts, sess, csrf
}

func TestSMIMEGatewayAdminAPIAndRedaction(t *testing.T) {
	_, domTS, domSess, domCSRF := newSMIMETestEnv(t, []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}})
	wantBody(t, declHTTP(t, domTS, http.MethodPost, "/admin/smime/issuers", domSess, domCSRF, map[string]any{
		"domain_id": 0, "name": "Global", "protocol": "est", "enabled": true, "endpoint_url": "https://est.example.com",
	}), http.StatusForbidden, "domain admin cannot create global issuer")
	wantBody(t, declHTTP(t, domTS, http.MethodPost, "/admin/gateway-encryption/rules", domSess, domCSRF, map[string]any{
		"domain_id": 2, "name": "Cross", "partner_domain": "partner.org", "enabled": true,
	}), http.StatusForbidden, "domain admin cannot create cross-domain rule")

	_, sysTS, sysSess, sysCSRF := newSMIMETestEnv(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	savedBody := wantBody(t, declHTTP(t, sysTS, http.MethodPost, "/admin/smime/issuers", sysSess, sysCSRF, map[string]any{
		"domain_id": 0, "name": "Corp EST", "protocol": "est", "enabled": true,
		"endpoint_url": "https://est.example.com/.well-known/est", "est_auth_mode": "basic",
		"est_username": "svc", "est_password": "top-secret-password",
	}), http.StatusOK, "create EST issuer")
	if strings.Contains(savedBody, "top-secret-password") {
		t.Fatalf("issuer response leaked password: %s", savedBody)
	}
	var created struct {
		Issuer directory.SMIMEIssuerProfile `json:"issuer"`
	}
	if err := json.Unmarshal([]byte(savedBody), &created); err != nil || !created.Issuer.HasESTPassword {
		t.Fatalf("expected has_est_password=true, got %+v err=%v", created.Issuer, err)
	}

	uiBody := wantBody(t, declHTTP(t, sysTS, http.MethodGet, "/admin/ui/smime-gateway", sysSess, sysCSRF, nil), http.StatusOK, "render S/MIME gateway UI")
	if !strings.Contains(uiBody, "Corp EST") || !strings.Contains(uiBody, "smime-gateway-panel") {
		t.Fatalf("UI render missing issuer content")
	}
}
