package dkimrotate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
)

type memPublisher struct {
	mu      sync.Mutex
	records map[string]string
	deleted []string
	revoked []string
}

func newMemPublisher() *memPublisher {
	return &memPublisher{records: map[string]string{}}
}

func (m *memPublisher) PublishTXT(_ context.Context, _ directory.ACMEDNSProvider, domain, selector, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[selector+"._domainkey."+domain] = value
	return nil
}

func (m *memPublisher) DeleteTXT(_ context.Context, _ directory.ACMEDNSProvider, domain, selector, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fqdn := selector + "._domainkey." + domain
	delete(m.records, fqdn)
	m.deleted = append(m.deleted, fqdn)
	return nil
}

func (m *memPublisher) RevokeTXT(_ context.Context, _ directory.ACMEDNSProvider, domain, selector, keyType, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fqdn := selector + "._domainkey." + domain
	m.records[fqdn] = "v=DKIM1; k=" + keyType + "; p="
	m.revoked = append(m.revoked, fqdn)
	return nil
}

func (m *memPublisher) lookupTXT(_ context.Context, name string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.records[name]; ok {
		return []string{v}, nil
	}
	return nil, errors.New("nxdomain")
}

type fakeRotateStore struct {
	mu        sync.Mutex
	domains   []directory.DomainInfo
	keys      map[string][]directory.DKIMKeyInfo
	privs     map[string]string
	policies  map[string]directory.EffectiveDKIMRotationPolicy
	providers map[int64]directory.ACMEDNSProvider
}

func newFakeRotateStore(domain string) *fakeRotateStore {
	return &fakeRotateStore{
		domains:   []directory.DomainInfo{{ID: 1, Name: domain, Status: 0}},
		keys:      map[string][]directory.DKIMKeyInfo{},
		privs:     map[string]string{},
		policies:  map[string]directory.EffectiveDKIMRotationPolicy{},
		providers: map[int64]directory.ACMEDNSProvider{},
	}
}

func (f *fakeRotateStore) ListDomains() ([]directory.DomainInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]directory.DomainInfo(nil), f.domains...), nil
}

func (f *fakeRotateStore) ListDKIMKeys(domain string) ([]directory.DKIMKeyInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]directory.DKIMKeyInfo(nil), f.keys[domain]...), nil
}

func (f *fakeRotateStore) EffectiveDKIMRotationPolicy(domain string) (directory.EffectiveDKIMRotationPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policies[domain], nil
}

func (f *fakeRotateStore) StageDKIMKey(domain, selector, keyType string, privPEM []byte, publicTXT string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys[domain] {
		if k.Selector == selector {
			return errors.New("duplicate selector")
		}
	}
	f.privs[domain+"|"+selector] = string(privPEM)
	f.keys[domain] = append(f.keys[domain], directory.DKIMKeyInfo{
		Selector: selector, PublicTXT: publicTXT, Status: directory.DKIMStatusPendingDNS, KeyType: keyType,
	})
	return nil
}

func (f *fakeRotateStore) MarkDKIMKeyDNSPublished(domain, selector string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.keys[domain] {
		if f.keys[domain][i].Selector == selector {
			f.keys[domain][i].DNSPublished = true
		}
	}
	return nil
}

func (f *fakeRotateStore) MarkDKIMKeyDNSVerified(domain, selector string, verifiedAtMs int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.keys[domain] {
		if f.keys[domain][i].Selector == selector {
			f.keys[domain][i].DNSVerifiedAt = verifiedAtMs
		}
	}
	return nil
}

func (f *fakeRotateStore) PromoteDKIMKey(domain, selector string, graceDays int, nowMs int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	dual := f.policies[domain].KeyType == directory.DKIMKeyTypeDual
	targetType := fakeRotateKeyTypeOf(f.keys[domain], selector)
	retireAt := nowMs + int64(graceDays)*86400*1000
	for i := range f.keys[domain] {
		k := &f.keys[domain][i]
		if k.Selector == selector {
			k.Active, k.Enabled, k.Status, k.ActivatedAt = true, true, directory.DKIMStatusActive, nowMs
		} else if (!dual || normalizeKeyType(k.KeyType) == targetType) && (k.Active || k.Status == directory.DKIMStatusActive) {
			k.Active, k.Enabled, k.Status, k.RetireAfter = false, false, directory.DKIMStatusRetiring, retireAt
			delete(f.privs, domain+"|"+k.Selector)
		}
	}
	return nil
}

func fakeRotateKeyTypeOf(keys []directory.DKIMKeyInfo, selector string) string {
	for i := range keys {
		if keys[i].Selector == selector {
			return normalizeKeyType(keys[i].KeyType)
		}
	}
	return "rsa"
}

func (f *fakeRotateStore) RetireDKIMKey(domain, selector string, nowMs int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.keys[domain] {
		if f.keys[domain][i].Selector == selector {
			f.keys[domain][i].Active = false
			f.keys[domain][i].Enabled = false
			f.keys[domain][i].Status = directory.DKIMStatusRetired
			f.keys[domain][i].RetiredAt = nowMs
			delete(f.privs, domain+"|"+selector)
		}
	}
	return nil
}

func (f *fakeRotateStore) UpdateDKIMRotationState(domain string, lastRotatedAtMs, lastCheckedAtMs int64, lastError string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.policies[domain]
	if lastRotatedAtMs > 0 {
		p.LastRotatedAt = lastRotatedAtMs
	}
	p.LastCheckedAt = lastCheckedAtMs
	p.LastError = lastError
	f.policies[domain] = p
	return nil
}

func (f *fakeRotateStore) GetACMEDNSProvider(id int64) (directory.ACMEDNSProvider, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.providers[id]
	return p, ok, nil
}

func (f *fakeRotateStore) ResolveACMEDNSProviderForName(string) (directory.ACMEDNSProvider, bool, error) {
	return directory.ACMEDNSProvider{}, false, nil
}

func testGenerateKey(_ string) ([]byte, string, error) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, "", err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return pemBytes, "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
}

func TestNextSelectorNeverReusesRetiredAndVerifyTXT(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	existing := []directory.DKIMKeyInfo{
		{Selector: "hermex-202612", Status: directory.DKIMStatusRetired},
		{Selector: "hermex-202612-2", Status: directory.DKIMStatusActive},
	}
	got := NextSelector("hermex", existing, now)
	if got != "hermex-202612-3" {
		t.Fatalf("NextSelector = %q, want hermex-202612-3", got)
	}
	wantTXT := "v=DKIM1; k=rsa; p=ABC123=="
	if !VerifyPublishedDKIMTXT([]string{"v=DKIM1; k=rsa; p=ABC 123=="}, wantTXT) {
		t.Fatal("VerifyPublishedDKIMTXT should ignore whitespace")
	}
	if VerifyPublishedDKIMTXT([]string{"v=DKIM1; k=rsa; p="}, wantTXT) {
		t.Fatal("VerifyPublishedDKIMTXT must reject revoked empty p=")
	}
}

func setupHybridAutoPublishFixture(now time.Time) (*fakeRotateStore, *memPublisher, *Engine, *time.Time) {
	store := newFakeRotateStore("example.com")
	oldActivated := now.Add(-100 * 24 * time.Hour).UnixMilli()
	store.keys["example.com"] = []directory.DKIMKeyInfo{{
		Selector: "hermex", PublicTXT: "v=DKIM1; k=rsa; p=OLDKEY", Enabled: true, Active: true,
		Status: directory.DKIMStatusActive, KeyType: "rsa", DNSPublished: true, ActivatedAt: oldActivated,
	}}
	store.privs["example.com|hermex"] = "OLDPRIV"
	provID := int64(7)
	store.providers[provID] = directory.ACMEDNSProvider{ID: provID, Name: "cf", Provider: directory.ACMEDNSProviderCloudflare, Enabled: true}
	store.policies["example.com"] = directory.EffectiveDKIMRotationPolicy{
		Domain: "example.com", Enabled: true, IntervalDays: 90, GracePeriodDays: 14,
		KeyType: "rsa", SelectorPrefix: "hermex", AutoPublishDNS: true, RevokeMode: directory.DKIMRevokeEmptyP,
		DNSProviderID: &provID,
	}
	pub := newMemPublisher()
	curTime := now
	eng := &Engine{Dir: store, LookupTXT: pub.lookupTXT, Publisher: pub, GenerateKey: testGenerateKey, Now: func() time.Time { return curTime }}
	return store, pub, eng, &curTime
}

func mustReconcileOK(t *testing.T, eng *Engine, domain string) ReconcileOutcome {
	t.Helper()
	out, err := eng.ReconcileDomain(context.Background(), domain, false)
	if err != nil {
		t.Fatalf("ReconcileDomain(%q): %v", domain, err)
	}
	return out
}

func TestHybridAutoPublishRotationAndEmptyPRevocation(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store, pub, eng, curTime := setupHybridAutoPublishFixture(now)

	out1 := mustReconcileOK(t, eng, "example.com")
	if out1.StagedSelector != "hermex-202612" || !out1.AutoPublished {
		t.Fatalf("unexpected pass1 outcome: %+v", out1)
	}

	out2 := mustReconcileOK(t, eng, "example.com")
	if out2.PromotedSelect != "hermex-202612" {
		t.Fatalf("pass2 promote failed: %+v", out2)
	}
	if _, exists := store.privs["example.com|hermex"]; exists {
		t.Fatal("superseded private key must be deleted immediately on promote")
	}

	*curTime = now.Add(15 * 24 * time.Hour)
	out3 := mustReconcileOK(t, eng, "example.com")
	if len(out3.RetiredSelects) != 1 || out3.RetiredSelects[0] != "hermex" {
		t.Fatalf("pass3 retire failed: %+v", out3)
	}
	if !strings.HasSuffix(pub.records["hermex._domainkey.example.com"], "; p=") {
		t.Fatalf("expected empty p= revocation record, got %q", pub.records["hermex._domainkey.example.com"])
	}
}

func TestManualFallbackWaitsForOperatorDNSPublication(t *testing.T) {
	store := newFakeRotateStore("manual.test")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store.keys["manual.test"] = []directory.DKIMKeyInfo{{
		Selector: "hermex", PublicTXT: "v=DKIM1; k=rsa; p=OLD", Enabled: true, Active: true,
		Status: directory.DKIMStatusActive, KeyType: "rsa", ActivatedAt: now.Add(-100 * 24 * time.Hour).UnixMilli(),
	}}
	store.policies["manual.test"] = directory.EffectiveDKIMRotationPolicy{
		Domain: "manual.test", Enabled: true, IntervalDays: 90, GracePeriodDays: 7,
		KeyType: "rsa", SelectorPrefix: "hermex", AutoPublishDNS: false, RevokeMode: directory.DKIMRevokeDelete,
	}
	pub := newMemPublisher()
	eng := &Engine{Dir: store, LookupTXT: pub.lookupTXT, Publisher: pub, GenerateKey: testGenerateKey, Now: func() time.Time { return now }}

	out1, err := eng.ReconcileDomain(context.Background(), "manual.test", false)
	if err != nil || out1.StagedSelector != "hermex-202612" || out1.AutoPublished {
		t.Fatalf("manual stage mismatch: %+v, err=%v", out1, err)
	}
	// Pass 2 without DNS record: must NOT promote!
	out2, err := eng.ReconcileDomain(context.Background(), "manual.test", false)
	if err != nil || out2.PromotedSelect != "" || out2.AwaitingDNS != "hermex-202612" {
		t.Fatalf("must wait for DNS propagation, got %+v, err=%v", out2, err)
	}

	// Operator publishes DNS TXT manually.
	keys, err := store.ListDKIMKeys("manual.test")
	if err != nil {
		t.Fatal(err)
	}
	pub.records["hermex-202612._domainkey.manual.test"] = keys[1].PublicTXT

	out3, err := eng.ReconcileDomain(context.Background(), "manual.test", false)
	if err != nil || out3.PromotedSelect != "hermex-202612" {
		t.Fatalf("should promote once operator published DNS, got %+v, err=%v", out3, err)
	}
}

func TestLibDNSPublisherRejectsAcmeDNS(t *testing.T) {
	pub := NewLibDNSPublisher()
	err := pub.PublishTXT(context.Background(), directory.ACMEDNSProvider{
		Name: "acme", Provider: directory.ACMEDNSProviderAcmeDNS, Enabled: true,
	}, "example.com", "hermex", "v=DKIM1; p=ABC")
	if err == nil || !strings.Contains(err.Error(), "acmedns") {
		t.Fatalf("expected acmedns rejection error, got %v", err)
	}
}

func TestDualRotationStagesVerifiesAndPromotesBothAlgorithms(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	store := newFakeRotateStore("dual.test")
	provID := int64(9)
	store.providers[provID] = directory.ACMEDNSProvider{ID: provID, Name: "cf", Provider: directory.ACMEDNSProviderCloudflare, Enabled: true}
	store.policies["dual.test"] = directory.EffectiveDKIMRotationPolicy{
		Domain: "dual.test", SigningMode: directory.DKIMSigningModeDual, Enabled: true,
		IntervalDays: 90, GracePeriodDays: 14, KeyType: directory.DKIMKeyTypeDual,
		SelectorPrefix: "mail", AutoPublishDNS: true, RevokeMode: directory.DKIMRevokeDelete,
		DNSProviderID: &provID,
	}
	pub := newMemPublisher()
	eng := &Engine{Dir: store, LookupTXT: pub.lookupTXT, Publisher: pub, GenerateKey: testGenerateKey, Now: func() time.Time { return now }}

	out1 := mustReconcileOK(t, eng, "dual.test")
	if len(out1.StagedSelectors) != 2 || out1.StagedSelectors[0] != "mail-rsa-202612" || out1.StagedSelectors[1] != "mail-ed25519-202612" {
		t.Fatalf("dual stage selectors = %+v, want [mail-rsa-202612 mail-ed25519-202612]", out1.StagedSelectors)
	}
	out2 := mustReconcileOK(t, eng, "dual.test")
	if len(out2.PromotedSelects) != 2 {
		t.Fatalf("dual promote count = %d (%+v), want 2", len(out2.PromotedSelects), out2.PromotedSelects)
	}
	keys, err := store.ListDKIMKeys("dual.test")
	if err != nil || len(keys) != 2 || !keys[0].Active || !keys[1].Active {
		t.Fatalf("expected both RSA and Ed25519 keys active concurrently, got %+v (err=%v)", keys, err)
	}
}
