package directory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCommercialKeysEncryptedAtRestAndRedacted(t *testing.T) {
	d, db := freshDirectory(t)
	d.SetKeySecret([]byte("master-test-key-secret-0123456789"))

	const dqs = "dqsKeyAlpha123"
	const abuse = "abuse-api-secret-456"
	const vt = "vt-api-secret-789"
	want := AntispamSettings{
		Threshold:              10,
		SpamhausDQSKey:         dqs,
		AbuseIPDBAPIKey:        abuse,
		AbuseIPDBHit:           5,
		AbuseIPDBMinScore:      80,
		VirusTotalAPIKey:       vt,
		VirusTotalHit:          6,
		VirusTotalMinMalicious: 3,
	}
	mustNoErr(t, "save antispam keys", d.SetAntispamSettings(want))

	assertRawAntispamKeysWrapped(t, d, dqs, abuse, vt)
	got, found, err := d.GetAntispamSettings()
	mustNoErr(t, "reload antispam keys", err)
	wantEq(t, "found", found, true)
	wantEq(t, "dqs decrypted", got.SpamhausDQSKey, dqs)
	wantEq(t, "abuse decrypted", got.AbuseIPDBAPIKey, abuse)
	wantEq(t, "vt decrypted", got.VirusTotalAPIKey, vt)
	assertJSONHidesSecrets(t, got, dqs, abuse, vt)

	pid, err := d.CreateDNSBLProvider(DNSBLProvider{
		Zone:     "zen.dq.spamhaus.net",
		Name:     "Spamhaus DQS",
		Enabled:  true,
		Weight:   100,
		QueryKey: dqs,
	})
	mustNoErr(t, "create dnsbl provider with key", err)
	var rawProvKey string
	mustNoErr(t, "read raw query_key", db.QueryRow(`SELECT query_key FROM dnsbl_providers WHERE id = ?`, pid).Scan(&rawProvKey))
	if !strings.HasPrefix(rawProvKey, wrapPrefix) || strings.Contains(rawProvKey, dqs) {
		t.Fatalf("dnsbl query_key stored unencrypted: %q", rawProvKey)
	}
	prov, ok, err := d.GetDNSBLProvider(pid)
	mustNoErr(t, "get dnsbl provider", err)
	wantEq(t, "provider found", ok, true)
	wantEq(t, "provider key decrypted", prov.QueryKey, dqs)
	assertJSONHidesSecrets(t, prov, dqs)

	// Wrong key_secret must fail closed rather than returning ciphertext as plaintext.
	d.SetKeySecret([]byte("wrong-master-secret-9876543210"))
	if _, _, err := d.GetAntispamSettings(); err == nil {
		t.Fatal("expected GetAntispamSettings to fail with wrong key_secret")
	}
	if _, _, err := d.GetDNSBLProvider(pid); err == nil {
		t.Fatal("expected GetDNSBLProvider to fail with wrong key_secret")
	}
}

func assertRawAntispamKeysWrapped(t *testing.T, d *SQLDirectory, dqs, abuse, vt string) {
	t.Helper()
	var rDQS, rAbuse, rVT string
	err := d.db.QueryRow(`SELECT spamhaus_dqs_key, abuseipdb_api_key, virustotal_api_key FROM antispam_settings WHERE id = 1`).
		Scan(&rDQS, &rAbuse, &rVT)
	mustNoErr(t, "read raw encrypted columns", err)
	for _, pair := range []struct {
		name, raw, plain string
	}{
		{"dqs", rDQS, dqs},
		{"abuseipdb", rAbuse, abuse},
		{"virustotal", rVT, vt},
	} {
		if !strings.HasPrefix(pair.raw, wrapPrefix) || strings.Contains(pair.raw, pair.plain) {
			t.Fatalf("%s column not wrapped with %s: %q", pair.name, wrapPrefix, pair.raw)
		}
	}
}

func assertJSONHidesSecrets(t *testing.T, v any, secrets ...string) {
	t.Helper()
	b, err := json.Marshal(v)
	mustNoErr(t, "marshal json", err)
	text := string(b)
	for _, sec := range secrets {
		if strings.Contains(text, sec) {
			t.Fatalf("JSON output leaked secret %q: %s", sec, text)
		}
	}
}

func TestCommercialKeysValidationRejectsHostileValues(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected db")
	}
	cases := []AntispamSettings{
		{Threshold: 8, SpamhausDQSKey: "bad.label"},
		{Threshold: 8, SpamhausDQSKey: "bad\nkey"},
		{Threshold: 8, AbuseIPDBAPIKey: "bad key with space"},
		{Threshold: 8, AbuseIPDBMinScore: 101},
		{Threshold: 8, VirusTotalMinMalicious: 71},
		{Threshold: 8, AbuseIPDBHit: -1},
		{Threshold: 8, VirusTotalHit: -1},
	}
	for _, tc := range cases {
		if err := d.SetAntispamSettings(tc); err == nil {
			t.Fatalf("expected invalid antispam settings %+v to fail", tc)
		}
	}
	if _, err := d.CreateDNSBLProvider(DNSBLProvider{
		Zone: "zen.dq.spamhaus.net", Name: "BadKey", QueryKey: "evil.domain.injection",
	}); err == nil {
		t.Fatal("expected dot-bearing DNSBL query_key to fail validation")
	}
}
