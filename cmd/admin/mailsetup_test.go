package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"hermex/internal/directory"
)

// fakeSetupDir records what the provisioning commands write.
type fakeSetupDir struct {
	domains   map[string]bool
	dkim      map[string]directory.DKIMKeyInfo
	keyWrites int
	lastKey   []byte
	av        map[string]bool
	tls       *directory.TLSSettings
	sts       *directory.MTASTSSettings
	egress    map[string][]directory.EgressIP
}

func newFakeSetupDir(domains ...string) *fakeSetupDir {
	f := &fakeSetupDir{domains: map[string]bool{}, dkim: map[string]directory.DKIMKeyInfo{}, av: map[string]bool{}}
	for idx := range domains {
		d := domains[idx]
		f.domains[d] = true
	}
	return f
}

func (f *fakeSetupDir) DomainID(d string) (int64, bool, error) { return 1, f.domains[d], nil }
func (f *fakeSetupDir) GetDKIMKeyInfo(d string) (directory.DKIMKeyInfo, bool, error) {
	info, ok := f.dkim[d]
	return info, ok, nil
}
func (f *fakeSetupDir) SetDKIMKey(d, sel string, key []byte, txt string) error {
	f.keyWrites++
	f.lastKey = key
	f.dkim[d] = directory.DKIMKeyInfo{Selector: sel, PublicTXT: txt}
	return nil
}
func (f *fakeSetupDir) SetDKIMEnabled(d string, on bool) error {
	info := f.dkim[d]
	info.Enabled = on
	f.dkim[d] = info
	return nil
}
func (f *fakeSetupDir) SetActiveDKIMKey(d, sel string) error {
	info := f.dkim[d]
	info.Selector = sel
	info.Enabled = true
	info.Active = true
	f.dkim[d] = info
	return nil
}
func (f *fakeSetupDir) SetDomainAVScan(d string, in, out bool) error {
	if out {
		f.av[d] = in
	}
	f.av[d] = in
	return nil
}
func (f *fakeSetupDir) GetMTASTSSettings() (directory.MTASTSSettings, bool, error) {
	if f.sts != nil {
		return *f.sts, true, nil
	}
	return directory.MTASTSSettings{Mode: "testing", MaxAge: directory.MTASTSDefaultMaxAge}, false, nil
}
func (f *fakeSetupDir) SetMTASTSSettings(s directory.MTASTSSettings) error { f.sts = &s; return nil }

// TestSetMTASTSRefusesWhatThePanelRefuses covers RFC 8461's modes and max-age
// range and the panel's rule that enforce, which makes senders refuse delivery
// when TLS fails, is never set without its explicit confirmation.
func TestSetMTASTSRefusesWhatThePanelRefuses(t *testing.T) {
	d := newFakeSetupDir()
	badCases := []struct{ mode, age string }{
		{"strict", ""}, {"", ""}, {"testing", "0"}, {"testing", "31557601"}, {"testing", "1d"}, {"enforce", ""},
	}
	for idx := range badCases {
		bad := badCases[idx]
		if err := setMTASTS(d, bad.mode, bad.age, false); err == nil {
			t.Errorf("mode %q max age %q accepted", bad.mode, bad.age)
		}
	}
	if d.sts != nil {
		t.Fatalf("a refused call stored %+v", *d.sts)
	}
}

// TestSetMTASTSStoresTheModeAndOffKeepsIt: testing takes the default max age,
// and off stops publishing without losing the mode and max age set before.
func TestSetMTASTSStoresTheModeAndOffKeepsIt(t *testing.T) {
	d := newFakeSetupDir()
	if err := setMTASTS(d, "testing", "", false); err != nil {
		t.Fatal(err)
	}
	if !d.sts.Enabled || d.sts.Mode != "testing" || d.sts.MaxAge != directory.MTASTSDefaultMaxAge {
		t.Errorf("testing stored %+v, want enabled testing with the default max age", *d.sts)
	}
	if err := setMTASTS(d, "enforce", "604800", true); err != nil {
		t.Fatal(err)
	}
	if err := setMTASTS(d, "off", "", false); err != nil {
		t.Fatal(err)
	}
	if d.sts.Enabled || d.sts.Mode != "enforce" || d.sts.MaxAge != 604800 {
		t.Errorf("off stored %+v, want publishing off with the mode and max age kept", *d.sts)
	}
}
func (f *fakeSetupDir) SetTLSSettings(s directory.TLSSettings) error { f.tls = &s; return nil }

func (f *fakeSetupDir) ListDomains() ([]directory.DomainInfo, error) {
	var out []directory.DomainInfo
	for d := range f.domains {
		out = append(out, directory.DomainInfo{Name: d, Status: 0, MTASTSEnabled: true})
	}
	return out, nil
}

func (f *fakeSetupDir) ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error) {
	if f.egress == nil {
		return "", nil, nil
	}
	ips := f.egress[domain]
	if len(ips) == 0 {
		return "", nil, nil
	}
	return "dedicated", ips, nil
}

func fakeKey(string) ([]byte, string, error) { return []byte("key"), "v=DKIM1; k=rsa; p=AAAA", nil }

// TestGenerateDKIMKeepsAnExistingKey: an installer runs generate-dkim on every
// install, and replacing a published key would break signing, so a domain that
// has a key must keep it and a new one is stored disabled.
func TestGenerateDKIMKeepsAnExistingKey(t *testing.T) {
	d := newFakeSetupDir("example.com")
	msg, err := generateDKIM(d, "example.com", "", fakeKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "generated") || !strings.Contains(msg, "enable-dkim") {
		t.Errorf("first run said %q, want the key reported generated and enable-dkim named as the next step", msg)
	}
	if d.keyWrites != 1 || d.dkim["example.com"].Enabled || string(d.lastKey) != "key" {
		t.Fatalf("first run: writes=%d enabled=%v key=%q, want one disabled generated key", d.keyWrites, d.dkim["example.com"].Enabled, d.lastKey)
	}
	msg, err = generateDKIM(d, "example.com", "", fakeKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "left unchanged") {
		t.Errorf("second run said %q, want the existing key reported left unchanged", msg)
	}
	if d.keyWrites != 1 {
		t.Errorf("second run wrote a key again (%d writes); an existing key must be left unchanged", d.keyWrites)
	}
}

// TestSetupCommandsRefuseAnUnknownDomain: a mistyped domain must fail instead of
// writing a key or a scan setting for a domain that does not exist.
func TestSetupCommandsRefuseAnUnknownDomain(t *testing.T) {
	d := newFakeSetupDir("example.com")
	if msg, err := generateDKIM(d, "typo.example", "", fakeKey); !errors.Is(err, errUnknownDomain) || msg != "" {
		t.Errorf("generate-dkim on an unknown domain: %q, %v; want no message and errUnknownDomain", msg, err)
	}
	if err := setAVScan(d, "typo.example", "on"); !errors.Is(err, errUnknownDomain) {
		t.Errorf("set-av-scan on an unknown domain: err %v, want errUnknownDomain", err)
	}
	if err := writeDNSRecords(&bytes.Buffer{}, d, "typo.example", "mail.example.com"); !errors.Is(err, errUnknownDomain) {
		t.Errorf("dns-records on an unknown domain: err %v, want errUnknownDomain", err)
	}
	if err := enableDKIM(d, "example.com", ""); err == nil {
		t.Error("enable-dkim with no key succeeded; it must ask for generate-dkim first")
	}
	if d.keyWrites != 0 {
		t.Errorf("%d keys written for refused commands", d.keyWrites)
	}
	if len(d.av) != 0 {
		t.Errorf("scan settings %v written for refused commands", d.av)
	}
}

// TestSetAVScanTakesOnlyOnOrOff: any other word must be refused, not read as off.
func TestSetAVScanTakesOnlyOnOrOff(t *testing.T) {
	d := newFakeSetupDir("example.com")
	if err := setAVScan(d, "example.com", "on"); err != nil || !d.av["example.com"] {
		t.Fatalf("on: err %v scan %v", err, d.av["example.com"])
	}
	if err := setAVScan(d, "example.com", "yes"); err == nil {
		t.Error(`"yes" was accepted; only on and off are states`)
	}
	if !d.av["example.com"] {
		t.Error("a refused state changed the setting")
	}
}

// TestSetTLSACMENeedsTheTermsAndAnAddress follows the CA's requirement that its
// terms are accepted explicitly, and refuses a contact that is not an address.
func TestSetTLSACMENeedsTheTermsAndAnAddress(t *testing.T) {
	d := newFakeSetupDir()
	if err := setTLSACME(d, "ops@example.com", false); err == nil || d.tls != nil {
		t.Fatalf("without --agree-tos: err %v, stored %+v; want refused and nothing stored", err, d.tls)
	}
	badAddrs := []string{"", "ops", "@example.com", "ops@", "a@b@c"}
	for idx := range badAddrs {
		bad := badAddrs[idx]
		if err := setTLSACME(d, bad, true); err == nil {
			t.Errorf("email %q accepted", bad)
		}
	}
	if d.tls != nil {
		t.Fatalf("a refused call stored %+v", d.tls)
	}
	if err := setTLSACME(d, "ops@example.com", true); err != nil {
		t.Fatal(err)
	}
	if d.tls.Mode != "acme" || d.tls.ACMEEmail != "ops@example.com" || !d.tls.ACMEAgreed {
		t.Errorf("stored %+v, want acme mode with the email and agreement", *d.tls)
	}
}

// TestDNSRecordsPrintsTheDKIMRecordItGenerated: the printed list carries the
// generated key's record at <selector>._domainkey.<domain>, one tab-separated
// type, name and value per line.
func TestDNSRecordsPrintsTheDKIMRecordItGenerated(t *testing.T) {
	d := newFakeSetupDir("example.com")
	if msg, err := generateDKIM(d, "example.com", "", fakeKey); err != nil || !strings.Contains(msg, "generated") {
		t.Fatalf("generateDKIM = %q, %v; want the key generated", msg, err)
	}
	var out bytes.Buffer
	if err := writeDNSRecords(&out, d, "example.com", "mx.example.net"); err != nil {
		t.Fatal(err)
	}
	want := "TXT\thermex._domainkey.example.com\tv=DKIM1; k=rsa; p=AAAA\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks the DKIM line %q:\n%s", want, out.String())
	}
	if !strings.Contains(out.String(), "MX\texample.com\t10 mx.example.net\n") {
		t.Errorf("output lacks the MX line:\n%s", out.String())
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if strings.Count(line, "\t") != 2 {
			t.Errorf("line %q is not type, name and value", line)
		}
	}
}

// TestGenerateAndEnableDKIMWithCustomSelector tests key generation with a custom selector
// and subsequent activation.
func TestGenerateAndEnableDKIMWithCustomSelector(t *testing.T) {
	d := newFakeSetupDir("example.com")
	msg, err := generateDKIM(d, "example.com", "sel-2026", fakeKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "sel-2026") {
		t.Errorf("generateDKIM with selector result = %q, want sel-2026", msg)
	}
	if d.dkim["example.com"].Selector != "sel-2026" {
		t.Errorf("stored selector = %q, want sel-2026", d.dkim["example.com"].Selector)
	}
	if err := enableDKIM(d, "example.com", "sel-2026"); err != nil {
		t.Fatal(err)
	}
	if !d.dkim["example.com"].Enabled || !d.dkim["example.com"].Active {
		t.Errorf("enabled=%v active=%v, want both true", d.dkim["example.com"].Enabled, d.dkim["example.com"].Active)
	}
}

func TestParseCreateDomainMaxUsers(t *testing.T) {
	n, has, err := parseCreateDomainMaxUsers(nil)
	if err != nil || has || n != 0 {
		t.Fatalf("empty = (%d, %t, %v), want (0, false, nil)", n, has, err)
	}
	n, has, err = parseCreateDomainMaxUsers([]string{"--max-users=25"})
	if err != nil || !has || n != 25 {
		t.Fatalf("valid = (%d, %t, %v), want (25, true, nil)", n, has, err)
	}
	for _, bad := range [][]string{{"--unknown=1"}, {"--max-users=-1"}, {"--max-users=abc"}, {"--max-users=1", "extra"}} {
		if got, gotHas, gotErr := parseCreateDomainMaxUsers(bad); gotErr == nil {
			t.Errorf("parseCreateDomainMaxUsers(%v) succeeded with (%d, %t), want error", bad, got, gotHas)
		}
	}
}

func TestParseSetMTASTSArgs(t *testing.T) {
	age, confirm, err := parseSetMTASTSArgs([]string{"86400", "--confirm-enforce"})
	if err != nil || age != "86400" || !confirm {
		t.Fatalf("parseSetMTASTSArgs valid = (%q, %t, %v)", age, confirm, err)
	}
	for _, bad := range [][]string{{"--bogus"}, {"86400", "99999"}} {
		if a, c, bErr := parseSetMTASTSArgs(bad); bErr == nil {
			t.Errorf("parseSetMTASTSArgs(%v) = (%q, %t), want error", bad, a, c)
		}
	}
}

func TestParseGenerateDKIMArgs(t *testing.T) {
	sel, kt, err := parseGenerateDKIMArgs([]string{"sel1", "--key-type=ed25519"})
	if err != nil || sel != "sel1" || kt != "ed25519" {
		t.Fatalf("parseGenerateDKIMArgs valid = (%q, %q, %v)", sel, kt, err)
	}
	for _, bad := range [][]string{{"--bogus=1"}, {"sel1", "sel2"}} {
		if s, k, bErr := parseGenerateDKIMArgs(bad); bErr == nil {
			t.Errorf("parseGenerateDKIMArgs(%v) = (%q, %q), want error", bad, s, k)
		}
	}
}

func TestParseSetTLSACMEArgs(t *testing.T) {
	caURL, agreed, err := parseSetTLSACMEArgs([]string{"--agree-tos", "--ca-url=https://acme.test/dir"})
	if err != nil || !agreed || caURL != "https://acme.test/dir" {
		t.Fatalf("parseSetTLSACMEArgs valid = (%q, %t, %v)", caURL, agreed, err)
	}
	for _, bad := range [][]string{{"--emial=ops@example.com"}, {"positional"}} {
		if u, ag, bErr := parseSetTLSACMEArgs(bad); bErr == nil {
			t.Errorf("parseSetTLSACMEArgs(%v) = (%q, %t), want error", bad, u, ag)
		}
	}
}

func TestWriteDNSRecordsIncludesEgressIPs(t *testing.T) {
	d := newFakeSetupDir("example.com")
	d.egress = map[string][]directory.EgressIP{
		"example.com": {
			{IP: "198.51.100.88", HeloName: "mta88.example.com", Enabled: true},
			{IP: "2001:db8::88", HeloName: "mta88.example.com", Enabled: true},
		},
	}
	var out strings.Builder
	if err := writeDNSRecords(&out, d, "example.com", "mail.example.com"); err != nil {
		t.Fatalf("writeDNSRecords: %v", err)
	}
	got := out.String()
	for _, want := range []string{"ip4:198.51.100.88", "ip6:2001:db8::88", "A\tmta88.example.com\t198.51.100.88", "PTR\t88.100.51.198.in-addr.arpa\tmta88.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("writeDNSRecords output missing %q:\n%s", want, got)
		}
	}
}
