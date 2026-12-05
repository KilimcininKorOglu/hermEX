package activesync

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// TestProvisionTokenCoverage guards that every modeled policy field has a WBXML token,
// so a field added to easpolicy without a token is caught here rather than silently
// dropped from the served document.
func TestProvisionTokenCoverage(t *testing.T) {
	for _, f := range easpolicy.Fields {
		if _, ok := provisionToken[f.Name]; !ok {
			t.Errorf("policy field %q has no WBXML token", f.Name)
		}
	}
}

// policyAccounts is a StaticAccounts that also supplies the server-wide default and
// (optionally) a per-domain policy, so the Provision handler's optional
// defaultSyncPolicyProvider and domainSyncPolicyProvider assertions both fire.
type policyAccounts struct {
	directory.StaticAccounts
	def easpolicy.Policy
	dom easpolicy.Policy
}

func (p policyAccounts) GetDefaultSyncPolicy() (easpolicy.Policy, error)      { return p.def, nil }
func (p policyAccounts) GetDomainSyncPolicy(string) (easpolicy.Policy, error) { return p.dom, nil }

// TestProvisionServesMergedPolicy proves the Provision document carries the server
// default with the mailbox override merged on top: an inherited field comes from the
// default, an overridden field takes the mailbox value, and an override-only field is
// added, the device is told exactly the resolved policy.
func TestProvisionServesMergedPolicy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mbox")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSyncPolicy(easpolicy.Policy{"MinDevicePasswordLength": 8, "AllowCamera": 0}); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, "close the store", st.Close())

	accs := policyAccounts{
		StaticAccounts: directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}},
		def:            easpolicy.Policy{"DevicePasswordEnabled": 1, "MinDevicePasswordLength": 4},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	phase1 := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"))))
	_, root := postCommand(t, ts, "Provision", phase1)

	doc := root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).Child(wbxml.PVData).Child(wbxml.PVEASProvisionDoc)
	if doc == nil {
		t.Fatal("phase 1 carried no EAS provision document")
	}
	if got := doc.ChildText(wbxml.PVDevicePasswordEnabled); got != "1" {
		t.Errorf("DevicePasswordEnabled = %q, want 1 (inherited from default)", got)
	}
	if got := doc.ChildText(wbxml.PVMinDevicePasswordLength); got != "8" {
		t.Errorf("MinDevicePasswordLength = %q, want 8 (override wins over default 4)", got)
	}
	if got := doc.ChildText(wbxml.PVAllowCamera); got != "0" {
		t.Errorf("AllowCamera = %q, want 0 (added by override)", got)
	}
}

// easProvisioningType is the PolicyType [MS-ASPROV] defines for protocol 12.0 and
// later.
const easProvisioningType = "MS-EAS-Provisioning-WBXML"

// provisionPolicy sends one Provision with the given PolicyType and PolicyKey ("" for
// phase one) and returns the reply's Policy element.
func provisionPolicy(t *testing.T, ts *httptest.Server, policyType, key string) *wbxml.Node {
	t.Helper()
	// An acknowledgement reports the policy applied in full, as a compliant device
	// does.
	applied := ""
	if key != "" {
		applied = "1"
	}
	root := provisionAck(t, ts, policyType, key, applied)
	return root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy)
}

// provisionAck posts a Provision request with the given PolicyType, PolicyKey and
// the Status the device reports for applying the policy (each omitted when empty),
// and returns the whole reply.
func provisionAck(t *testing.T, ts *httptest.Server, policyType, key, applied string) *wbxml.Node {
	t.Helper()
	policy := []*wbxml.Node{wbxml.Str(wbxml.PVPolicyType, policyType)}
	if key != "" {
		policy = append(policy, wbxml.Str(wbxml.PVPolicyKey, key))
	}
	if applied != "" {
		policy = append(policy, wbxml.Str(wbxml.PVStatus, applied))
	}
	_, root := postCommand(t, ts, "Provision", wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy, policy...))))
	return root
}

// wantPolicyStatus checks a Policy reply's Status and, for a refusal, that it hands
// the device no key and no document.
func wantPolicyStatus(t *testing.T, name string, p *wbxml.Node, want string) {
	t.Helper()
	if got := p.ChildText(wbxml.PVStatus); got != want {
		t.Errorf("%s: Policy Status = %q, want %s", name, got, want)
	}
	if want != "1" && (p.ChildText(wbxml.PVPolicyKey) != "" || p.Child(wbxml.PVData) != nil) {
		t.Errorf("%s: a refused Policy carries a key or a document", name)
	}
}

// TestProvisionRefusesWhatItCannotServe proves the refusals [MS-ASPROV] 2.2.2.54.1
// Status (Policy) defines: a PolicyType this server does not serve is 3 (only
// MS-EAS-Provisioning-WBXML; MS-WAP-Provisioning-XML belongs to protocol 2.5, which
// is not offered), and an acknowledgement of a key that is not the current one is
// 5. Neither hands the device a key. The current key is acknowledged, an
// unconfigured mailbox's baseline key is too, and a policy that changed between the
// phases refuses the old key until a fresh phase one.
func TestProvisionRefusesWhatItCannotServe(t *testing.T) {
	ts, dir := seededServer(t)
	wantPolicyStatus(t, "unconfigured ack of 1", provisionPolicy(t, ts, easProvisioningType, "1"), "1")

	setOverride(t, dir, easpolicy.Policy{"DevicePasswordEnabled": 1})
	wantPolicyStatus(t, "WAP type", provisionPolicy(t, ts, "MS-WAP-Provisioning-XML", ""), "3")
	wantPolicyStatus(t, "made-up type", provisionPolicy(t, ts, "x", ""), "3")

	key := phaseOneKey(t, ts)
	wantPolicyStatus(t, "ack of a made-up key", provisionPolicy(t, ts, easProvisioningType, "12345"), "5")
	wantPolicyStatus(t, "ack of the current key", provisionPolicy(t, ts, easProvisioningType, key), "1")

	setOverride(t, dir, easpolicy.Policy{"DevicePasswordEnabled": 1, "MinDevicePasswordLength": 6})
	wantPolicyStatus(t, "ack of the key the policy replaced", provisionPolicy(t, ts, easProvisioningType, key), "5")
	fresh := phaseOneKey(t, ts)
	wantPolicyStatus(t, "ack after a fresh phase one", provisionPolicy(t, ts, easProvisioningType, fresh), "1")
}

// phaseOneKey runs phase one and returns its temporary key. An empty key would
// make the "acknowledgement" that follows carry no key, which the server reads
// as another phase one and answers 1, so the acknowledgement would go untested.
func phaseOneKey(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	key := provisionPolicy(t, ts, easProvisioningType, "").ChildText(wbxml.PVPolicyKey)
	if key == "" {
		t.Fatal("phase one handed out no policy key")
	}
	return key
}

// TestProvisionServesDomainLayer proves the domain override is the middle layer:
// it overrides the server default but is itself overridden by the per-user policy.
// Distinct fields pin each precedence relationship.
func TestProvisionServesDomainLayer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mbox")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Per-user override: wins over the domain (AllowCamera), and a user-only field.
	if err := st.SetSyncPolicy(easpolicy.Policy{"AllowCamera": 1, "AllowHTMLEmail": 1}); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, "close the store", st.Close())

	accs := policyAccounts{
		StaticAccounts: directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}},
		def:            easpolicy.Policy{"DevicePasswordEnabled": 1, "MinDevicePasswordLength": 4},
		dom:            easpolicy.Policy{"MinDevicePasswordLength": 6, "AllowCamera": 0},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	phase1 := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"))))
	_, root := postCommand(t, ts, "Provision", phase1)

	doc := root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).Child(wbxml.PVData).Child(wbxml.PVEASProvisionDoc)
	if doc == nil {
		t.Fatal("phase 1 carried no EAS provision document")
	}
	if got := doc.ChildText(wbxml.PVDevicePasswordEnabled); got != "1" {
		t.Errorf("DevicePasswordEnabled = %q, want 1 (default inherited through both layers)", got)
	}
	if got := doc.ChildText(wbxml.PVMinDevicePasswordLength); got != "6" {
		t.Errorf("MinDevicePasswordLength = %q, want 6 (domain wins over default 4)", got)
	}
	if got := doc.ChildText(wbxml.PVAllowCamera); got != "1" {
		t.Errorf("AllowCamera = %q, want 1 (user wins over domain 0)", got)
	}
	if got := doc.ChildText(wbxml.PVAllowHTMLEmail); got != "1" {
		t.Errorf("AllowHTMLEmail = %q, want 1 (added by the per-user layer)", got)
	}
}

func TestProvisionServesAndMergesAppLists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mbox")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit empty list on user overrides domain's UnapprovedInROMApplicationList;
	// ApprovedApplicationList is unset on user and inherits from domain.
	if err := st.SetSyncPolicy(easpolicy.Policy{
		easpolicy.FieldUnapprovedInROMApplicationList: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, "close the store", st.Close())

	accs := policyAccounts{
		StaticAccounts: directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}},
		def:            easpolicy.Policy{easpolicy.FieldApprovedApplicationList: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		dom: easpolicy.Policy{
			easpolicy.FieldApprovedApplicationList:        []string{"2jmj7l5rSw0yVb/vlWAYkK/YBwk=", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			easpolicy.FieldUnapprovedInROMApplicationList: []string{"games.exe"},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	phase1 := wbxml.Elem(wbxml.PVProvision,
		wbxml.Elem(wbxml.PVPolicies, wbxml.Elem(wbxml.PVPolicy,
			wbxml.Str(wbxml.PVPolicyType, "MS-EAS-Provisioning-WBXML"))))
	_, root := postCommand(t, ts, "Provision", phase1)
	doc := root.Child(wbxml.PVPolicies).Child(wbxml.PVPolicy).Child(wbxml.PVData).Child(wbxml.PVEASProvisionDoc)
	if doc == nil {
		t.Fatal("phase 1 carried no EASProvisionDoc")
	}
	romNode := doc.Child(wbxml.PVUnapprovedInROMApplicationList)
	if romNode == nil || len(romNode.Children) != 0 {
		t.Fatalf("UnapprovedInROMApplicationList = %#v, want explicit empty override", romNode)
	}
	appNode := doc.Child(wbxml.PVApprovedApplicationList)
	if appNode == nil || len(appNode.Children) != 2 || appNode.Children[0].Tag != wbxml.PVHash || appNode.Children[0].Text != "2jmj7l5rSw0yVb/vlWAYkK/YBwk=" {
		t.Fatalf("ApprovedApplicationList = %#v, want 2 inherited domain hashes", appNode)
	}
}
