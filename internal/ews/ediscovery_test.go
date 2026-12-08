package ews

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type ewsEDiscPaths struct {
	root string
}

func (p ewsEDiscPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}
func (p ewsEDiscPaths) EDiscoveryDir() string { return filepath.Join(p.root, "ediscovery") }

type ewsDiscoveryTestDir struct {
	directory.StaticAccounts
	discovery map[string]bool
	mailboxes []directory.SearchableMailbox
	domains   []directory.DomainInfo
	holds     map[string]directory.EDiscoveryHold
	searches  []directory.EDiscoverySearch
	nextID    int64
}

func (d *ewsDiscoveryTestDir) HasDiscoveryAccessByEmail(email string) (bool, error) {
	return d.discovery[strings.ToLower(strings.TrimSpace(email))], nil
}
func (d *ewsDiscoveryTestDir) ListSearchableMailboxes(filter string, _ bool) ([]directory.SearchableMailbox, error) {
	var out []directory.SearchableMailbox
	needle := strings.ToLower(strings.TrimSpace(filter))
	for _, b := range d.mailboxes {
		if needle == "" || strings.Contains(strings.ToLower(b.Email), needle) {
			out = append(out, b)
		}
	}
	return out, nil
}
func (d *ewsDiscoveryTestDir) ListMembers(_ string) ([]string, error) { return nil, nil }
func (d *ewsDiscoveryTestDir) ListDomains() ([]directory.DomainInfo, error) {
	return d.domains, nil
}
func (d *ewsDiscoveryTestDir) OrgDomainIDs(_ int64) ([]int64, error)  { return nil, nil }
func (d *ewsDiscoveryTestDir) ListOrgs() ([]directory.OrgInfo, error) { return nil, nil }
func (d *ewsDiscoveryTestDir) ListEDiscoveryCustodians(_ int64) ([]directory.EDiscoveryCustodian, error) {
	return nil, nil
}
func (d *ewsDiscoveryTestDir) GetEDiscoveryCase(_ int64) (directory.EDiscoveryCase, bool, error) {
	return directory.EDiscoveryCase{}, false, nil
}
func (d *ewsDiscoveryTestDir) GetEDiscoverySearch(_ int64) (directory.EDiscoverySearch, bool, error) {
	return directory.EDiscoverySearch{}, false, nil
}
func (d *ewsDiscoveryTestDir) SaveEDiscoverySearchResults(_ directory.EDiscoverySearch) error {
	return nil
}
func (d *ewsDiscoveryTestDir) ClaimNextEDiscoverySearch(_ int) (directory.EDiscoverySearch, bool, error) {
	return directory.EDiscoverySearch{}, false, nil
}
func (d *ewsDiscoveryTestDir) ClaimNextEDiscoveryExport(_ int) (directory.EDiscoveryExport, bool, error) {
	return directory.EDiscoveryExport{}, false, nil
}
func (d *ewsDiscoveryTestDir) UpdateEDiscoveryExportProgress(_, _, _, _ int64) error { return nil }
func (d *ewsDiscoveryTestDir) SaveEDiscoveryExportResult(_ directory.EDiscoveryExport) error {
	return nil
}
func (d *ewsDiscoveryTestDir) ListExpiredEDiscoveryExports(_ int, _ time.Time) ([]directory.EDiscoveryExport, error) {
	return nil, nil
}
func (d *ewsDiscoveryTestDir) MarkEDiscoveryExportExpired(_ int64) error { return nil }
func (d *ewsDiscoveryTestDir) ResetStaleRunningEDiscoveryJobs(_ int) (int64, error) {
	return 0, nil
}
func (d *ewsDiscoveryTestDir) GetEDiscoverySettings() (directory.EDiscoverySettings, error) {
	return directory.EDiscoverySettings{
		ExportTTLHours: 168, MaxConcurrentJobs: 2, MaxExportSizeMB: 1024, DefaultPSTSplitMB: 1024, MaxSearchMailboxes: 50,
	}, nil
}
func (d *ewsDiscoveryTestDir) TryLock(_ context.Context, _ string) (func(), bool, error) {
	return func() {}, true, nil
}
func (d *ewsDiscoveryTestDir) ListEDiscoveryHolds(_ int64) ([]directory.EDiscoveryHold, error) {
	var out []directory.EDiscoveryHold
	for _, h := range d.holds {
		out = append(out, h)
	}
	return out, nil
}
func (d *ewsDiscoveryTestDir) GetEDiscoveryHoldByGUID(guid string) (directory.EDiscoveryHold, bool, error) {
	h, ok := d.holds[guid]
	return h, ok, nil
}
func (d *ewsDiscoveryTestDir) CreateEDiscoveryHold(h directory.EDiscoveryHold) (int64, error) {
	d.nextID++
	h.ID = d.nextID
	if h.HoldGUID == "" {
		h.HoldGUID = "HOLD-DEFAULT"
	}
	d.holds[h.HoldGUID] = h
	return h.ID, nil
}
func (d *ewsDiscoveryTestDir) UpdateEDiscoveryHold(h directory.EDiscoveryHold) (bool, error) {
	d.holds[h.HoldGUID] = h
	return true, nil
}
func (d *ewsDiscoveryTestDir) DeleteEDiscoveryHold(id int64) (bool, error) {
	for k, h := range d.holds {
		if h.ID == id {
			delete(d.holds, k)
			return true, nil
		}
	}
	return false, nil
}
func (d *ewsDiscoveryTestDir) ListEDiscoverySearches(_ int64) ([]directory.EDiscoverySearch, error) {
	return d.searches, nil
}

func newEDiscoveryTestHarness(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	root := t.TempDir()
	adminDir := provisionedDir(t)
	aliceDir := provisionedDir(t)
	seedEWSMsg(t, aliceDir, "Helios Agreement", "Confidential Helios terms.", false)
	seedEWSMsg(t, aliceDir, "Helios Purged Evidence", "Hold purged evidence.", true)

	discUser := "discover@hermex.test"
	d := &ewsDiscoveryTestDir{
		StaticAccounts: directory.StaticAccounts{
			discUser: {Password: testPass, MailboxPath: adminDir},
			testUser: {Password: testPass, MailboxPath: aliceDir},
		},
		discovery: map[string]bool{discUser: true},
		domains:   []directory.DomainInfo{{ID: 1, Name: "hermex.test"}},
		mailboxes: []directory.SearchableMailbox{
			{UserID: 1, DomainID: 1, Domain: "hermex.test", Email: discUser, DisplayName: "eDiscovery", Maildir: adminDir},
			{UserID: 2, DomainID: 1, Domain: "hermex.test", Email: testUser, DisplayName: "Alice", Maildir: aliceDir},
		},
		holds: map[string]directory.EDiscoveryHold{},
	}
	srv := NewServer(d, d, "mail.hermex.test")
	srv.Paths = ewsEDiscPaths{root: root}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, discUser, testUser
}

func seedEWSMsg(t *testing.T, dir, subject, body string, purgeHold bool) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	mi, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: sender@hermex.test\r\nTo: alice@hermex.test\r\nSubject: "+subject+"\r\n\r\n"+body+"\r\n"),
		time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if purgeHold {
		if err := st.SoftDeleteMessage(int64(mapi.PrivateFIDInbox), mi.UID); err != nil {
			t.Fatal(err)
		}
		if err := st.PurgeToDiscoveryHold(int64(mapi.PrivateFIDInbox), mi.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func soapPostAs(t *testing.T, ts *httptest.Server, user, envelope string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/EWS/Exchange.asmx", strings.NewReader(envelope))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	return readSOAPRespBody(t, resp)
}

func readSOAPRespBody(t *testing.T, resp *http.Response) (*http.Response, string) {
	t.Helper()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return resp, string(buf)
}

func TestEWSeDiscoveryRBACAndOperations(t *testing.T) {
	ts, discUser, regUser := newEDiscoveryTestHarness(t)

	// Regular user denied on eDiscovery operations and on RecoverableItemsDiscoveryHolds.
	_, denyBody := soapPostAs(t, ts, regUser, wrapRequest(`<GetSearchableMailboxes xmlns="`+nsMessages+`"/>`))
	if !strings.Contains(denyBody, "ErrorAccessDenied") {
		t.Fatalf("expected ErrorAccessDenied for regular user, got: %s", denyBody)
	}
	_, holdDeny := soapPostAs(t, ts, regUser, wrapRequest(`<FindItem xmlns="`+nsMessages+`" Traversal="Shallow"><ItemShape><t:BaseShape>IdOnly</t:BaseShape></ItemShape><ParentFolderIds><t:DistinguishedFolderId Id="recoverableitemsdiscoveryholds"/></ParentFolderIds></FindItem>`))
	if !strings.Contains(holdDeny, "ErrorAccessDenied") {
		t.Fatalf("expected ErrorAccessDenied on recoverableitemsdiscoveryholds, got: %s", holdDeny)
	}

	// Invalid ManagementRole header rejected cleanly.
	badHdr := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="` + nsSOAP + `" xmlns:t="` + nsTypes + `"><soap:Header><t:ManagementRole><t:UserRoles><t:Role>BogusRole</t:Role></t:UserRoles></t:ManagementRole></soap:Header><soap:Body><GetSearchableMailboxes xmlns="` + nsMessages + `"/></soap:Body></soap:Envelope>`
	_, hdrBody := soapPostAs(t, ts, discUser, badHdr)
	if !strings.Contains(hdrBody, "ErrorInvalidManagementRoleHeader") {
		t.Fatalf("expected ErrorInvalidManagementRoleHeader, got: %s", hdrBody)
	}

	// Authorized Discovery caller lists searchable mailboxes and creates/gets/removes hold.
	validHdr := `<soap:Header><t:ManagementRole><t:UserRoles><t:Role>Mailbox Search</t:Role><t:Role>Legal Hold</t:Role></t:UserRoles></t:ManagementRole></soap:Header>`
	listEnv := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="` + nsSOAP + `" xmlns:t="` + nsTypes + `">` + validHdr + `<soap:Body><GetSearchableMailboxes xmlns="` + nsMessages + `"/></soap:Body></soap:Envelope>`
	_, listBody := soapPostAs(t, ts, discUser, listEnv)
	if !strings.Contains(listBody, "NoError") || !strings.Contains(listBody, regUser) {
		t.Fatalf("GetSearchableMailboxes unexpected: %s", listBody)
	}

	verifyEWSHoldAndSearch(t, ts, discUser, regUser)
}

func verifyEWSHoldAndSearch(t *testing.T, ts *httptest.Server, discUser, regUser string) {
	t.Helper()
	setHold := wrapRequest(`<SetHoldOnMailboxes xmlns="` + nsMessages + `"><ActionType>Create</ActionType><HoldId>HOLD-EWS-1</HoldId><Query>Helios</Query><Mailboxes><t:String>` + regUser + `</t:String></Mailboxes><ItemHoldPeriod>365</ItemHoldPeriod></SetHoldOnMailboxes>`)
	_, shBody := soapPostAs(t, ts, discUser, setHold)
	if !strings.Contains(shBody, "HOLD-EWS-1") || !strings.Contains(shBody, "Succeeded") {
		t.Fatalf("SetHoldOnMailboxes Create unexpected: %s", shBody)
	}

	getCfg := wrapRequest(`<GetDiscoverySearchConfiguration xmlns="` + nsMessages + `"><InPlaceHoldConfigurationOnly>true</InPlaceHoldConfigurationOnly></GetDiscoverySearchConfiguration>`)
	_, cfgBody := soapPostAs(t, ts, discUser, getCfg)
	if !strings.Contains(cfgBody, "HOLD-EWS-1") {
		t.Fatalf("GetDiscoverySearchConfiguration unexpected: %s", cfgBody)
	}

	searchReq := wrapRequest(`<SearchMailboxes xmlns="` + nsMessages + `"><SearchQueries><t:MailboxQuery><t:Query>Helios</t:Query><t:MailboxSearchScopes><t:MailboxSearchScope><t:Mailbox>` + regUser + `</t:Mailbox><t:SearchScope>All</t:SearchScope></t:MailboxSearchScope></t:MailboxSearchScopes></t:MailboxQuery></SearchQueries><ResultType>PreviewOnly</ResultType></SearchMailboxes>`)
	_, srBody := soapPostAs(t, ts, discUser, searchReq)
	if !strings.Contains(srBody, ">2</ItemCount>") || !strings.Contains(srBody, "Helios Purged Evidence") {
		t.Fatalf("SearchMailboxes unexpected: %s", srBody)
	}

	gniReq := wrapRequest(`<GetNonIndexableItemStatistics xmlns="` + nsMessages + `"><Mailboxes><t:String>` + regUser + `</t:String></Mailboxes></GetNonIndexableItemStatistics>`)
	_, gniBody := soapPostAs(t, ts, discUser, gniReq)
	if !strings.Contains(gniBody, "NoError") {
		t.Fatalf("GetNonIndexableItemStatistics unexpected: %s", gniBody)
	}

	gniDet := wrapRequest(`<GetNonIndexableItemDetails xmlns="` + nsMessages + `"><Mailboxes><t:String>` + regUser + `</t:String></Mailboxes></GetNonIndexableItemDetails>`)
	_, gniDetBody := soapPostAs(t, ts, discUser, gniDet)
	if !strings.Contains(gniDetBody, "NoError") {
		t.Fatalf("GetNonIndexableItemDetails unexpected: %s", gniDetBody)
	}
}
