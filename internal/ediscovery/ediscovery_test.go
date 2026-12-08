package ediscovery

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeEDiscPaths struct {
	root string
}

func (p fakeEDiscPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, "domain", domain)
}
func (p fakeEDiscPaths) EDiscoveryDir() string { return filepath.Join(p.root, "ediscovery") }

type fakeEDiscDir struct {
	mailboxes []directory.SearchableMailbox
	domains   []directory.DomainInfo
	orgs      []directory.OrgInfo
	orgDoms   map[int64][]int64
	custs     map[int64][]directory.EDiscoveryCustodian
	cases     map[int64]directory.EDiscoveryCase
	searches  map[int64]directory.EDiscoverySearch
	exports   map[int64]directory.EDiscoveryExport
	members   map[string][]string
	settings  directory.EDiscoverySettings
}

func newFakeEDiscDir() *fakeEDiscDir {
	return &fakeEDiscDir{
		orgDoms:  map[int64][]int64{},
		custs:    map[int64][]directory.EDiscoveryCustodian{},
		cases:    map[int64]directory.EDiscoveryCase{},
		searches: map[int64]directory.EDiscoverySearch{},
		exports:  map[int64]directory.EDiscoveryExport{},
		members:  map[string][]string{},
		settings: directory.EDiscoverySettings{
			ExportTTLHours:     24,
			MaxConcurrentJobs:  4,
			MaxExportSizeMB:    512,
			DefaultPSTSplitMB:  1024,
			MaxSearchMailboxes: 100,
		},
	}
}

func (f *fakeEDiscDir) ListSearchableMailboxes(_ string, _ bool) ([]directory.SearchableMailbox, error) {
	return f.mailboxes, nil
}
func (f *fakeEDiscDir) ListMembers(listname string) ([]string, error) {
	return f.members[strings.ToLower(listname)], nil
}
func (f *fakeEDiscDir) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }
func (f *fakeEDiscDir) OrgDomainIDs(orgID int64) ([]int64, error)    { return f.orgDoms[orgID], nil }
func (f *fakeEDiscDir) ListOrgs() ([]directory.OrgInfo, error)       { return f.orgs, nil }
func (f *fakeEDiscDir) ListEDiscoveryCustodians(caseID int64) ([]directory.EDiscoveryCustodian, error) {
	return f.custs[caseID], nil
}
func (f *fakeEDiscDir) GetEDiscoveryCase(id int64) (directory.EDiscoveryCase, bool, error) {
	c, ok := f.cases[id]
	return c, ok, nil
}
func (f *fakeEDiscDir) GetEDiscoverySearch(id int64) (directory.EDiscoverySearch, bool, error) {
	s, ok := f.searches[id]
	return s, ok, nil
}
func (f *fakeEDiscDir) SaveEDiscoverySearchResults(s directory.EDiscoverySearch) error {
	f.searches[s.ID] = s
	return nil
}
func (f *fakeEDiscDir) ClaimNextEDiscoverySearch(nodeID int) (directory.EDiscoverySearch, bool, error) {
	for id, s := range f.searches {
		if s.Status == directory.EDiscoveryJobPending {
			s.Status = directory.EDiscoveryJobRunning
			s.WorkerNodeID = nodeID
			f.searches[id] = s
			return s, true, nil
		}
	}
	return directory.EDiscoverySearch{}, false, nil
}
func (f *fakeEDiscDir) ClaimNextEDiscoveryExport(nodeID int) (directory.EDiscoveryExport, bool, error) {
	for id, e := range f.exports {
		if e.Status == directory.EDiscoveryJobPending {
			e.Status = directory.EDiscoveryJobRunning
			e.WorkerNodeID = nodeID
			f.exports[id] = e
			return e, true, nil
		}
	}
	return directory.EDiscoveryExport{}, false, nil
}
func (f *fakeEDiscDir) UpdateEDiscoveryExportProgress(id, total, exported, bytesWritten int64) error {
	e := f.exports[id]
	e.ItemsTotal = total
	e.ItemsExported = exported
	e.BytesExported = bytesWritten
	f.exports[id] = e
	return nil
}
func (f *fakeEDiscDir) SaveEDiscoveryExportResult(e directory.EDiscoveryExport) error {
	f.exports[e.ID] = e
	return nil
}
func (f *fakeEDiscDir) ListExpiredEDiscoveryExports(nodeID int, now time.Time) ([]directory.EDiscoveryExport, error) {
	var out []directory.EDiscoveryExport
	for _, e := range f.exports {
		if e.Status == directory.EDiscoveryJobDone && e.WorkerNodeID == nodeID && e.ExpiresAt > 0 && e.ExpiresAt <= now.Unix() {
			out = append(out, e)
		}
	}
	return out, nil
}
func (f *fakeEDiscDir) MarkEDiscoveryExportExpired(id int64) error {
	e := f.exports[id]
	e.Status = directory.EDiscoveryJobExpired
	e.ArtifactPath = ""
	f.exports[id] = e
	return nil
}
func (f *fakeEDiscDir) ResetStaleRunningEDiscoveryJobs(_ int) (int64, error) { return 0, nil }
func (f *fakeEDiscDir) GetEDiscoverySettings() (directory.EDiscoverySettings, error) {
	return f.settings, nil
}
func (f *fakeEDiscDir) TryLock(_ context.Context, _ string) (func(), bool, error) {
	return func() {}, true, nil
}

func seedEDiscStoreMessage(t *testing.T, dir string, fid int64, raw string, deleteState int) int64 {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	mi, err := st.AppendMessage(fid, []byte(raw), time.Unix(1700000000, 0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if deleteState > objectstore.DeletedStateLive {
		if err := st.SoftDeleteMessage(fid, mi.UID); err != nil {
			t.Fatal(err)
		}
	}
	if deleteState == objectstore.DeletedStateDiscoveryHold {
		if err := st.PurgeToDiscoveryHold(fid, mi.ID); err != nil {
			t.Fatal(err)
		}
	}
	return mi.ID
}

func buildTestCorpus(t *testing.T) (*fakeEDiscDir, fakeEDiscPaths) {
	t.Helper()
	root := t.TempDir()
	paths := fakeEDiscPaths{root: root}
	alicePrimary := filepath.Join(root, "users", "alice")
	aliceArchive := filepath.Join(root, "users", "alice-archive")
	bobPrimary := filepath.Join(root, "users", "bob")
	pubDir := paths.HomedirFor("corp.test")

	dupMsg := "From: legal@corp.test\r\nTo: alice@corp.test\r\nMessage-ID: <dup-1@corp.test>\r\nSubject: Project Helios Contract\r\n\r\nConfidential Helios milestone.\r\n"
	seedEDiscStoreMessage(t, alicePrimary, int64(mapi.PrivateFIDInbox), dupMsg, objectstore.DeletedStateLive)
	seedEDiscStoreMessage(t, aliceArchive, int64(mapi.PrivateFIDInbox),
		"From: cfo@corp.test\r\nTo: alice@corp.test\r\nMessage-ID: <arch-1@corp.test>\r\nSubject: Helios Audit Archive\r\n\r\nArchived Helios ledger.\r\n",
		objectstore.DeletedStateRecoverable)
	seedEDiscStoreMessage(t, bobPrimary, int64(mapi.PrivateFIDInbox), dupMsg, objectstore.DeletedStateDiscoveryHold)
	seedEDiscStoreMessage(t, pubDir, int64(mapi.PublicFIDIPMSubtree),
		"From: ops@corp.test\r\nMessage-ID: <pub-1@corp.test>\r\nSubject: Helios Announcement\r\n\r\nPosted Helios update.\r\n",
		objectstore.DeletedStateLive)

	dir := newFakeEDiscDir()
	dir.domains = []directory.DomainInfo{{ID: 1, Name: "corp.test", Homeserver: 0}}
	dir.mailboxes = []directory.SearchableMailbox{
		{UserID: 1, DomainID: 1, Domain: "corp.test", Email: "alice@corp.test", Maildir: alicePrimary, ArchiveMaildir: aliceArchive, ArchiveEnabled: true},
		{UserID: 2, DomainID: 1, Domain: "corp.test", Email: "bob@corp.test", Maildir: bobPrimary},
	}
	caseID := int64(10)
	dir.cases[caseID] = directory.EDiscoveryCase{ID: caseID, Name: "Helios Litigation", CaseNumber: "CASE-2026-01"}
	dir.custs[caseID] = []directory.EDiscoveryCustodian{
		{ID: 1, CaseID: caseID, TargetType: directory.EDiscoveryTargetUser, TargetID: 1, TargetLabel: "alice@corp.test"},
		{ID: 2, CaseID: caseID, TargetType: directory.EDiscoveryTargetUser, TargetID: 2, TargetLabel: "bob@corp.test"},
	}
	return dir, paths
}

func TestSearchDedupAcrossPrimaryArchivePublicAndHoldStates(t *testing.T) {
	dir, paths := buildTestCorpus(t)
	mgr := NewManager(dir, paths, nil, 0, nil)
	caseID := int64(10)
	res, err := mgr.RunSearchNow(context.Background(), SearchRequest{
		Query:                "Helios",
		ScopeType:            directory.EDiscoveryScopeCustodians,
		CaseID:               &caseID,
		IncludePrimary:       true,
		IncludeArchive:       true,
		IncludePublicFolders: true,
		IncludeRecoverable:   true,
		IncludeVersions:      true,
		Deduplicate:          true,
	})
	if err != nil {
		t.Fatalf("RunSearchNow failed: %v", err)
	}
	if res.TotalMatched != 4 {
		t.Fatalf("TotalMatched = %d, want 4", res.TotalMatched)
	}
	if res.UniqueMatched != 3 {
		t.Fatalf("UniqueMatched = %d, want 3 (dedup dup-1)", res.UniqueMatched)
	}
	if len(res.KeywordStats) != 1 || res.KeywordStats[0].Hits != 4 {
		t.Fatalf("KeywordStats = %+v", res.KeywordStats)
	}
}

func TestWorkerSearchExportFormatsManifestsAndExpiry(t *testing.T) {
	dir, paths := buildTestCorpus(t)
	mgr := NewManager(dir, paths, nil, 0, nil)
	caseID := int64(10)
	dir.searches[1] = directory.EDiscoverySearch{
		ID: 1, SearchGUID: "SEARCH001", CaseID: &caseID, Name: "Helios Sweep",
		Query: "Helios", ScopeType: directory.EDiscoveryScopeCustodians,
		IncludePrimary: true, IncludeArchive: true, IncludePublicFolders: true,
		IncludeRecoverable: true, IncludeVersions: true, Deduplicate: true,
		Status: directory.EDiscoveryJobPending, CreatedBy: "postmaster@corp.test",
	}
	if !mgr.ProcessOneSearch(context.Background()) {
		t.Fatal("expected ProcessOneSearch to claim pending search")
	}
	if dir.searches[1].Status != directory.EDiscoveryJobDone || dir.searches[1].UniqueItemCount != 3 {
		t.Fatalf("unexpected search state: %+v", dir.searches[1])
	}

	runExportAndVerifyBundle(t, mgr, dir, 1, "EXP_ZIP01", directory.EDiscoveryFormatZipEML)
	runExportAndVerifyBundle(t, mgr, dir, 2, "EXP_PSTM1", directory.EDiscoveryFormatPSTPerMailbox)
	runExportAndVerifyBundle(t, mgr, dir, 3, "EXP_PSTA1", directory.EDiscoveryFormatPSTMerged)

	// Force EXP_ZIP01 expiration and verify TTL cleanup removes artifact directory and marks expired.
	e := dir.exports[1]
	e.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	dir.exports[1] = e
	mgr.CleanupExpiredExports(context.Background(), time.Now())
	if dir.exports[1].Status != directory.EDiscoveryJobExpired || dir.exports[1].ArtifactPath != "" {
		t.Fatalf("expected expired export row, got %+v", dir.exports[1])
	}
	if _, statErr := os.Stat(filepath.Join(paths.EDiscoveryDir(), "EXP_ZIP01")); !os.IsNotExist(statErr) {
		t.Fatalf("expected expired dir removed, got err=%v", statErr)
	}
}

func runExportAndVerifyBundle(t *testing.T, mgr *Manager, dir *fakeEDiscDir, id int64, guid, format string) {
	t.Helper()
	caseID := int64(10)
	dir.exports[id] = directory.EDiscoveryExport{
		ID: id, ExportGUID: guid, CaseID: &caseID, SearchID: 1,
		Name: "Matter Bundle " + format, Format: format, Deduplicate: true,
		IncludeUnindexed: true, PSTSplitMB: 10, Status: directory.EDiscoveryJobPending,
		CreatedBy: "postmaster@corp.test",
	}
	if !mgr.ProcessOneExport(context.Background()) {
		t.Fatalf("ProcessOneExport(%s) did not claim job", format)
	}
	exp := dir.exports[id]
	if exp.Status != directory.EDiscoveryJobDone || len(exp.PackageSHA256) != 64 || exp.ItemsExported != 3 {
		t.Fatalf("export(%s) unexpected: %+v", format, exp)
	}
	var streamed bytes.Buffer
	if err := mgr.StreamExportPackage(context.Background(), exp, &streamed); err != nil {
		t.Fatalf("StreamExportPackage(%s): %v", format, err)
	}
	sum := sha256.Sum256(streamed.Bytes())
	if hex.EncodeToString(sum[:]) != exp.PackageSHA256 {
		t.Fatalf("package SHA-256 mismatch for %s", format)
	}
	verifyZipManifestAndChecksums(t, streamed.Bytes())
}

func verifyZipManifestAndChecksums(t *testing.T, zipBytes []byte) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{}
	for _, f := range zr.File {
		rc, oErr := f.Open()
		if oErr != nil {
			t.Fatal(oErr)
		}
		raw, rErr := io.ReadAll(rc)
		if cErr := rc.Close(); cErr != nil || rErr != nil {
			t.Fatalf("read zip %s: %v / %v", f.Name, rErr, cErr)
		}
		contents[f.Name] = raw
	}
	verifyManifestFormats(t, contents)
	verifyChecksumLines(t, contents)
}

func verifyManifestFormats(t *testing.T, contents map[string][]byte) {
	t.Helper()
	var mj ExportManifest
	if err := json.Unmarshal(contents["manifest.json"], &mj); err != nil {
		t.Fatalf("manifest.json invalid: %v", err)
	}
	var mx ExportManifest
	if err := xml.Unmarshal(contents["Manifest.xml"], &mx); err != nil {
		t.Fatalf("Manifest.xml invalid: %v", err)
	}
	rows, err := csv.NewReader(bytes.NewReader(contents["Results.csv"])).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("Results.csv rows = %d, err = %v", len(rows), err)
	}
	if _, ok := contents["UnindexedItems.csv"]; !ok {
		t.Fatal("missing UnindexedItems.csv")
	}
}

func verifyChecksumLines(t *testing.T, contents map[string][]byte) {
	t.Helper()
	sumsRaw, ok := contents["SHA256SUMS"]
	if !ok {
		t.Fatal("missing SHA256SUMS")
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(sumsRaw)), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line %q", line)
		}
		data, exists := contents[parts[1]]
		if !exists {
			t.Fatalf("SHA256SUMS lists missing file %q", parts[1])
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != parts[0] {
			t.Fatalf("SHA256SUMS mismatch for %q", parts[1])
		}
	}
}
