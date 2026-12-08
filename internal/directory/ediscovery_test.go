package directory

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/kql"
)

func TestEDiscoveryCaseHoldAndUnionResolution(t *testing.T) {
	d, _ := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "edisc.example")
	seedUser(t, d, root, "custodian@edisc.example", "TempPass!123")

	caseID, err := d.CreateEDiscoveryCase(EDiscoveryCase{
		Name:        "Matter Alpha",
		CaseNumber:  "LEGAL-2026-01",
		Description: "Contract investigation",
		CreatedBy:   "postmaster@edisc.example",
	})
	mustNoErr(t, "create case", err)
	custID, err := d.AddEDiscoveryCustodian(EDiscoveryCustodian{
		CaseID:      caseID,
		TargetType:  EDiscoveryTargetUser,
		TargetLabel: "custodian@edisc.example",
		AddedBy:     "postmaster@edisc.example",
	})
	mustNoErr(t, "add custodian", err)
	if custID <= 0 {
		t.Fatalf("expected positive custodian ID")
	}

	holdID, err := d.CreateEDiscoveryHold(EDiscoveryHold{
		CaseID:  &caseID,
		Name:    "NDA Hold",
		Query:   `subject:NDA AND from:custodian@edisc.example`,
		Enabled: true,
		Targets: []EDiscoveryHoldTarget{{TargetType: EDiscoveryTargetUser, TargetLabel: "custodian@edisc.example"}},
	})
	mustNoErr(t, "create query hold", err)
	if holdID <= 0 {
		t.Fatalf("expected positive holdID")
	}

	verifyHoldUnionAndResolver(t, d, root, caseID)
}

func verifyHoldUnionAndResolver(t *testing.T, d *SQLDirectory, root string, caseID int64) {
	t.Helper()
	held, err := d.IsMailboxUnderLitigationHold("custodian@edisc.example", time.Now())
	mustNoErr(t, "mailbox held", err)
	if !held {
		t.Fatalf("expected custodian mailbox under hold")
	}
	u, found, err := d.GetUser("custodian@edisc.example")
	mustNoErr(t, "get user", err)
	if !found {
		t.Fatalf("expected user found")
	}
	archDir := filepath.Join(root, "custodian-archive")
	_, err = d.EnableUserArchive("custodian@edisc.example", archDir, "Archive", nil)
	mustNoErr(t, "enable archive", err)

	res := NewCachedHoldResolver(d, 0)
	matchDec := res.Resolve(u.Maildir, kql.Document{Subject: "Confidential NDA", Sender: "custodian@edisc.example"})
	if !matchDec.Protected || !matchDec.QueryHold {
		t.Fatalf("expected QueryHold protection, got %+v", matchDec)
	}
	missDec := res.Resolve(u.Maildir, kql.Document{Subject: "Lunch menu", Sender: "other@edisc.example"})
	if missDec.Protected {
		t.Fatalf("expected non-matching doc not protected")
	}
	verifyMaildirHomeserver(t, d, u.Maildir, archDir)
	verifySearchAndExportLifecycle(t, d, caseID)
}

func verifyMaildirHomeserver(t *testing.T, d *SQLDirectory, primary, arch string) {
	t.Helper()
	hs, hsFound, err := d.HomeserverForMaildir(primary)
	mustNoErr(t, "homeserver primary", err)
	if !hsFound || hs != 0 {
		t.Fatalf("HomeserverForMaildir(primary) = (%d, %v), want (0, true)", hs, hsFound)
	}
	hsArch, archFound, err := d.HomeserverForMaildir(arch)
	mustNoErr(t, "homeserver archive", err)
	if !archFound || hsArch != 0 {
		t.Fatalf("HomeserverForMaildir(archive) = (%d, %v), want (0, true)", hsArch, archFound)
	}
}

func verifySearchAndExportLifecycle(t *testing.T, d *SQLDirectory, caseID int64) {
	t.Helper()
	searchID, err := d.CreateEDiscoverySearch(EDiscoverySearch{
		CaseID:             &caseID,
		Name:               "Search NDA",
		Query:              `subject:NDA`,
		ScopeType:          EDiscoveryScopeCustodians,
		ScopeTargets:       []string{"custodian@edisc.example"},
		IncludePrimary:     true,
		IncludeArchive:     true,
		IncludeRecoverable: true,
		IncludeVersions:    true,
		CreatedBy:          "postmaster@edisc.example",
	})
	mustNoErr(t, "create search", err)
	claimedSearch, claimed, err := d.ClaimNextEDiscoverySearch(2)
	mustNoErr(t, "claim search", err)
	if !claimed || claimedSearch.ID != searchID {
		t.Fatalf("ClaimNextEDiscoverySearch = (%v, %d), want (true, %d)", claimed, claimedSearch.ID, searchID)
	}
	exportID, err := d.CreateEDiscoveryExport(EDiscoveryExport{
		CaseID:   &caseID,
		SearchID: searchID,
		Name:     "Export Package",
		Format:   EDiscoveryFormatZipEML,
	})
	mustNoErr(t, "create export", err)
	claimedExport, okExp, err := d.ClaimNextEDiscoveryExport(2)
	mustNoErr(t, "claim export", err)
	if !okExp || claimedExport.ID != exportID {
		t.Fatalf("ClaimNextEDiscoveryExport = (%v, %d), want (true, %d)", okExp, claimedExport.ID, exportID)
	}
	okClosed, err := d.SetEDiscoveryCaseStatus(caseID, EDiscoveryCaseClosed, "postmaster@edisc.example")
	mustNoErr(t, "close case", err)
	if !okClosed {
		t.Fatalf("expected case status updated")
	}
}
