package directory

import (
	"encoding/json"
	"slices"
	"testing"
)

func assertEmptySieveGlobalScriptsJSON(t *testing.T, d *SQLDirectory, missingDomainID int64) {
	t.Helper()
	assertGlobalScriptSliceEmptyJSON(t, "unfiltered", d, nil)
	assertGlobalScriptSliceEmptyJSON(t, "filtered", d, &missingDomainID)
}

func assertGlobalScriptSliceEmptyJSON(t *testing.T, label string, d *SQLDirectory, domainID *int64) {
	t.Helper()
	items, err := d.ListSieveGlobalScripts(domainID)
	mustNoErr(t, "list empty global scripts "+label, err)
	if items == nil || len(items) != 0 {
		t.Fatalf("%s empty ListSieveGlobalScripts = %#v, want non-nil empty slice", label, items)
	}
	raw, err := json.Marshal(items)
	mustNoErr(t, "marshal empty global scripts "+label, err)
	if string(raw) != "[]" {
		t.Fatalf("%s empty ListSieveGlobalScripts JSON = %s, want []", label, raw)
	}
}

func TestSieveGlobalScriptsCRUDAndScope(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	domA := mustCreateDomain(t, d, root, "alpha.test")
	domB := mustCreateDomain(t, d, root, "beta.test")
	assertEmptySieveGlobalScriptsJSON(t, d, domA)

	for _, bad := range []string{"", " ", "../evil", "a/b", `a\b`, "bad\x00name"} {
		wantErr(t, "invalid global script name "+bad, d.UpsertSieveGlobalScript(0, bad, "keep;"))
	}
	wantErr(t, "empty script body", d.UpsertSieveGlobalScript(0, "common", "   "))
	wantErr(t, "missing domain id", d.UpsertSieveGlobalScript(9999, "common", "keep;"))

	mustNoErr(t, "upsert sys global", d.UpsertSieveGlobalScript(0, "common", `fileinto "Archive";`))
	mustNoErr(t, "upsert domA override", d.UpsertSieveGlobalScript(domA, "common", `fileinto "AlphaArchive";`))
	mustNoErr(t, "upsert domA extra", d.UpsertSieveGlobalScript(domA, "alpha-only", `keep;`))

	gotA, foundA, err := d.ResolveSieveGlobalScript("alpha.test", "common")
	mustNoErr(t, "resolve alpha.test", err)
	wantEq(t, "alpha found", foundA, true)
	wantEq(t, "alpha override script", gotA.Script, `fileinto "AlphaArchive";`)

	gotB, foundB, err := d.ResolveSieveGlobalScript("beta.test", "common")
	mustNoErr(t, "resolve beta.test", err)
	wantEq(t, "beta fallback found", foundB, true)
	wantEq(t, "beta inherits sys script", gotB.Script, `fileinto "Archive";`)

	namesA, err := d.ListEffectiveGlobalScriptNames("alpha.test")
	mustNoErr(t, "list names alpha", err)
	wantEq(t, "alpha names", slices.Equal(namesA, []string{"alpha-only", "common"}), true)

	_, foundDomBExtra, err := d.GetSieveGlobalScript(domB, "alpha-only")
	mustNoErr(t, "cross-domain script check", err)
	wantEq(t, "beta does not see alpha-only", foundDomBExtra, false)

	all, err := d.ListSieveGlobalScripts(nil)
	mustNoErr(t, "list all global scripts", err)
	wantEq(t, "all count", len(all), 3)

	deleted, err := d.DeleteSieveGlobalScript(domA, "common")
	mustNoErr(t, "delete domA override", err)
	wantEq(t, "deleted domA override", deleted, true)

	gotAfter, foundAfter, err := d.ResolveSieveGlobalScript("alpha.test", "common")
	mustNoErr(t, "resolve after delete", err)
	wantEq(t, "fallback found", foundAfter, true)
	wantEq(t, "falls back to sys script", gotAfter.Script, `fileinto "Archive";`)
}

func TestIMAPServerMetadataCRUD(t *testing.T) {
	d := freshSQL(t)

	_, found, err := d.GetIMAPServerMetadata("/shared/imapsieve/script")
	mustNoErr(t, "initial GetIMAPServerMetadata", err)
	wantEq(t, "initial found", found, false)

	val := "global-classifier"
	mustNoErr(t, "set server metadata", d.SetIMAPServerMetadata("/SHARED/IMAPSIEVE/SCRIPT", &val))

	got, found, err := d.GetIMAPServerMetadata("/shared/imapsieve/script")
	mustNoErr(t, "get server metadata", err)
	wantEq(t, "found after set", found, true)
	wantEq(t, "value", got, "global-classifier")

	comment := "Server comment"
	mustNoErr(t, "set server comment", d.SetIMAPServerMetadata("/shared/comment", &comment))

	listed, err := d.ListIMAPServerMetadata("/shared")
	mustNoErr(t, "list server metadata", err)
	wantEq(t, "listed count", len(listed), 2)

	mustNoErr(t, "delete server metadata", d.SetIMAPServerMetadata("/shared/imapsieve/script", nil))
	_, foundAfter, err := d.GetIMAPServerMetadata("/shared/imapsieve/script")
	mustNoErr(t, "get after delete", err)
	wantEq(t, "found after delete", foundAfter, false)
}
