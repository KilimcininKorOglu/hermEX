package ews

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

func TestEWSSearchFolderSyncsSFInfoAndMaterializes(t *testing.T) {
	dir, post := searchFolderMailbox(t)
	folderID := createTestSearchFolderEWS(t, post)
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	firstTag := assertSFInfoNamed(t, st, "Hellos", 0)
	renameSearchFolderEWS(post, folderID, "Renamed")
	assertSFInfoNamed(t, st, "Renamed", firstTag)
	deleteSearchFolderEWS(post, folderID)
	defs, err := st.ListSearchFolderDefinitions()
	if err != nil || len(defs) != 0 {
		t.Fatalf("SFInfo not deleted with search folder: %+v (err=%v)", defs, err)
	}
}

func createTestSearchFolderEWS(t *testing.T, post func(string) string) string {
	t.Helper()
	out := post(createSearchFolderReq(`<t:SearchParameters Traversal="Shallow"><t:Restriction>` +
		`<t:Contains ContainmentMode="Substring" ContainmentComparison="IgnoreCase"><t:FieldURI FieldURI="item:Subject"/><t:Constant Value="unrelated"/></t:Contains>` +
		`</t:Restriction><t:BaseFolderIds><t:DistinguishedFolderId Id="inbox"/></t:BaseFolderIds></t:SearchParameters>`))
	id := searchFolderIDRE.FindStringSubmatch(out)
	if len(id) != 2 {
		t.Fatalf("CreateFolder failed: %s", out)
	}
	return id[1]
}

func assertSFInfoNamed(t *testing.T, st *objectstore.Store, wantName string, minTag uint32) uint32 {
	t.Helper()
	defs, err := st.ListSearchFolderDefinitions()
	if err != nil || len(defs) != 1 || defs[0].Name != wantName || defs[0].Tag <= minTag {
		t.Fatalf("SFInfo = (%+v, %v), want name=%q tag>%d", defs, err, wantName, minTag)
	}
	return defs[0].Tag
}

func renameSearchFolderEWS(post func(string) string, folderID, name string) {
	post(wrapRequest(`<UpdateFolder xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `"><FolderChanges><t:FolderChange>` +
		`<t:FolderId Id="` + folderID + `"/>` +
		`<t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:DisplayName"/><t:SearchFolder><t:DisplayName>` + name + `</t:DisplayName></t:SearchFolder></t:SetFolderField></t:Updates>` +
		`</t:FolderChange></FolderChanges></UpdateFolder>`))
}

func deleteSearchFolderEWS(post func(string) string, folderID string) {
	post(wrapRequest(`<DeleteFolder DeleteType="HardDelete" xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<FolderIds><t:FolderId Id="` + folderID + `"/></FolderIds></DeleteFolder>`))
}

func TestEWSUserConfigurationSharesCategoryList(t *testing.T) {
	dir, post := searchFolderMailbox(t)
	l := oxcfg.List{Categories: []oxcfg.Category{{Name: "EWS Cat", Color: 2, KeyboardShortcut: "4"}}}
	oxcfg.EnsureCategoryDefaults(&l, time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC))
	rawXML, err := oxcfg.Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(rawXML)
	post(wrapRequest(`<CreateUserConfiguration xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<UserConfiguration><t:UserConfigurationName Name="CategoryList"><t:DistinguishedFolderId Id="calendar"/></t:UserConfigurationName>` +
		`<t:XmlData>` + b64 + `</t:XmlData></UserConfiguration></CreateUserConfiguration>`))

	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustCloseStore(t, st)
	got, found, err := st.GetCategoryList()
	if err != nil || !found || len(got.Categories) != 1 || got.Categories[0].Name != "EWS Cat" {
		t.Fatalf("store GetCategoryList = (%+v, %v, %v)", got, found, err)
	}
	readOut := post(wrapRequest(`<GetUserConfiguration xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `">` +
		`<UserConfigurationName Name="CategoryList"><t:DistinguishedFolderId Id="calendar"/></UserConfigurationName>` +
		`<UserConfigurationProperties>XmlData</UserConfigurationProperties></GetUserConfiguration>`))
	if !strings.Contains(readOut, b64) && !strings.Contains(readOut, "<XmlData>") {
		t.Fatalf("GetUserConfiguration did not return XmlData: %s", readOut)
	}
}
