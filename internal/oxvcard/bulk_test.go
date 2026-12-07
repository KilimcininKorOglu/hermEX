package oxvcard

import (
	"strings"
	"testing"

	"hermex/internal/mapi"
)

func TestImportAllMultiVCardGroupsAndRFC6868(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	stream := strings.Join([]string{
		"BEGIN:VCARD",
		"VERSION:4.0",
		"FN;X-PARAM=\"say ^'hi^'^^\":Ada Lovelace",
		"N:Lovelace;Ada;Augusta;Ms.;",
		"EMAIL:ada@analytical.test",
		"ANNIVERSARY:1835-07-08",
		"RELATED;TYPE=spouse:William King",
		"X-MS-MANAGER;N:Charles Babbage",
		"X-MS-ASSISTANT;N:Mary Somerville",
		"X-MS-OFFICE:London Lab",
		"X-MS-BILLING:Project-01",
		"X-MS-FILEAS:Lovelace, Ada",
		"UID:ada-uid-1",
		"END:VCARD",
		"BEGIN:VCARD",
		"VERSION:9.9",
		"FN:Unsupported",
		"END:VCARD",
		"BEGIN:VCARD",
		"VERSION:4.0",
		"KIND:group",
		"FN:Mathematicians",
		"MEMBER:mailto:ada@analytical.test",
		"MEMBER:<mailto:charles@analytical.test>",
		"UID:grp-uid-1",
		"END:VCARD",
	}, "\r\n") + "\r\n"

	items, err := ImportAll([]byte("\xEF\xBB\xBF"+stream), opt)
	mustNoErr(t, err, "import all")
	if len(items) != 3 {
		t.Fatalf("got %d items, want 3", len(items))
	}
	assertImportedAda(t, r, opt, items[0])
	if items[1].Error == "" {
		t.Error("card 2 with VERSION:9.9 expected error")
	}
	assertImportedGroup(t, items[2])
}

func assertImportedAda(t *testing.T, r *resolver, opt Options, item ImportedItem) {
	t.Helper()
	if item.Error != "" || item.IsGroup || item.Message == nil {
		t.Fatalf("card 1 invalid: %+v", item)
	}
	wantEq(t, item.ExplicitUID, "ada-uid-1", "explicit uid")
	wantEq(t, str(item.Message, mapi.PrDisplayName), "Ada Lovelace", "display name")
	wantEq(t, str(item.Message, mapi.PrSpouseName), "William King", "spouse")
	wantEq(t, str(item.Message, mapi.PrManagerName), "Charles Babbage", "manager")
	wantEq(t, str(item.Message, mapi.PrAssistant), "Mary Somerville", "assistant")
	wantEq(t, str(item.Message, mapi.PrOfficeLocation), "London Lab", "office")
	wantEq(t, namedVal(t, r, item.Message, mapi.NameBilling), "Project-01", "billing")
	wantEq(t, namedVal(t, r, item.Message, mapi.NameFileAs), "Lovelace, Ada", "fileAs")
	exported, err := Export(item.Message, opt)
	mustNoErr(t, err, "export ada")
	reimported, err := ImportAll(exported, opt)
	mustNoErr(t, err, "re-import exported")
	wantEq(t, len(reimported), 1, "reimported count")
	wantEq(t, namedVal(t, r, reimported[0].Message, mapi.NameFileAs), "Lovelace, Ada", "round-trip fileAs")
}

func assertImportedGroup(t *testing.T, item ImportedItem) {
	t.Helper()
	if item.Error != "" || !item.IsGroup {
		t.Fatalf("card 3 expected group: %+v", item)
	}
	wantEq(t, item.GroupName, "Mathematicians", "group name")
	wantEq(t, item.ExplicitUID, "grp-uid-1", "group uid")
	if len(item.Members) != 2 || item.Members[0] != "ada@analytical.test" || item.Members[1] != "charles@analytical.test" {
		t.Fatalf("group members = %v", item.Members)
	}
}

func TestExportGroupV4AndV3RoundTrip(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	v4 := ExportGroup("Takım Türk", []string{"ali@hermex.test", "veli@hermex.test"}, "grp-4", false)
	v3 := ExportGroup("Apple Group", []string{"a@hermex.test"}, "grp-3", true)
	combined := append(v4, v3...)

	items, err := ImportAll(combined, opt)
	mustNoErr(t, err, "import groups")
	if len(items) != 2 {
		t.Fatalf("got %d groups, want 2", len(items))
	}
	wantEq(t, items[0].GroupName, "Takım Türk", "v4 group name")
	wantEq(t, len(items[0].Members), 2, "v4 members count")
	wantEq(t, items[1].GroupName, "Apple Group", "v3 group name")
	wantEq(t, len(items[1].Members), 1, "v3 members count")
}

func TestImportAllRejectsNonVCard(t *testing.T) {
	if _, err := ImportAll([]byte("just text"), Options{Resolver: newResolver().resolve}); err == nil {
		t.Error("expected error on missing BEGIN:VCARD")
	}
}

func TestDecodeParamValueRFC6868(t *testing.T) {
	line := `FN;X-NOTE="line1^n^'quoted^' ^^literal":Test`
	name, params, val := splitLine(line)
	wantEq(t, name, "FN", "prop name")
	wantEq(t, val, "Test", "prop val")
	got := ""
	if arr := params["X-NOTE"]; len(arr) > 0 {
		got = arr[0]
	}
	wantEq(t, got, "line1\n\"quoted\" ^literal", "RFC 6868 decoded param")
}
