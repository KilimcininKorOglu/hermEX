package scim

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestFilterOperatorsAndPrecedence(t *testing.T) {
	doc := map[string]any{
		"userName": "Alice@Acme.test",
		"active":   true,
		"name":     map[string]any{"givenName": "Alice", "familyName": "Kaya"},
		"emails": []any{
			map[string]any{"value": "alice@acme.test", "type": "work", "primary": true},
			map[string]any{"value": "alias@acme.test", "type": "other", "primary": false},
		},
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]any{
			"department": "Engineering",
		},
		"meta": map[string]any{"lastModified": "2026-06-01T12:00:00Z"},
	}
	cases := []struct {
		expr string
		want bool
	}{
		{`userName eq "alice@acme.test"`, true},
		{`userName sw "ali" and active eq true`, true},
		{`name.familyName co "ay" or userName ew ".invalid"`, true},
		{`not (active eq false)`, true},
		{`emails[type eq "work" and value eq "alice@acme.test"]`, true},
		{`emails[type eq "home"]`, false},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "Engineering"`, true},
		{`meta.lastModified gt "2026-01-01T00:00:00Z"`, true},
		{`title pr`, false},
		{`name pr`, true},
	}
	for idx := range cases {
		assertFilterMatch(t, doc, cases[idx].expr, cases[idx].want)
	}
}

func assertFilterMatch(t *testing.T, doc map[string]any, expr string, want bool) {
	t.Helper()
	flt, err := ParseFilter(expr)
	if err != nil {
		t.Fatalf("ParseFilter(%q): %v", expr, err)
	}
	got, mErr := flt.Match(doc)
	if mErr != nil || got != want {
		t.Fatalf("filter %q = (%v, %v), want %v", expr, got, mErr, want)
	}
}

func TestFilterRejectsHostileAndInvalidExpressions(t *testing.T) {
	deep := strings.Repeat("(", 20) + `userName eq "a"` + strings.Repeat(")", 20)
	many := strings.Repeat(`userName eq "a" or `, 100) + `userName eq "b"`
	badExprs := []string{
		`userName eq`,
		`userName bogus "x"`,
		`not userName eq "a"`,
		`emails[type eq "work"`,
		deep,
		many,
	}
	for idx := range badExprs {
		if _, err := ParseFilter(badExprs[idx]); err == nil || err.Code != http.StatusBadRequest || err.SCIMType != "invalidFilter" {
			t.Fatalf("expected 400 invalidFilter for %q, got %v", badExprs[idx], err)
		}
	}
	flt, err := ParseFilter(`active gt true`)
	if err != nil {
		t.Fatalf("parse active gt true: %v", err)
	}
	if _, mErr := flt.Match(map[string]any{"active": true}); mErr == nil || mErr.SCIMType != "invalidFilter" {
		t.Fatalf("expected invalidFilter on boolean ordering, got %v", mErr)
	}
}

func TestUserPatchAtomicAndEntraCompatibility(t *testing.T) {
	cur := User{
		Schemas:     []string{SchemaUser},
		ID:          "u-1",
		UserName:    "alice@acme.test",
		Active:      true,
		DisplayName: "Alice",
		Emails:      []MultiValued{{Value: "alice@acme.test", Type: "work", Primary: true}},
	}
	req := PatchRequest{
		Schemas: []string{SchemaPatchOp},
		Operations: []PatchOperation{
			{Op: "Replace", Path: "active", Value: json.RawMessage(`"False"`)},
			{Op: "Add", Path: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", Value: json.RawMessage(`"Security"`)},
			{Op: "replace", Path: `emails[type eq "work"].value`, Value: json.RawMessage(`"alice.new@acme.test"`)},
		},
	}
	next, err := ApplyUserPatch(cur, req)
	if err != nil {
		t.Fatalf("ApplyUserPatch: %v", err)
	}
	if next.Active || next.Enterprise == nil || next.Enterprise.Department != "Security" || next.Emails[0].Value != "alice.new@acme.test" {
		t.Fatalf("unexpected patched user: %+v", next)
	}
	assertPatchFailureAtomic(t, cur)
}

func assertPatchFailureAtomic(t *testing.T, cur User) {
	t.Helper()
	bad := PatchRequest{
		Schemas: []string{SchemaPatchOp},
		Operations: []PatchOperation{
			{Op: "replace", Path: "displayName", Value: json.RawMessage(`"Changed"`)},
			{Op: "replace", Path: "id", Value: json.RawMessage(`"forged"`)},
		},
	}
	if _, err := ApplyUserPatch(cur, bad); err == nil || err.SCIMType != "mutability" {
		t.Fatalf("expected mutability error, got %v", err)
	}
	if cur.DisplayName != "Alice" {
		t.Fatalf("original user mutated: %+v", cur)
	}
	noTarget := PatchRequest{
		Schemas:    []string{SchemaPatchOp},
		Operations: []PatchOperation{{Op: "remove", Path: ""}},
	}
	if _, err := ApplyUserPatch(cur, noTarget); err == nil || err.SCIMType != "noTarget" {
		t.Fatalf("expected noTarget error, got %v", err)
	}
}

func TestGroupPatchOperations(t *testing.T) {
	g := Group{Schemas: []string{SchemaGroup}, ID: "g-1", DisplayName: "Eng", Members: []Member{{Value: "u-1"}}}
	req := PatchRequest{
		Schemas: []string{SchemaPatchOp},
		Operations: []PatchOperation{
			{Op: "add", Path: "members", Value: json.RawMessage(`[{"value":"u-2"}]`)},
			{Op: "remove", Path: `members[value eq "u-1"]`},
		},
	}
	next, err := ApplyGroupPatch(g, req)
	if err != nil {
		t.Fatalf("ApplyGroupPatch: %v", err)
	}
	if len(next.Members) != 1 || next.Members[0].Value != "u-2" {
		t.Fatalf("unexpected group members: %+v", next.Members)
	}
	entraRem := PatchRequest{
		Schemas:    []string{SchemaPatchOp},
		Operations: []PatchOperation{{Op: "Remove", Path: "members", Value: json.RawMessage(`[{"value":"u-2"}]`)}},
	}
	empty, err := ApplyGroupPatch(next, entraRem)
	if err != nil || len(empty.Members) != 0 {
		t.Fatalf("Entra remove member failed: %+v err=%v", empty, err)
	}
}

func TestDeriveGroupAddress(t *testing.T) {
	addr, err := DeriveGroupAddress("İnsan Kaynakları!", "sanalofis.com.tr")
	if err != nil || addr != "insan-kaynaklari@sanalofis.com.tr" {
		t.Fatalf("got (%q, %v), want insan-kaynaklari@sanalofis.com.tr", addr, err)
	}
	emailAddr, err := DeriveGroupAddress("Eng@Acme.TEST", "")
	if err != nil || emailAddr != "eng@acme.test" {
		t.Fatalf("got (%q, %v), want eng@acme.test", emailAddr, err)
	}
	if _, err := DeriveGroupAddress("Engineering", ""); err == nil || err.SCIMType != "invalidValue" {
		t.Fatalf("expected invalidValue without default domain, got %v", err)
	}
}
