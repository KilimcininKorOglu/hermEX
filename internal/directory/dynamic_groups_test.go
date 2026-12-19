package directory

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func seedDynamicTestUser(t *testing.T, d *SQLDirectory, email, dept, office, title, company string) int64 {
	t.Helper()
	uid, err := d.CreateUser(email, "StrongPass123!", t.TempDir())
	mustNoErr(t, "CreateUser "+email, err)
	props := map[uint32]string{
		prDepartmentTag: dept,
		prOfficeTag:     office,
		prTitleTag:      title,
		PropCompanyName: company,
	}
	existed, err := d.SetUserProperties(email, props)
	mustNoErr(t, "SetUserProperties "+email, err)
	if !existed {
		t.Fatalf("SetUserProperties(%s) returned existed=false", email)
	}
	return uid
}

func seedDynamicScopeWorld(t *testing.T, d *SQLDirectory) (int64, int64, int64) {
	t.Helper()
	orgID, err := d.CreateOrg("AcmeCorp", "Acme")
	mustNoErr(t, "CreateOrg AcmeCorp", err)
	dom1, err := d.CreateDomain("acme.test", t.TempDir())
	mustNoErr(t, "CreateDomain acme.test", err)
	dom2, err := d.CreateDomain("acme-eu.test", t.TempDir())
	mustNoErr(t, "CreateDomain acme-eu.test", err)
	domOther, err := d.CreateDomain("other.test", t.TempDir())
	mustNoErr(t, "CreateDomain other.test", err)
	ok1, err := d.AssignDomainToOrg(dom1, orgID)
	mustNoErr(t, "AssignDomainToOrg acme.test", err)
	ok2, err := d.AssignDomainToOrg(dom2, orgID)
	mustNoErr(t, "AssignDomainToOrg acme-eu.test", err)
	if !ok1 || !ok2 {
		t.Fatalf("AssignDomainToOrg returned ok1=%v ok2=%v", ok1, ok2)
	}
	seedDynamicTestUser(t, d, "alice@acme.test", "Engineering", "Istanbul", "Lead Engineer", "Acme")
	seedDynamicTestUser(t, d, "bob@acme.test", "Sales", "London", "Account Exec", "Acme")
	seedDynamicTestUser(t, d, "carol@acme-eu.test", "Engineering", "Berlin", "Senior Engineer", "Acme EU")
	seedDynamicTestUser(t, d, "eve@other.test", "Engineering", "Istanbul", "Lead Engineer", "Other")
	return dom1, dom2, domOther
}

func TestDynamicFilterValidationAndHostileInputs(t *testing.T) {
	cases := []struct {
		name   string
		filter DynamicGroupFilter
	}{
		{"empty filter", DynamicGroupFilter{}},
		{"bad match mode", DynamicGroupFilter{MatchMode: "xor", Rules: []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Eng"}}}},
		{"unknown field", DynamicGroupFilter{Rules: []DynamicFilterRule{{Field: "password", Operator: "equals", Value: "x"}}}},
		{"unknown operator", DynamicGroupFilter{Rules: []DynamicFilterRule{{Field: "department", Operator: "regex", Value: "x"}}}},
		{"empty value", DynamicGroupFilter{Rules: []DynamicFilterRule{{Field: "department", Operator: "equals", Value: ""}}}},
		{"bad exclude", DynamicGroupFilter{Rules: []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Eng"}}, ExcludeAddresses: []string{"not-an-email"}}},
		{"sql injection expr", DynamicGroupFilter{Expression: "department = 'Eng'; DROP TABLE users;--"}},
		{"oversized expr", DynamicGroupFilter{Expression: "department = '" + strings.Repeat("a", maxDynamicExprBytes) + "'"}},
		{"too deep expr", DynamicGroupFilter{Expression: strings.Repeat("(", maxDynamicExprDepth+1) + "department = 'Eng'" + strings.Repeat(")", maxDynamicExprDepth+1)}},
		{"too many tokens", DynamicGroupFilter{Expression: strings.Repeat("department = 'a' OR ", 40) + "department = 'b'"}},
	}
	for i := range cases {
		if err := ValidateDynamicGroupFilter(cases[i].filter); err == nil {
			t.Errorf("%s: expected validation error, got nil", cases[i].name)
		}
	}
}

func TestDynamicGroupEvaluationAndIsolation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "EnsureSchema", d.EnsureSchema())
	cleanTables(t, db)
	seedDynamicScopeWorld(t, d)

	allFilter := DynamicGroupFilter{
		MatchMode: "all",
		Rules: []DynamicFilterRule{
			{Field: "department", Operator: "equals", Value: "Engineering"},
			{Field: "title", Operator: "contains", Value: "Engineer"},
		},
		ExcludeAddresses: []string{"carol@acme-eu.test"},
	}
	id, err := d.CreateDynamicMList("eng@acme.test", mlistPrivDomain, allFilter)
	mustNoErr(t, "CreateDynamicMList", err)
	if id <= 0 {
		t.Fatalf("CreateDynamicMList returned invalid id %d", id)
	}
	members, ok, err := d.BrowseMListMembers("eng@acme.test")
	mustNoErr(t, "BrowseMListMembers", err)
	if !ok || !slices.Equal(members, []string{"alice@acme.test"}) {
		t.Fatalf("BrowseMListMembers = (%v, %v), want ([alice@acme.test], true)", members, ok)
	}
	expanded, res, err := d.ExpandMList("eng@acme.test", "bob@acme.test")
	mustNoErr(t, "ExpandMList", err)
	if res != MListOK || !slices.Equal(expanded, []string{"alice@acme.test"}) {
		t.Fatalf("ExpandMList = (%v, %v), want ([alice@acme.test], MListOK)", expanded, res)
	}
	if _, sErr := d.SetMembers("eng@acme.test", []string{"bob@acme.test"}); !errors.Is(sErr, ErrMListComputed) {
		t.Fatalf("SetMembers on dynamic group = %v, want ErrMListComputed", sErr)
	}

	assertDynamicAnyAndExpression(t, d)
	assertDynamicSharedAndRooms(t, d)
}

func assertDynamicAnyAndExpression(t *testing.T, d *SQLDirectory) {
	t.Helper()
	anyMembers, err := d.PreviewDynamicMListFilter("acme.test", DynamicGroupFilter{
		MatchMode: "any",
		Rules: []DynamicFilterRule{
			{Field: "office", Operator: "starts_with", Value: "Lon"},
			{Field: "domain", Operator: "equals", Value: "acme-eu.test"},
		},
	})
	mustNoErr(t, "PreviewDynamicMListFilter any", err)
	if !slices.Equal(anyMembers, []string{"bob@acme.test", "carol@acme-eu.test"}) {
		t.Fatalf("any preview = %v, want [bob@acme.test carol@acme-eu.test]", anyMembers)
	}
	exprFilter := DynamicGroupFilter{
		Rules:      []DynamicFilterRule{{Field: "company", Operator: "contains", Value: "Acme"}},
		Expression: `(Department -eq 'Engineering' -and -not (Office -like 'Lon*')) -or Title -like '*Exec'`,
	}
	existed, err := d.SetDynamicMListFilter("eng@acme.test", exprFilter)
	mustNoErr(t, "SetDynamicMListFilter", err)
	if !existed {
		t.Fatal("SetDynamicMListFilter returned existed=false")
	}
	gotFilter, found, err := d.GetDynamicMListFilter("eng@acme.test")
	mustNoErr(t, "GetDynamicMListFilter", err)
	if !found || gotFilter.Expression == "" {
		t.Fatalf("GetDynamicMListFilter = (%+v, %v), want stored expression", gotFilter, found)
	}
	members, ok, err := d.BrowseMListMembers("eng@acme.test")
	mustNoErr(t, "BrowseMListMembers expr", err)
	if !ok || !slices.Equal(members, []string{"alice@acme.test", "bob@acme.test", "carol@acme-eu.test"}) {
		t.Fatalf("expr members = (%v, %v), want [alice@acme.test bob@acme.test carol@acme-eu.test]", members, ok)
	}
	otherMembers, err := d.PreviewDynamicMListFilter("other.test", DynamicGroupFilter{
		Rules: []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Engineering"}},
	})
	mustNoErr(t, "PreviewDynamicMListFilter other.test", err)
	if !slices.Equal(otherMembers, []string{"eve@other.test"}) {
		t.Fatalf("other.test isolation failed: got %v, want [eve@other.test]", otherMembers)
	}
}

func assertDynamicSharedAndRooms(t *testing.T, d *SQLDirectory) {
	t.Helper()
	sharedID, err := d.CreateUser("shared@acme.test", "StrongPass123!", t.TempDir())
	mustNoErr(t, "CreateUser shared", err)
	res, err := d.db.Exec(`UPDATE users SET address_status = ? WHERE id = ?`, afUserSharedMbox, sharedID)
	mustNoErr(t, "mark shared mailbox", err)
	if affected, aErr := res.RowsAffected(); aErr != nil || affected != 1 {
		t.Fatalf("mark shared mailbox affected=%d err=%v", affected, aErr)
	}
	existed, err := d.SetUserProperties("shared@acme.test", map[uint32]string{prDepartmentTag: "Engineering"})
	mustNoErr(t, "SetUserProperties shared", err)
	if !existed {
		t.Fatal("SetUserProperties(shared) returned existed=false")
	}
	roomID, err := d.CreateRoom("room1@acme.test", "Room 1", t.TempDir(), 10, false)
	mustNoErr(t, "CreateRoom", err)
	if roomID <= 0 {
		t.Fatalf("CreateRoom returned invalid id %d", roomID)
	}
	existed, err = d.SetUserProperties("room1@acme.test", map[uint32]string{prDepartmentTag: "Engineering"})
	mustNoErr(t, "SetUserProperties room", err)
	if !existed {
		t.Fatal("SetUserProperties(room) returned existed=false")
	}

	onlyUsers, err := d.PreviewDynamicMListFilter("acme.test", DynamicGroupFilter{
		Rules: []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Engineering"}},
	})
	mustNoErr(t, "preview users only", err)
	if slices.Contains(onlyUsers, "shared@acme.test") || slices.Contains(onlyUsers, "room1@acme.test") {
		t.Fatalf("default preview leaked shared/room: %v", onlyUsers)
	}
	withExtras, err := d.PreviewDynamicMListFilter("acme.test", DynamicGroupFilter{
		Rules:         []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Engineering"}},
		IncludeShared: true,
		IncludeRooms:  true,
	})
	mustNoErr(t, "preview with shared and rooms", err)
	if !slices.Contains(withExtras, "shared@acme.test") || !slices.Contains(withExtras, "room1@acme.test") {
		t.Fatalf("preview with include_shared/include_rooms missing items: %v", withExtras)
	}
}
