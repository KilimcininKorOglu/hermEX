package directory

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateCannedResponseRejectsBadInputs(t *testing.T) {
	valid := CannedResponse{Name: "Support Greeting", Category: "Support", Shortcut: "/Greet", Subject: "Re: {{subject}}", Body: "Hi {{sender_name}}"}
	if err := ValidateCannedResponse(&valid); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid.Shortcut != "greet" {
		t.Errorf("normalized shortcut = %q, want greet", valid.Shortcut)
	}

	cases := []struct {
		name string
		edit func(*CannedResponse)
	}{
		{"empty_name", func(c *CannedResponse) { c.Name = "   " }},
		{"crlf_name", func(c *CannedResponse) { c.Name = "Bad\r\nName" }},
		{"long_name", func(c *CannedResponse) { c.Name = strings.Repeat("a", maxCannedNameLen+1) }},
		{"long_category", func(c *CannedResponse) { c.Category = strings.Repeat("c", maxCannedCategoryLen+1) }},
		{"bad_shortcut_space", func(c *CannedResponse) { c.Shortcut = "bad space" }},
		{"bad_shortcut_symbol", func(c *CannedResponse) { c.Shortcut = "bad!key" }},
		{"long_shortcut", func(c *CannedResponse) { c.Shortcut = strings.Repeat("s", maxCannedShortcutLen+1) }},
		{"crlf_subject", func(c *CannedResponse) { c.Subject = "Sub\nj" }},
		{"oversized_body", func(c *CannedResponse) { c.Body = strings.Repeat("x", maxCannedBodyLen+1) }},
		{"nul_body", func(c *CannedResponse) { c.Body = "hello\x00world" }},
	}
	for i := range cases {
		c := CannedResponse{Name: "Ok", Body: "Body"}
		cases[i].edit(&c)
		if err := ValidateCannedResponse(&c); err == nil {
			t.Errorf("%s: expected error, got nil", cases[i].name)
		}
	}
}

func TestDomainCannedResponseCRUDAndTenantIsolation(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom1 := mustCreateDomain(t, d, root, "one.test")
	dom2 := mustCreateDomain(t, d, root, "two.test")

	id1, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom1,
		Name:     "Billing Reply",
		Category: "Finance",
		Shortcut: "bill",
		Subject:  "Invoice {{subject}}",
		Body:     "<p>Hello {{sender_name}}</p>",
		IsHTML:   true,
	})
	mustNoErr(t, "create canned response", err)

	// Duplicate shortcut within the same domain is rejected.
	if dupID, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom1,
		Name:     "Another Name",
		Shortcut: "BILL",
		Body:     "dup",
	}); !errors.Is(err, ErrDuplicateCannedResponse) || dupID != 0 {
		t.Fatalf("duplicate shortcut id=%d err=%v, want 0 and ErrDuplicateCannedResponse", dupID, err)
	}

	// Same shortcut in another domain is isolated and succeeds.
	id2, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom2,
		Name:     "Billing Reply",
		Shortcut: "bill",
		Body:     "other tenant",
	})
	mustNoErr(t, "create canned response dom2", err)

	list1, err := d.ListDomainCannedResponses(dom1)
	mustNoErr(t, "list dom1", err)
	wantEq(t, "dom1 count", len(list1), 1)
	wantEq(t, "dom1 shortcut", list1[0].Shortcut, "bill")

	byName, err := d.ListDomainCannedResponsesByDomain("one.test")
	mustNoErr(t, "list by domain", err)
	wantEq(t, "by domain count", len(byName), 1)

	// Cross-domain update/delete is refused cleanly.
	updatedCross, err := d.UpdateDomainCannedResponse(CannedResponse{
		ID:       id2,
		DomainID: dom1,
		Name:     "Hijack",
		Body:     "x",
	})
	mustNoErr(t, "cross-domain update", err)
	wantEq(t, "cross-domain update affected", updatedCross, false)

	delCross, err := d.DeleteDomainCannedResponse(dom1, id2)
	mustNoErr(t, "cross-domain delete", err)
	wantEq(t, "cross-domain delete affected", delCross, false)

	updatedOwn, err := d.UpdateDomainCannedResponse(CannedResponse{
		ID:       id1,
		DomainID: dom1,
		Name:     "Billing Reply v2",
		Category: "Finance",
		Shortcut: "bill2",
		Subject:  "Updated",
		Body:     "Plain body",
		IsHTML:   false,
	})
	mustNoErr(t, "own update", err)
	wantEq(t, "own update affected", updatedOwn, true)

	deletedOwn, err := d.DeleteDomainCannedResponse(dom1, id1)
	mustNoErr(t, "own delete", err)
	wantEq(t, "own delete affected", deletedOwn, true)
}
