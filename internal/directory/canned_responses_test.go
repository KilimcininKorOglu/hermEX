package directory

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestValidateCannedResponseRejectsBadInputs(t *testing.T) {
	valid := CannedResponse{
		Name: "Support Greeting", Category: "Support", Shortcut: "/Greet",
		Subject: "Re: {subject}", Body: "Hi {first_name} from {{company}}",
		DefaultTo: []string{" Alice@Example.COM ", "alice@example.com"},
		Scope:     CannedScopeDomain,
	}
	if err := ValidateCannedResponse(&valid); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if valid.Shortcut != "greet" || len(valid.DefaultTo) != 1 || valid.DefaultTo[0] != "alice@example.com" {
		t.Errorf("normalized = %+v", valid)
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
		{"bad_scope", func(c *CannedResponse) { c.Scope = "global" }},
		{"personal_no_owner", func(c *CannedResponse) { c.Scope = CannedScopePersonal; c.OwnerEmail = "" }},
		{"team_no_workspace", func(c *CannedResponse) { c.Scope = CannedScopeTeam; c.WorkspaceIDs = nil }},
		{"bad_default_to", func(c *CannedResponse) { c.DefaultTo = []string{"not-an-email"} }},
		{"crlf_default_cc", func(c *CannedResponse) { c.DefaultCc = []string{"a@b.test\r\nBcc: x@y.test"} }},
		{"too_many_default_bcc", func(c *CannedResponse) {
			c.DefaultBcc = make([]string, MaxCannedRecipients+1)
			for i := range c.DefaultBcc {
				c.DefaultBcc[i] = "u" + strings.Repeat("a", i%10) + "@example.com"
			}
			c.DefaultBcc[0] = "u0@example.com"
			for i := 1; i < len(c.DefaultBcc); i++ {
				c.DefaultBcc[i] = string(rune('a'+(i%26))) + string(rune('a'+(i/26))) + "@example.com"
			}
		}},
	}
	for i := range cases {
		c := CannedResponse{Name: "Ok", Body: "Body"}
		cases[i].edit(&c)
		if err := ValidateCannedResponse(&c); err == nil {
			t.Errorf("%s: expected error, got nil", cases[i].name)
		}
	}
}

func TestResolveCannedPlaceholders(t *testing.T) {
	vars := map[string]string{
		"first_name": "<b>Alice</b>",
		"company":    "Acme & Co",
		"date":       "2026-12-26",
	}
	got := ResolveCannedPlaceholders("Hi {first_name} from {{company}} on {date} {unknown} {\"k\":1}", vars, true)
	want := "Hi &lt;b&gt;Alice&lt;/b&gt; from Acme &amp; Co on 2026-12-26 {unknown} {\"k\":1}"
	wantEq(t, "escaped placeholders", got, want)

	plain := ResolveCannedPlaceholders("Hi {first_name} ({{company}})", vars, false)
	wantEq(t, "plain placeholders", plain, "Hi <b>Alice</b> (Acme & Co)")
}

func TestDomainCannedResponseCRUDAndTenantIsolation(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom1 := mustCreateDomain(t, d, root, "one.test")
	dom2 := mustCreateDomain(t, d, root, "two.test")

	id1, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID:   dom1,
		Name:       "Billing Reply",
		Category:   "Finance",
		Shortcut:   "bill",
		Subject:    "Invoice {{subject}}",
		Body:       "<p>Hello {first_name}</p>",
		IsHTML:     true,
		DefaultTo:  []string{"billing@client.test"},
		DefaultCc:  []string{"finance@one.test"},
		DefaultBcc: []string{"audit@one.test"},
	})
	mustNoErr(t, "create canned response", err)

	if dupID, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom1, Name: "Another Name", Shortcut: "BILL", Body: "dup",
	}); !errors.Is(err, ErrDuplicateCannedResponse) || dupID != 0 {
		t.Fatalf("duplicate shortcut id=%d err=%v, want 0 and ErrDuplicateCannedResponse", dupID, err)
	}

	id2, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom2, Name: "Billing Reply", Shortcut: "bill", Body: "other tenant",
	})
	mustNoErr(t, "create canned response dom2", err)

	list1, err := d.ListDomainCannedResponses(dom1)
	mustNoErr(t, "list dom1", err)
	wantEq(t, "dom1 count", len(list1), 1)
	wantEq(t, "dom1 shortcut", list1[0].Shortcut, "bill")
	wantEq(t, "dom1 default_to", len(list1[0].DefaultTo), 1)
	wantEq(t, "dom1 default_cc", len(list1[0].DefaultCc), 1)
	wantEq(t, "dom1 default_bcc", len(list1[0].DefaultBcc), 1)

	byName, err := d.ListDomainCannedResponsesByDomain("one.test")
	mustNoErr(t, "list by domain", err)
	wantEq(t, "by domain count", len(byName), 1)

	updatedCross, err := d.UpdateDomainCannedResponse(CannedResponse{ID: id2, DomainID: dom1, Name: "Hijack", Body: "x"})
	mustNoErr(t, "cross-domain update", err)
	wantEq(t, "cross-domain update affected", updatedCross, false)

	delCross, err := d.DeleteDomainCannedResponse(dom1, id2)
	mustNoErr(t, "cross-domain delete", err)
	wantEq(t, "cross-domain delete affected", delCross, false)

	updatedOwn, err := d.UpdateDomainCannedResponse(CannedResponse{
		ID: id1, DomainID: dom1, Name: "Billing Reply v2", Category: "Finance",
		Shortcut: "bill2", Subject: "Updated", Body: "Plain body", IsHTML: false,
	})
	mustNoErr(t, "own update", err)
	wantEq(t, "own update affected", updatedOwn, true)

	deletedOwn, err := d.DeleteDomainCannedResponse(dom1, id1)
	mustNoErr(t, "own delete", err)
	wantEq(t, "own delete affected", deletedOwn, true)
}

func TestCannedResponseTeamSharingAndAttachments(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom1 := mustCreateDomain(t, d, root, "one.test")
	dom2 := mustCreateDomain(t, d, root, "two.test")
	mustCreateUser(t, d, root, "alice@one.test", "StrongPass!1")
	mustCreateUser(t, d, root, "bob@one.test", "StrongPass!1")

	ws1, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		DomainID: dom1, DomainName: "one.test", Address: "sales@one.test",
		Name: "Sales", Slug: "sales", Category: WorkspaceCategoryTeam, Status: WorkspaceStatusActive,
		Members: []TeamWorkspaceMember{{Email: "alice@one.test", Role: WorkspaceRoleOwner}},
	})
	mustNoErr(t, "create ws1", err)
	ws2, err := d.CreateTeamWorkspaceRecord(TeamWorkspace{
		DomainID: dom2, DomainName: "two.test", Address: "other@two.test",
		Name: "Other", Slug: "other", Category: WorkspaceCategoryTeam, Status: WorkspaceStatusActive,
	})
	mustNoErr(t, "create ws2", err)

	// Cross-domain workspace binding is refused.
	if _, werr := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom1, Name: "CrossWS", Body: "bad", Scope: CannedScopeTeam, WorkspaceIDs: []string{ws2.ID},
	}); !errors.Is(werr, ErrInvalidCannedWorkspace) {
		t.Fatalf("cross-domain ws err = %v, want ErrInvalidCannedWorkspace", werr)
	}

	teamID, err := d.CreateDomainCannedResponse(CannedResponse{
		DomainID: dom1, Name: "Sales Kit", Body: "Hi {first_name}", Scope: CannedScopeTeam,
		OwnerEmail: "alice@one.test", WorkspaceIDs: []string{ws1.ID},
	})
	mustNoErr(t, "create team canned", err)

	// Two users can create personal templates with the same name.
	_, err = d.CreateDomainCannedResponse(CannedResponse{DomainID: dom1, Name: "Mine", Body: "A", Scope: CannedScopePersonal, OwnerEmail: "alice@one.test"})
	mustNoErr(t, "alice personal", err)
	_, err = d.CreateDomainCannedResponse(CannedResponse{DomainID: dom1, Name: "Mine", Body: "B", Scope: CannedScopePersonal, OwnerEmail: "bob@one.test"})
	mustNoErr(t, "bob personal", err)

	aliceList, err := d.ListCannedResponsesForUser("one.test", "alice@one.test")
	mustNoErr(t, "alice list", err)
	wantEq(t, "alice visible count", len(aliceList), 2)

	bobList, err := d.ListCannedResponsesForUser("one.test", "bob@one.test")
	mustNoErr(t, "bob list", err)
	wantEq(t, "bob visible count", len(bobList), 1)

	// Attachment path traversal sanitized, safe MIME sniffed, limits enforced.
	att, err := d.AddCannedResponseAttachment(dom1, teamID, "../../evil.pdf", []byte("<html><script>alert(1)</script></html>"))
	mustNoErr(t, "add att", err)
	wantEq(t, "sanitized filename", att.Filename, "evil.pdf")
	wantEq(t, "safe sniffed type", att.ContentType, "application/octet-stream")

	gotAtt, found, err := d.GetCannedResponseAttachment(dom1, teamID, att.ID)
	mustNoErr(t, "get att", err)
	wantEq(t, "get att found", found, true)
	if !bytes.Equal(gotAtt.Data, []byte("<html><script>alert(1)</script></html>")) {
		t.Fatalf("unexpected payload")
	}

	_, crossFound, err := d.GetCannedResponseAttachment(dom2, teamID, att.ID)
	mustNoErr(t, "cross-domain get att", err)
	wantEq(t, "cross-domain get att found", crossFound, false)

	for i := 1; i < MaxCannedAttachments; i++ {
		if _, aerr := d.AddCannedResponseAttachment(dom1, teamID, "f.txt", []byte("ok")); aerr != nil {
			t.Fatalf("add att %d: %v", i, aerr)
		}
	}
	if _, lerr := d.AddCannedResponseAttachment(dom1, teamID, "overflow.txt", []byte("x")); !errors.Is(lerr, ErrCannedAttachmentLimit) {
		t.Fatalf("attachment limit err = %v, want ErrCannedAttachmentLimit", lerr)
	}

	delOK, err := d.DeleteCannedResponseAttachment(dom1, teamID, att.ID)
	mustNoErr(t, "delete att", err)
	wantEq(t, "delete att ok", delOK, true)
}
