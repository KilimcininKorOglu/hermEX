package directory

import "testing"

// TestFormatSenderName proves the template substitution and tidy-up: full values
// render verbatim, absent values drop the parenthetical group or trim the separator
// they left dangling, a non-parenthetical trailing separator is trimmed, and an
// empty template yields "" (leave the From name untouched).
func TestFormatSenderName(t *testing.T) {
	cases := []struct {
		name string
		tpl  string
		vals map[string]string
		want string
	}{
		{"full", "{name} ({company} - {title})",
			map[string]string{"name": "Ali Veli", "company": "Acme", "title": "Sales"}, "Ali Veli (Acme - Sales)"},
		{"absent extras drop the group", "{name} ({company} - {title})",
			map[string]string{"name": "Ali Veli"}, "Ali Veli"},
		{"company only trims dangling separator", "{name} ({company} - {title})",
			map[string]string{"name": "Ali Veli", "company": "Acme"}, "Ali Veli (Acme)"},
		{"title - company full", "{name} ({title} - {company})",
			map[string]string{"name": "Ali Veli", "title": "Sales", "company": "Acme"}, "Ali Veli (Sales - Acme)"},
		{"title - company without title keeps company", "{name} ({title} - {company})",
			map[string]string{"name": "Ali Veli", "company": "Acme"}, "Ali Veli (Acme)"},
		{"missing name skips rewrite", "{name} ({title} - {company})",
			map[string]string{"company": "Acme", "title": "Sales"}, ""},
		{"whitespace name skips rewrite", "{name} ({title} - {company})",
			map[string]string{"name": "   ", "company": "Acme"}, ""},
		{"title only trims leading separator", "{name} ({company} - {title})",
			map[string]string{"name": "Ali Veli", "title": "Sales"}, "Ali Veli (Sales)"},
		{"non-paren trailing separator trimmed", "{name} | {department}",
			map[string]string{"name": "Ali Veli"}, "Ali Veli"},
		{"non-paren full", "{name} | {department}",
			map[string]string{"name": "Ali Veli", "department": "IT"}, "Ali Veli | IT"},
		{"empty template", "", map[string]string{"name": "Ali Veli"}, ""},
		{"whitespace template", "   ", map[string]string{"name": "Ali Veli"}, ""},
		// Only the documented placeholders expand: a template naming any other key
		// must not pull an arbitrary profile value into the From header.
		{"unknown placeholder stays literal", "{name} {password}",
			map[string]string{"name": "Ali Veli", "password": "hunter2"}, "Ali Veli {password}"},
	}
	for _, c := range cases {
		if got := FormatSenderName(c.tpl, c.vals); got != c.want {
			t.Errorf("%s: FormatSenderName(%q) = %q, want %q", c.name, c.tpl, got, c.want)
		}
	}
}

// TestDomainNameTemplatesRoundtrip proves the per-domain internal and external
// templates store and read back independently, and an unknown domain yields empty
// strings (no customization).
func TestDomainNameTemplatesRoundtrip(t *testing.T) {
	d := freshSQL(t)
	in, ex, err := d.GetDomainNameTemplates("ghost.test")
	mustNoErr(t, "unknown domain templates", err)
	wantEq(t, "unknown domain internal template", in, "")
	wantEq(t, "unknown domain external template", ex, "")
	seedDomain(t, d, t.TempDir(), "hermex.test")
	mustNoErr(t, "set templates", d.SetDomainNameTemplates("hermex.test", "{name} ({department})", "{name} ({company} - {title})"))
	in, ex, err = d.GetDomainNameTemplates("hermex.test")
	mustNoErr(t, "get templates", err)
	wantEq(t, "internal template", in, "{name} ({department})")
	wantEq(t, "external template", ex, "{name} ({company} - {title})")
}

// TestOutgoingDisplayNames proves the sender's domain templates and profile combine
// into the internal and external From display names, and that a domain with no
// templates yields empty strings (no customization, no profile read needed).
func TestOutgoingDisplayNames(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "ali@hermex.test", "password1")
	ok, err := d.SetUserProperties("ali@hermex.test", map[uint32]string{
		0x3001001F: "Ali Veli", 0x3A16001F: "Acme", 0x3A17001F: "Sales",
	})
	mustNoErr(t, "set the profile fields", err)
	wantEq(t, "SetUserProperties found ali", ok, true)
	names := func() (internal, external string) {
		t.Helper()
		in, ex, err := d.OutgoingDisplayNames("ali@hermex.test")
		mustNoErr(t, "resolve the display names", err)
		return in, ex
	}

	in, ex := names()
	wantEq(t, "the internal name with no templates", in, "")
	wantEq(t, "the external name with no templates", ex, "")

	mustNoErr(t, "set the domain templates",
		d.SetDomainNameTemplates("hermex.test", "{name} ({title})", "{name} ({company} - {title})"))
	in, ex = names()
	wantEq(t, "the internal display name", in, "Ali Veli (Sales)")
	wantEq(t, "the external display name", ex, "Ali Veli (Acme - Sales)")
}

// TestOutgoingDisplayNamesFallback verifies that when PR_DISPLAY_NAME is absent,
// OutgoingDisplayNames falls back to givenname + surname, and when all name fields
// are empty it returns "" instead of a parenthetical orphan like "(HermesDNS)".
func TestOutgoingDisplayNamesFallback(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	mustNoErr(t, "set templates",
		d.SetDomainNameTemplates("hermex.test", "{name} ({title})", "{name} ({title} - {company})"))

	seedUser(t, d, root, "bob@hermex.test", "password1")
	ok, err := d.SetUserProperties("bob@hermex.test", map[uint32]string{
		PropGivenName: "Bob", PropSurname: "Demir", PropCompanyName: "HermesDNS",
	})
	mustNoErr(t, "set bob profile", err)
	wantEq(t, "SetUserProperties found bob", ok, true)

	in, ex, err := d.OutgoingDisplayNames("bob@hermex.test")
	mustNoErr(t, "resolve bob names", err)
	wantEq(t, "bob internal fallback", in, "Bob Demir")
	wantEq(t, "bob external fallback", ex, "Bob Demir (HermesDNS)")

	seedUser(t, d, root, "nameless@hermex.test", "password1")
	ok2, err := d.SetUserProperties("nameless@hermex.test", map[uint32]string{PropCompanyName: "HermesDNS"})
	mustNoErr(t, "set nameless company", err)
	wantEq(t, "SetUserProperties found nameless", ok2, true)

	in2, ex2, err := d.OutgoingDisplayNames("nameless@hermex.test")
	mustNoErr(t, "resolve nameless names", err)
	wantEq(t, "nameless internal skipped", in2, "")
	wantEq(t, "nameless external skipped", ex2, "")
}

func TestSenderProfile(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	seedUser(t, d, root, "alice@hermex.test", "password1")
	ok, err := d.SetUserProperties("alice@hermex.test", map[uint32]string{
		PropGivenName:   "Alice",
		PropSurname:     "Kaya",
		PropCompanyName: "HermesDNS",
		0x3A17001F:      "Engineering Lead",
		0x3A18001F:      "Engineering",
		0x3A19001F:      "Istanbul HQ",
		0x3A08001F:      "+90 212 555 0101",
		0x3A1C001F:      "+90 532 555 0102",
	})
	mustNoErr(t, "set alice profile", err)
	wantEq(t, "SetUserProperties found alice", ok, true)

	prof, err := d.SenderProfile("ALICE@hermex.test")
	mustNoErr(t, "get alice sender profile", err)
	wantEq(t, "email", prof["email"], "alice@hermex.test")
	wantEq(t, "domain", prof["domain"], "hermex.test")
	wantEq(t, "name fallback", prof["name"], "Alice Kaya")
	wantEq(t, "givenname", prof["givenname"], "Alice")
	wantEq(t, "surname", prof["surname"], "Kaya")
	wantEq(t, "title", prof["title"], "Engineering Lead")
	wantEq(t, "company", prof["company"], "HermesDNS")
	wantEq(t, "department", prof["department"], "Engineering")
	wantEq(t, "office", prof["office"], "Istanbul HQ")
	wantEq(t, "office_phone", prof["office_phone"], "+90 212 555 0101")
	wantEq(t, "mobile_phone", prof["mobile_phone"], "+90 532 555 0102")

	extProf, err := d.SenderProfile("partner@outside.test")
	mustNoErr(t, "external sender profile", err)
	wantEq(t, "ext email", extProf["email"], "partner@outside.test")
	wantEq(t, "ext domain", extProf["domain"], "outside.test")
	wantEq(t, "ext empty name", extProf["name"], "")
}
