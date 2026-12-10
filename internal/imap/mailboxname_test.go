package imap

import (
	"fmt"
	"strings"
	"testing"

	"hermex/internal/objectstore"
)

// injected is a mailbox name carrying a real CRLF plus a complete forged
// untagged response. Rendered inside a quoted string it becomes an extra
// protocol line in the client's parse stream.
const injected = "x\r\n* BAD forged\r\n"

// TestCreateRefusesAControlCharacterInAMailboxName proves the folder tree never
// takes a name that would break the response framing. A literal argument carries
// raw octets, so CREATE is the door a CR or LF walks through.
func TestCreateRefusesAControlCharacterInAMailboxName(t *testing.T) {
	c := startServer(t).client
	c.mustOK("a1", "LOGIN alice secret")

	mustSend(c.t, c.conn, "a2 CREATE {%d}\r\n", len(injected))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("CREATE continuation = %q, want +", cont)
	}
	mustSend(c.t, c.conn, "%s\r\n", injected)
	if r := c.collect("a2"); r.status != "NO" {
		t.Errorf("CREATE with an embedded CRLF = %s, want NO", r.status)
	}

	// The name is not in the tree, so nothing renders it later either.
	for _, l := range c.mustOK("a3", `LIST "" *`) {
		if strings.Contains(l, "forged") {
			t.Errorf("the refused name still appears in LIST: %q", l)
		}
	}
}

// TestMailboxSafeRefusesEveryControlCharacter takes CTL from RFC 3501 section 9
// (%x00-1F / %x7F), which ASTRING-CHAR excludes: every one of them, not only CR
// and LF, is refused, and printable names including 8-bit text pass.
func TestMailboxSafeRefusesEveryControlCharacter(t *testing.T) {
	for _, bad := range []string{"a\x00b", "a\tb", "a\x1fb", "a\x7fb", "a\rb", "a\nb"} {
		if mailboxSafe(bad) {
			t.Errorf("mailboxSafe(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"Work", "Work/2026", "Arşiv", "a b", "~x"} {
		if !mailboxSafe(good) {
			t.Errorf("mailboxSafe(%q) = false, want true", good)
		}
	}
}

// TestRenameRefusesAControlCharacterInAMailboxName covers the second door into
// the folder tree.
func TestRenameRefusesAControlCharacterInAMailboxName(t *testing.T) {
	c := startServer(t).client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "CREATE plain")

	mustSend(c.t, c.conn, "a3 RENAME plain {%d}\r\n", len(injected))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("RENAME continuation = %q, want +", cont)
	}
	mustSend(c.t, c.conn, "%s\r\n", injected)
	if r := c.collect("a3"); r.status != "NO" {
		t.Errorf("RENAME to a name with an embedded CRLF = %s, want NO", r.status)
	}

	// Refused RENAME leaves plain in place and nothing forged in LIST.
	list := strings.Join(c.mustOK("a4", `LIST "" *`), "\n")
	wantContains(t, "LIST after refused RENAME", list, `"plain"`)
	wantNotContains(t, "LIST after refused RENAME", list, "forged")
}

// TestAStoredControlCharacterNameGoesOutAsALiteral covers the name IMAP did not
// create: every other protocol writes to the same folder tree, so the renderer
// must stay safe on its own. A quoted string cannot carry a CRLF, so the name is
// sent as a length-prefixed literal and the client reads it as data rather than
// parsing the forged line inside it.
func TestAStoredControlCharacterNameGoesOutAsALiteral(t *testing.T) {
	ts := startServer(t)
	c := ts.client
	st, err := objectstore.Open(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	mustCreateFolder(t, st, injected)
	mustClose(t, st)

	c.mustOK("a1", "LOGIN alice secret")
	lines := c.mustOK("a2", `LIST "" *`)

	var listing string
	for _, l := range lines {
		if strings.Contains(l, "forged") {
			listing = l
		}
	}
	if listing == "" {
		t.Fatalf("the stored folder never appeared in LIST: %v", lines)
	}
	// c.line inlines a literal, so the forged text is present either way; what
	// proves the fix is the {n} framing that told the client to read it as data.
	if !strings.Contains(listing, fmt.Sprintf("{%d}", len(injected))) {
		t.Errorf("LIST line = %q, want the name framed as a literal", listing)
	}
	// A quoted rendering would end the line at the name's own CR, leaving the rest
	// of the folder name behind as its own untagged response.
	for _, l := range lines {
		if strings.HasPrefix(l, "* BAD") {
			t.Errorf("an injected untagged response reached the client: %q", l)
		}
	}
}

func TestModifiedUTF7AndSafeUTF8RoundTrip(t *testing.T) {
	samples := []struct {
		utf8  string
		mutf7 string
	}{
		{"INBOX", "INBOX"},
		{"Arşiv", "Ar&AV8-iv"},
		{"Önemli/Şirket", "&ANY-nemli/&AV4-irket"},
		{"R&D", "R&-D"},
	}
	for _, s := range samples {
		enc := encodeMUTF7(s.utf8)
		if enc != s.mutf7 {
			t.Errorf("encodeMUTF7(%q) = %q, want %q", s.utf8, enc, s.mutf7)
		}
		dec, err := decodeMUTF7(enc)
		if err != nil || dec != s.utf8 {
			t.Errorf("decodeMUTF7(%q) = (%q, %v), want %q", enc, dec, err, s.utf8)
		}
	}
	if dec, err := decodeMUTF7("&broken"); err == nil {
		t.Errorf("decodeMUTF7 unterminated = (%q, nil), want error", dec)
	}
	for _, bad := range []string{"\xc3\x28", "a\x80b", "a\u2028b", "a\u2029b", "a\nb"} {
		if mailboxSafeUTF8(bad) {
			t.Errorf("mailboxSafeUTF8(%q) = true, want false", bad)
		}
	}
}
