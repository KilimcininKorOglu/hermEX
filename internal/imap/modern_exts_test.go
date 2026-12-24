package imap

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func startModernExtServer(t *testing.T, count int) (*Server, *testClient) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= count; i++ {
		raw := fmt.Sprintf("From: bob@test\r\nTo: alice@test\r\nSubject: Ext %d\r\nMessage-ID: <ext-%d@test>\r\n\r\nbody %d\r\n", i, i, i)
		if _, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(raw), time.Now().UTC(), 0); err != nil {
			t.Fatal(err)
		}
	}
	mustClose(t, st)
	auth := directory.StaticAccounts{"alice": {Password: "secret", MailboxPath: path}}
	srv := &Server{Auth: auth, Hostname: "mail.test"}
	return srv, dialServer(t, srv)
}

func TestIMAPLiteralMinusCapabilityAndReject(t *testing.T) {
	srv, c := startModernExtServer(t, 0)
	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	for _, want := range []string{"UIDONLY", "INPROGRESS", "LIST-MYRIGHTS", "LITERAL-"} {
		if !strings.Contains(caps, want) {
			t.Fatalf("CAPABILITY missing %s: %s", want, caps)
		}
	}
	if strings.Contains(caps, "LITERAL+") {
		t.Fatalf("CAPABILITY must not advertise LITERAL+ alongside LITERAL-: %s", caps)
	}
	c.mustOK("a1", "LOGIN alice secret")

	// RFC 7888 section 5: 4096-byte non-sync literal succeeds under LITERAL-.
	body4096 := strings.Repeat("a", 4096)
	mustSend(t, c.conn, "a2 APPEND Drafts {%d+}\r\n%s\r\n", len(body4096), body4096)
	if r := c.collect("a2"); r.status != "OK" {
		t.Fatalf("4096-byte non-sync APPEND = %s %s, want OK", r.status, r.tagged)
	}

	// 4097-byte non-sync APPEND receives tagged BAD [TOOBIG] and keeps connection open.
	body4097 := strings.Repeat("b", 4097)
	mustSend(t, c.conn, "a3 APPEND Drafts {%d+}\r\n%s\r\n", len(body4097), body4097)
	r3 := c.collect("a3")
	if r3.status != "BAD" || !strings.Contains(r3.tagged, "[TOOBIG]") {
		t.Fatalf("4097-byte non-sync APPEND = %s %s, want BAD [TOOBIG]", r3.status, r3.tagged)
	}
	c.mustOK("a4", "NOOP")

	// Switching to LITERAL+ removes LITERAL- and allows 4097-byte non-sync APPEND.
	srv.SetLiteralPlus(true)
	capsPlus := strings.Join(c.mustOK("a5", "CAPABILITY"), " ")
	if !strings.Contains(capsPlus, "LITERAL+") || strings.Contains(capsPlus, "LITERAL-") {
		t.Fatalf("LITERAL+ toggle CAPABILITY = %s, want LITERAL+ only", capsPlus)
	}
	mustSend(t, c.conn, "a6 APPEND Drafts {%d+}\r\n%s\r\n", len(body4097), body4097)
	if r6 := c.collect("a6"); r6.status != "OK" {
		t.Fatalf("4097-byte APPEND under LITERAL+ = %s %s, want OK", r6.status, r6.tagged)
	}
}

func TestIMAPLiteralMinusNonAppendReturnsByeTooBig(t *testing.T) {
	_, c := startModernExtServer(t, 0)
	c.mustOK("a1", "LOGIN alice secret")
	mustSend(t, c.conn, "a2 NOOP {4097+}\r\n")
	line := c.line()
	if !strings.HasPrefix(line, "* BYE [TOOBIG]") {
		t.Fatalf("non-APPEND oversized non-sync literal = %q, want * BYE [TOOBIG]", line)
	}
}

func TestIMAPListMyRights(t *testing.T) {
	_, c := startModernExtServer(t, 0)
	c.mustOK("a1", "LOGIN alice secret")
	lines := c.mustOK("a2", `LIST "" "%" RETURN (MYRIGHTS)`)
	inboxListIdx, inboxRightsIdx := -1, -1
	for i, l := range lines {
		if strings.HasPrefix(l, "* LIST ") && strings.Contains(l, `"INBOX"`) {
			inboxListIdx = i
		}
		if strings.HasPrefix(l, "* MYRIGHTS ") && strings.Contains(l, `"INBOX"`) {
			inboxRightsIdx = i
			want := rightsToACL(mapi.RightsAll)
			if !strings.HasSuffix(l, " "+want) {
				t.Fatalf("INBOX MYRIGHTS = %q, want suffix %q", l, want)
			}
		}
	}
	if inboxListIdx < 0 || inboxRightsIdx <= inboxListIdx {
		t.Fatalf("expected MYRIGHTS after LIST for INBOX: %v", lines)
	}
}

func extractUIDValidity(selLines string) string {
	for _, line := range strings.Split(selLines, "\n") {
		if rest, ok := strings.CutPrefix(line, "* OK [UIDVALIDITY "); ok {
			if uv, _, found := strings.Cut(rest, "]"); found {
				return strings.TrimSpace(uv)
			}
		}
	}
	return "1"
}

func assertReplyContainsOnly(t *testing.T, label, got, want, forbid string) {
	t.Helper()
	if !strings.Contains(got, want) || strings.Contains(got, forbid) {
		t.Fatalf("%s = %q, want %q without %q", label, got, want, forbid)
	}
}

func TestIMAPUIDOnlyRejectsSequenceCommandsAndCriteria(t *testing.T) {
	_, c := startModernExtServer(t, 3)
	c.mustOK("a1", "LOGIN alice secret")
	en := strings.Join(c.mustOK("a2", "ENABLE UIDONLY"), " ")
	if !strings.Contains(en, "UIDONLY") {
		t.Fatalf("ENABLE UIDONLY = %q, want UIDONLY", en)
	}
	selLines := strings.Join(c.mustOK("a3", "SELECT INBOX"), "\n")
	uv := extractUIDValidity(selLines)

	for i, cmd := range []string{
		"FETCH 1:* (UID)",
		"STORE 1 +FLAGS (\\Seen)",
		"SEARCH ALL",
		"SORT (DATE) UTF-8 ALL",
		"THREAD ORDEREDSUBJECT UTF-8 ALL",
		"COPY 1 Archive",
		"MOVE 1 Archive",
		"REPLACE 1 Drafts x",
		"UID SEARCH 1",
		"UID SEARCH (1:2)",
		"UID SEARCH NOT 1",
		"UID SORT (DATE) UTF-8 1",
		"SELECT INBOX (QRESYNC (" + uv + " 1 1 (1:1 1:1)))",
	} {
		tag := fmt.Sprintf("r%d", i)
		r := c.do(tag, cmd)
		if r.status != "BAD" || !strings.Contains(r.tagged, "[UIDREQUIRED]") {
			t.Errorf("%s = %s %s, want BAD [UIDREQUIRED]", cmd, r.status, r.tagged)
		}
	}
}

func TestIMAPUIDOnlyEmitsUIDFetchAndVanished(t *testing.T) {
	_, c := startModernExtServer(t, 3)
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "ENABLE UIDONLY")
	c.mustOK("a3", "SELECT INBOX")

	if srch := strings.Join(c.mustOK("a4", "UID SEARCH UID 1:*"), " "); !strings.Contains(srch, "1 2 3") {
		t.Fatalf("UID SEARCH UID 1:* = %q, want 1 2 3", srch)
	}
	fetch := strings.Join(c.mustOK("a5", "UID FETCH 1:2 (FLAGS)"), "\n")
	assertReplyContainsOnly(t, "UID FETCH under UIDONLY", fetch, "* 1 UIDFETCH (", " FETCH (")
	store := strings.Join(c.mustOK("a6", "UID STORE 1 +FLAGS (\\Deleted)"), "\n")
	assertReplyContainsOnly(t, "UID STORE under UIDONLY", store, "* 1 UIDFETCH (", " FETCH (")
	exp := strings.Join(c.mustOK("a7", "EXPUNGE"), "\n")
	assertReplyContainsOnly(t, "EXPUNGE under UIDONLY", exp, "* VANISHED 1", " EXPUNGE")
	mv := strings.Join(c.mustOK("a8", "UID MOVE 2 Archive"), "\n")
	assertReplyContainsOnly(t, "UID MOVE under UIDONLY", mv, "* VANISHED 2", " EXPUNGE")
	repl := sendReplace(c, "a9", "UID REPLACE 3 INBOX", "From: a@b\r\nSubject: R\r\n\r\nhi\r\n")
	assertReplyContainsOnly(t, "UID REPLACE under UIDONLY", strings.Join(repl.untagged, "\n"), "* VANISHED 3", " EXPUNGE")
}

func TestIMAPInProgressNotifications(t *testing.T) {
	if got := formatInProgressTag(""); got != "NIL" {
		t.Fatalf("empty tag = %q, want NIL", got)
	}
	if got := formatInProgressTag("a]1"); got != "NIL" {
		t.Fatalf("tag with ] = %q, want NIL", got)
	}
	if got := formatInProgressTag("A01"); got != `"A01"` {
		t.Fatalf("normal tag = %q, want \"A01\"", got)
	}

	srv, c := startModernExtServer(t, 3)
	srv.SetInProgressInterval(time.Nanosecond)
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")

	for _, cmd := range []struct {
		tag  string
		line string
	}{
		{"f1", "UID FETCH 1:3 (FLAGS)"},
		{"s1", "UID STORE 1:3 +FLAGS (\\Seen)"},
		{"q1", "UID SEARCH ALL"},
		{"o1", "SORT (DATE) UTF-8 ALL"},
		{"t1", "THREAD ORDEREDSUBJECT UTF-8 ALL"},
		{"e1", "ESEARCH IN (PERSONAL) RETURN (COUNT) ALL"},
		{"c1", "UID COPY 1:3 Archive"},
	} {
		r := c.do(cmd.tag, cmd.line)
		if r.status != "OK" {
			t.Fatalf("%s failed: %s %s", cmd.line, r.status, r.tagged)
		}
		if strings.Contains(r.tagged, "INPROGRESS") {
			t.Fatalf("%s leaked INPROGRESS in tagged reply: %s", cmd.line, r.tagged)
		}
		joined := strings.Join(r.untagged, "\n")
		want := fmt.Sprintf(`* OK [INPROGRESS ("%s" `, cmd.tag)
		if !strings.Contains(joined, want) {
			t.Errorf("%s missing %q in untagged: %s", cmd.line, want, joined)
		}
	}
}
