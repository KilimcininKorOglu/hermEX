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

func seedRawMessages(t *testing.T, raws []string) (*Server, *testClient, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		if _, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(raw), time.Now().UTC(), 0); err != nil {
			t.Fatal(err)
		}
	}
	mustClose(t, st)
	auth := directory.StaticAccounts{"alice": {Password: "secret", MailboxPath: path}}
	srv := &Server{Auth: auth, Hostname: "mail.test"}
	return srv, dialServer(t, srv), path
}

func TestIMAPMessageLimitCapabilityAndAtomicRejects(t *testing.T) {
	srv, c := startModernExtServer(t, 4)
	if caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " "); strings.Contains(caps, "MESSAGELIMIT=") {
		t.Fatalf("MESSAGELIMIT must not be advertised when 0: %s", caps)
	}
	srv.SetMessageLimit(2)
	if caps := strings.Join(c.mustOK("a1", "CAPABILITY"), " "); !strings.Contains(caps, "MESSAGELIMIT=2") {
		t.Fatalf("CAPABILITY missing MESSAGELIMIT=2: %s", caps)
	}
	c.mustOK("a2", "LOGIN alice secret")
	c.mustOK("a3", "SELECT INBOX")

	// Atomic COPY refusal leaves Archive empty.
	cp := c.do("a4", "UID COPY 1:4 Archive")
	if cp.status != "NO" || !strings.Contains(cp.tagged, "[MESSAGELIMIT 2 3]") {
		t.Fatalf("UID COPY = %s %s, want NO [MESSAGELIMIT 2 3]", cp.status, cp.tagged)
	}
	st := strings.Join(c.mustOK("a5", "STATUS Archive (MESSAGES)"), " ")
	wantContains(t, "Archive remains empty after refused COPY", st, "MESSAGES 0")

	// Atomic MULTIAPPEND refusal appends zero messages.
	msg := "From: a@b\r\nSubject: M\r\n\r\nhi\r\n"
	mustSend(t, c.conn, "a6 APPEND Archive {%d+}\r\n%s {%d+}\r\n%s {%d+}\r\n%s\r\n", len(msg), msg, len(msg), msg, len(msg), msg)
	ap := c.collect("a6")
	if ap.status != "NO" || !strings.Contains(ap.tagged, "[MESSAGELIMIT 2]") {
		t.Fatalf("MULTIAPPEND = %s %s, want NO [MESSAGELIMIT 2]", ap.status, ap.tagged)
	}
	st2 := strings.Join(c.mustOK("a7", "STATUS Archive (MESSAGES)"), " ")
	wantContains(t, "Archive remains empty after refused MULTIAPPEND", st2, "MESSAGES 0")
}

func TestIMAPMessageLimitFetchSearchStoreMoveAndExpunge(t *testing.T) {
	srv, c := startModernExtServer(t, 4)
	srv.SetMessageLimit(2)
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")

	assertMessageLimitFetchAndSearch(t, c)
	assertMessageLimitMutations(t, c)
	assertMessageLimitUnlimitedOps(t, c)
}

func assertMessageLimitFetchAndSearch(t *testing.T, c *testClient) {
	t.Helper()
	assertMessageLimitFetch(t, c)
	assertMessageLimitSearchAndSort(t, c)
}

func assertMessageLimitFetch(t *testing.T, c *testClient) {
	t.Helper()
	fp := c.do("f0", "UID FETCH 1:4 (UID) (PARTIAL -1:-3)")
	if fp.status != "NO" || !strings.Contains(fp.tagged, "[MESSAGELIMIT 2]") {
		t.Fatalf("UID FETCH PARTIAL = %s %s, want NO [MESSAGELIMIT 2]", fp.status, fp.tagged)
	}
	fr := c.do("f1", "UID FETCH 1:4 (UID)")
	if fr.status != "OK" || !strings.Contains(fr.tagged, "[MESSAGELIMIT 2 3]") {
		t.Fatalf("UID FETCH = %s %s, want OK [MESSAGELIMIT 2 3]", fr.status, fr.tagged)
	}
	joined := strings.Join(fr.untagged, "\n")
	if !strings.Contains(joined, "UID 4") || strings.Index(joined, "UID 3") < strings.Index(joined, "UID 4") {
		t.Fatalf("FETCH order must be descending (4 then 3): %s", joined)
	}
}

func assertMessageLimitSearchAndSort(t *testing.T, c *testClient) {
	t.Helper()
	sr := c.do("s1", "UID SEARCH RETURN (SAVE ALL) ALL")
	if sr.status != "OK" || !strings.Contains(sr.tagged, "[MESSAGELIMIT 2 3]") {
		t.Fatalf("UID SEARCH = %s %s, want OK [MESSAGELIMIT 2 3]", sr.status, sr.tagged)
	}
	wantContains(t, "SEARCHRES truncated", strings.Join(c.mustOK("s2", "UID FETCH $ (UID)"), "\n"), "UID 4")
	after := strings.Join(c.mustOK("s3", "UID SEARCH UIDAFTER 2"), " ")
	wantContains(t, "UIDAFTER 2", after, "* SEARCH 3 4")
	before := strings.Join(c.mustOK("s4", "UID SEARCH UIDBEFORE 3"), " ")
	wantContains(t, "UIDBEFORE 3", before, "* SEARCH 1 2")
	if so := c.do("s5", "SORT (DATE) UTF-8 ALL"); so.status != "NO" || !strings.Contains(so.tagged, "[MESSAGELIMIT 2]") {
		t.Fatalf("SORT over limit = %s %s, want NO [MESSAGELIMIT 2]", so.status, so.tagged)
	}
	if th := c.do("s6", "THREAD ORDEREDSUBJECT UTF-8 ALL"); th.status != "NO" || !strings.Contains(th.tagged, "[MESSAGELIMIT 2]") {
		t.Fatalf("THREAD over limit = %s %s, want NO [MESSAGELIMIT 2]", th.status, th.tagged)
	}
}

func assertMessageLimitMutations(t *testing.T, c *testClient) {
	t.Helper()
	// STORE marks highest 2 UIDs (4, 3) only.
	st := c.do("m1", "UID STORE 1:4 +FLAGS (\\Deleted)")
	if st.status != "OK" || !strings.Contains(st.tagged, "[MESSAGELIMIT 2 3]") {
		t.Fatalf("UID STORE = %s %s, want OK [MESSAGELIMIT 2 3]", st.status, st.tagged)
	}
	// MOVE moves highest 2 UIDs (4, 3) to Archive.
	mv := c.do("m2", "UID MOVE 1:4 Archive")
	if mv.status != "OK" || !strings.Contains(mv.tagged, "[MESSAGELIMIT 2 3]") {
		t.Fatalf("UID MOVE = %s %s, want OK [MESSAGELIMIT 2 3]", mv.status, mv.tagged)
	}
}

func assertMessageLimitUnlimitedOps(t *testing.T, c *testClient) {
	t.Helper()
	// Append 3 messages into Archive (Wait: total 5 in Archive, > limit 2) and verify UID EXPUNGE caps while EXPUNGE does not.
	c.mustOK("u1", "SELECT Archive")
	msg := "From: a@b\r\nSubject: D\r\n\r\nhi\r\n"
	for i := range 3 {
		mustSend(t, c.conn, "ua%d APPEND Archive (\\Deleted) {%d+}\r\n%s\r\n", i, len(msg), msg)
		if r := c.collect(fmt.Sprintf("ua%d", i)); r.status != "OK" {
			t.Fatalf("append %d failed: %s", i, r.tagged)
		}
	}
	ue := c.do("u2", "UID EXPUNGE 1:*")
	if ue.status != "OK" || !strings.Contains(ue.tagged, "[MESSAGELIMIT 2 ") {
		t.Fatalf("UID EXPUNGE = %s %s, want OK [MESSAGELIMIT 2 ...]", ue.status, ue.tagged)
	}
	// Regular EXPUNGE MUST NOT impose MESSAGELIMIT (RFC 9738 §3.1).
	ex := c.do("u3", "EXPUNGE")
	if ex.status != "OK" || strings.Contains(ex.tagged, "MESSAGELIMIT") {
		t.Fatalf("EXPUNGE = %s %s, want OK without MESSAGELIMIT", ex.status, ex.tagged)
	}
	// STATUS UNSEEN MUST NOT impose MESSAGELIMIT.
	su := c.do("u4", "STATUS INBOX (UNSEEN)")
	if su.status != "OK" || strings.Contains(su.tagged, "MESSAGELIMIT") {
		t.Fatalf("STATUS UNSEEN = %s %s, want OK without MESSAGELIMIT", su.status, su.tagged)
	}
}

func TestIMAPConvertAndConversions(t *testing.T) {
	latin9 := "From: bob@test\r\n" +
		"Subject: =?ISO-8859-9?Q?T=FCrk=E7e?=\r\n" +
		"Content-Type: text/plain; charset=iso-8859-9\r\n" +
		"Content-Transfer-Encoding: 8bit\r\n\r\n" +
		"Merhaba \xfe\xfd\xf0\r\n"
	htmlMsg := "From: bob@test\r\n" +
		"Subject: HTML\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<style>body{color:red}</style><script>alert(1)</script><p>Hello &amp; <b>world</b></p><table><tr><td>A</td><td>B</td></tr></table>\r\n"
	_, c, _ := seedRawMessages(t, []string{latin9, htmlMsg})

	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	wantContains(t, "CONVERT capability", caps, "CONVERT")
	wantContains(t, "BINARY capability", caps, "BINARY")

	c.mustOK("a1", "LOGIN alice secret")
	convs := strings.Join(c.mustOK("a2", `CONVERSIONS "text/*" "*"`), "\n")
	wantContains(t, "text/plain pair", convs, `* CONVERSION "text/plain" "text/plain" ("charset" "unknown-character-replacement")`)
	wantContains(t, "text/html->plain pair", convs, `* CONVERSION "text/html" "text/plain" ("charset" "unknown-character-replacement")`)
	if empty := c.mustOK("a3", `CONVERSIONS "image/png" "text/plain"`); len(empty) != 0 {
		t.Fatalf("expected no image/png->text/plain conversions, got %v", empty)
	}

	c.mustOK("a4", "SELECT INBOX")
	assertConvertCharsetAndErrors(t, c)
	assertConvertHTMLAndHeaders(t, c)
}

func assertConvertCharsetAndErrors(t *testing.T, c *testClient) {
	t.Helper()
	// ISO-8859-9 -> UTF-8 transcodes Turkish characters cleanly.
	r1 := c.do("c1", `UID CONVERT 1 ("text/plain" ("charset" "utf-8")) (BINARY[1] BODYPARTSTRUCTURE[1])`)
	if r1.status != "OK" {
		t.Fatalf("ISO-8859-9 -> UTF-8 failed: %s %s", r1.status, r1.tagged)
	}
	u1 := strings.Join(r1.untagged, "\n")
	wantContains(t, "UID first", u1, "(UID 1 BODYPARTSTRUCTURE[1]")
	wantContains(t, "UTF-8 output", u1, "Merhaba şığ")

	// Unrepresentable chars to us-ascii without replacement return ERROR BADPARAMETERS.
	r2 := c.do("c2", `UID CONVERT 1 ("text/plain" ("charset" "us-ascii")) BINARY[1]`)
	if r2.status != "NO" || !strings.Contains(strings.Join(r2.untagged, "\n"), "BADPARAMETERS") {
		t.Fatalf("us-ascii without replacement = %+v, want NO with BADPARAMETERS", r2)
	}
	// With unknown-character-replacement it succeeds.
	r3 := c.do("c3", `UID CONVERT 1 ("text/plain" ("charset" "us-ascii" "unknown-character-replacement" "?")) BINARY[1]`)
	if r3.status != "OK" || !strings.Contains(strings.Join(r3.untagged, "\n"), "Merhaba ???") {
		t.Fatalf("us-ascii with replacement = %+v, want OK with ???", r3)
	}
	// Replacement over 4 bytes fails per RFC 5259 §9.
	r4 := c.do("c4", `UID CONVERT 1 ("text/plain" ("charset" "us-ascii" "unknown-character-replacement" "12345")) BINARY[1]`)
	if r4.status != "NO" || !strings.Contains(strings.Join(r4.untagged, "\n"), "BADPARAMETERS") {
		t.Fatalf("oversized replacement = %+v, want NO with BADPARAMETERS", r4)
	}
	// CONVERT must NOT set \Seen.
	flags := strings.Join(c.mustOK("c5", "UID FETCH 1 (FLAGS)"), " ")
	wantNotContains(t, "CONVERT must not set Seen", flags, `\Seen`)
}

func assertConvertHTMLAndHeaders(t *testing.T, c *testClient) {
	t.Helper()
	assertConvertHTMLPart(t, c)
	assertConvertHeaderWords(t, c)
}

func assertConvertHTMLPart(t *testing.T, c *testClient) {
	t.Helper()
	bs := strings.Join(c.mustOK("h0", "UID FETCH 2 (BODYSTRUCTURE)"), " ")
	part := "1"
	if strings.Contains(strings.ToUpper(bs), `("TEXT" "PLAIN"`) && strings.Contains(strings.ToUpper(bs), `("TEXT" "HTML"`) {
		part = "2"
	}
	r1 := c.do("h1", fmt.Sprintf(`UID CONVERT 2 (NIL) (AVAILABLECONVERSIONS[%s] BINARY.SIZE[%s] BODYPARTSTRUCTURE[%s] BINARY[%s])`, part, part, part, part))
	if r1.status != "OK" {
		t.Fatalf("HTML default convert (part %s, bs=%s) failed: %s %s", part, bs, r1.status, r1.tagged)
	}
	u1 := strings.Join(r1.untagged, "\n")
	wantContains(t, "available conversions", u1, fmt.Sprintf(`AVAILABLECONVERSIONS[%s] ("text/plain" "text/html")`, part))
	wantContains(t, "html plain text", u1, "Hello & world")
	wantNotContains(t, "script stripped", u1, "alert(1)")
	wantNotContains(t, "style stripped", u1, "color:red")

	r2 := c.do("h2", fmt.Sprintf(`UID CONVERT 2 ("text/plain" ("charset" "utf-8")) BINARY[%s]<0.5>`, part))
	if r2.status != "OK" || !strings.Contains(strings.Join(r2.untagged, "\n"), "Hello") {
		t.Fatalf("partial convert = %+v, want Hello", r2)
	}
}

func assertConvertHeaderWords(t *testing.T, c *testClient) {
	t.Helper()
	r3 := c.do("h3", `UID CONVERT 1 (NIL ("CHARSET" "utf-8")) BODY[HEADER]`)
	if r3.status != "OK" || !strings.Contains(strings.Join(r3.untagged, "\n"), "=?UTF-8?Q?") {
		t.Fatalf("header convert = %+v, want =?UTF-8?Q?", r3)
	}
	r4 := c.do("h4", `UID CONVERT 1 (NIL) BODY[HEADER]`)
	if r4.status != "NO" || !strings.Contains(strings.Join(r4.untagged, "\n"), "MISSINGPARAMETERS") {
		t.Fatalf("header missing charset = %+v, want NO MISSINGPARAMETERS", r4)
	}
	r5 := c.do("h5", `UID CONVERT 1 ("text/plain" ("CHARSET" "utf-8")) BODY[HEADER]`)
	if r5.status != "NO" || !strings.Contains(strings.Join(r5.untagged, "\n"), "BADPARAMETERS") {
		t.Fatalf("header non-NIL target = %+v, want NO BADPARAMETERS", r5)
	}
}

func TestIMAPLanguageAndComparator(t *testing.T) {
	m1 := "From: alice@test\r\nSubject: =?UTF-8?Q?Caf=C3=A9?=\r\n\r\nAlpha\r\n"
	m2 := "From: bob@test\r\nSubject: banana\r\n\r\nalpha\r\n"
	m3 := "From: carol@test\r\nSubject: Banana\r\n\r\nALPHA\r\n"
	_, c, _ := seedRawMessages(t, []string{m1, m2, m3})

	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	wantContains(t, "LANGUAGE capability", caps, "LANGUAGE")
	wantContains(t, "I18NLEVEL=2 capability", caps, "I18NLEVEL=2")

	// Pre-auth enumeration and rejection.
	enum := strings.Join(c.mustOK("l0", "LANGUAGE"), " ")
	wantContains(t, "supported languages", enum, "* LANGUAGE (EN TR i-default)")
	if bad := c.do("l1", "LANGUAGE fr-FR"); bad.status != "NO" {
		t.Fatalf("unsupported language = %+v, want NO", bad)
	}

	c.mustOK("a1", "LOGIN alice secret")
	tr := c.do("l2", "LANGUAGE tr-TR")
	if tr.status != "OK" || !strings.Contains(tr.tagged, "Türkçe") {
		t.Fatalf("LANGUAGE tr-TR = %+v, want Turkish OK", tr)
	}
	trOut := strings.Join(tr.untagged, "\n")
	wantContains(t, "LANGUAGE TR untagged", trOut, "* LANGUAGE (TR)")
	wantContains(t, "NAMESPACE TRANSLATION", trOut, `"TRANSLATION"`)

	def := c.do("l3", `LANGUAGE "default"`)
	if def.status != "OK" || !strings.Contains(strings.Join(def.untagged, "\n"), "* LANGUAGE (i-default)") {
		t.Fatalf("LANGUAGE default = %+v, want i-default", def)
	}

	assertComparatorBehavior(t, c)
}

func assertComparatorBehavior(t *testing.T, c *testClient) {
	t.Helper()
	comp := strings.Join(c.mustOK("p0", "COMPARATOR"), " ")
	wantContains(t, "default comparator", comp, "* COMPARATOR i;unicode-casemap")
	if bad := c.do("p1", `COMPARATOR "xx;unknown"`); bad.status != "NO" || !strings.Contains(bad.tagged, "[BADCOMPARATOR]") {
		t.Fatalf("bad comparator = %+v, want NO [BADCOMPARATOR]", bad)
	}
	wild := strings.Join(c.mustOK("p2", `COMPARATOR "i;*"`), " ")
	wantContains(t, "wildcard comparator match", wild, "i;unicode-casemap (i;unicode-casemap i;ascii-casemap i;octet)")

	c.mustOK("s0", "SELECT INBOX")
	// RFC 2047 UTF-8 encoded subject matches case-insensitively under i;unicode-casemap.
	uSearch := strings.Join(c.mustOK("s1", `UID SEARCH CHARSET UTF-8 SUBJECT "café"`), " ")
	wantContains(t, "unicode-casemap SEARCH", uSearch, "* SEARCH 1")

	// Under i;octet, search is case-sensitive so only UID 2 ("alpha") matches.
	c.mustOK("p3", `COMPARATOR "i;octet"`)
	oSearch := strings.Join(c.mustOK("s2", `UID SEARCH BODY "alpha"`), " ")
	if !strings.Contains(oSearch, "* SEARCH 2") || strings.Contains(oSearch, "1") || strings.Contains(oSearch, "3") {
		t.Fatalf("i;octet BODY search = %q, want only UID 2", oSearch)
	}
	// Under i;octet, SORT (SUBJECT) places "Banana" (0x42) before "Café" (0x43) before "banana" (0x62).
	oSort := strings.Join(c.mustOK("s3", "UID SORT (SUBJECT) UTF-8 ALL"), " ")
	wantContains(t, "i;octet SORT order", oSort, "* SORT 3 1 2")
}
