package imap

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestIMAPCapabilitiesAndArchiveSpecialUse(t *testing.T) {
	c := startServer(t).client
	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	want := []string{
		"IMAP4rev1", "IMAP4rev2", "UTF8=ACCEPT", "OBJECTID",
		"SAVEDATE", "PREVIEW", "STATUS=SIZE", "LIST-EXTENDED",
		"LIST-STATUS", "APPENDLIMIT=", "PARTIAL", "SEARCHRES", "RIGHTS=texk",
		"NOTIFY", "MULTISEARCH", "REPLACE",
	}
	for _, w := range want {
		if !strings.Contains(caps, w) {
			t.Errorf("CAPABILITY missing %q: %s", w, caps)
		}
	}

	c.mustOK("a1", "LOGIN alice secret")
	su := strings.Join(c.mustOK("a2", `LIST (SPECIAL-USE) "" "*"`), "\n")
	if !strings.Contains(su, `\Archive`) || !strings.Contains(su, `"Archive"`) {
		t.Errorf("LIST (SPECIAL-USE) missing \\Archive: %s", su)
	}
}

func TestIMAP4rev2EnableSelectAndSearch(t *testing.T) {
	c := startServer(t).client
	c.mustOK("a1", "LOGIN alice secret")

	en := strings.Join(c.mustOK("a2", "ENABLE IMAP4rev2"), "\n")
	wantContains(t, "ENABLED", en, "* ENABLED IMAP4rev2")

	sel := strings.Join(c.mustOK("a3", "SELECT INBOX"), "\n")
	wantContains(t, "rev2 SELECT LIST", sel, `* LIST (`)
	wantContains(t, "rev2 SELECT MAILBOXID", sel, `[MAILBOXID (`)
	wantNotContains(t, "rev2 SELECT omits RECENT", sel, "RECENT")
	wantNotContains(t, "rev2 SELECT omits UNSEEN", sel, "[UNSEEN ")

	sel2 := strings.Join(c.mustOK("a4", `SELECT "Sent Items"`), "\n")
	wantContains(t, "rev2 re-SELECT emits CLOSED", sel2, "[CLOSED]")

	srch := strings.Join(c.mustOK("a5", "SEARCH ALL"), "\n")
	wantContains(t, "rev2 default ESEARCH", srch, "* ESEARCH (TAG ")

	badCS := c.do("a6", "SEARCH CHARSET ISO-8859-9 ALL")
	if badCS.status != "NO" || !strings.Contains(badCS.tagged, "[BADCHARSET") {
		t.Errorf("rev2 unsupported charset = %+v, want NO [BADCHARSET]", badCS)
	}
	c.mustOK("a7", "SEARCH CHARSET UTF-8 ALL")
}

func TestIMAPUTF8AcceptAndModifiedUTF7(t *testing.T) {
	c := startServer(t).client
	c.mustOK("a1", "LOGIN alice secret")

	// Before ENABLE UTF8=ACCEPT: create with UTF-8/mUTF-7, output must be mUTF-7.
	tagLine := c.taggedLine("a2", `CREATE "Ar&AV8-iv"`)
	wantContains(t, "CREATE MAILBOXID", tagLine, "[MAILBOXID (F")

	listRev1 := strings.Join(c.mustOK("a3", `LIST "" "Ar*"`), "\n")
	wantContains(t, "mUTF-7 LIST before ENABLE", listRev1, `"Ar&AV8-iv"`)

	// Strict RFC 6855 §3: SEARCH CHARSET rejected with BAD after ENABLE UTF8=ACCEPT (rev1).
	en := strings.Join(c.mustOK("a4", "ENABLE UTF8=ACCEPT"), "\n")
	wantContains(t, "ENABLED UTF8=ACCEPT", en, "* ENABLED UTF8=ACCEPT")

	listUTF8 := strings.Join(c.mustOK("a5", `LIST "" "Ar*"`), "\n")
	wantContains(t, "raw UTF-8 LIST after ENABLE", listUTF8, `"Arşiv"`)

	c.mustOK("a5s", "SELECT INBOX")
	if bad := c.do("a6", "SEARCH CHARSET UTF-8 ALL"); bad.status != "BAD" {
		t.Errorf("SEARCH CHARSET with UTF8=ACCEPT = %+v, want BAD", bad)
	}

	rawMsg := "From: alice@test\r\nSubject: UTF8\r\n\r\nMerhaba Dünya\r\n"
	mustSend(c.t, c.conn, "a7 APPEND INBOX UTF8 (~{%d}\r\n", len(rawMsg))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("APPEND UTF8 continuation = %q, want +", cont)
	}
	mustSend(c.t, c.conn, "%s)\r\n", rawMsg)
	if res := c.collectTagged("a7"); !strings.Contains(res, "a7 OK") {
		t.Errorf("APPEND UTF8 = %q, want OK", res)
	}
}

func TestIMAPObjectIDSaveDateAndPreview(t *testing.T) {
	ts := startServer(t)
	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")

	// Send an explicit message with a past INTERNALDATE and verify SAVEDATE vs EMAILID vs PREVIEW.
	msg := "From: alice@test\r\nSubject: ExtTest\r\nMessage-ID: <ext1@test>\r\n\r\nHello preview text here\r\n"
	mustSend(c.t, c.conn, "a2 APPEND INBOX (\\Seen) \"01-Jan-2021 12:00:00 +0000\" {%d}\r\n", len(msg))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("APPEND continuation = %q, want +", cont)
	}
	mustSend(c.t, c.conn, "%s\r\n", msg)
	appendTag := c.collectTagged("a2")
	wantContains(c.t, "APPENDUID", appendTag, "[APPENDUID ")

	c.mustOK("a3", "SELECT INBOX")
	fetched := strings.Join(c.mustOK("a4", "UID FETCH * (EMAILID THREADID SAVEDATE PREVIEW)"), "\n")
	wantContains(t, "EMAILID", fetched, "EMAILID (M")
	wantContains(c.t, "SAVEDATE not nil", fetched, fmt.Sprintf("SAVEDATE \"%02d-", time.Now().UTC().Day()))
	wantContains(t, "PREVIEW", fetched, "Hello preview text here")
	wantNotContains(c.t, "SAVEDATE not backdated", fetched, "01-Jan-2021")

	// Extract EMAILID for COPY preservation and SEARCH EMAILID checks.
	emailID := extractParenValue(fetched, "EMAILID (")
	if emailID == "" {
		t.Fatalf("could not extract EMAILID from %q", fetched)
	}
	c.mustOK("a5", "CREATE DestFolder")
	c.mustOK("a6", "UID COPY * DestFolder")
	c.mustOK("a7", "SELECT DestFolder")
	copiedFetch := strings.Join(c.mustOK("a8", "UID FETCH 1 (EMAILID)"), "\n")
	wantContains(c.t, "copied EMAILID preserved", copiedFetch, "EMAILID ("+emailID+")")

	srchEmail := strings.Join(c.mustOK("a9", "UID SEARCH EMAILID "+emailID), "\n")
	wantContains(c.t, "SEARCH EMAILID", srchEmail, "* SEARCH 1")

	srchSup := strings.Join(c.mustOK("a10", "UID SEARCH SAVEDATESUPPORTED"), "\n")
	wantContains(c.t, "SEARCH SAVEDATESUPPORTED", srchSup, "* SEARCH 1")

	today := time.Now().UTC().Format("2-Jan-2006")
	srchOn := strings.Join(c.mustOK("a11", "UID SEARCH SAVEDON "+today), "\n")
	wantContains(c.t, "SEARCH SAVEDON", srchOn, "* SEARCH 1")

	// RENAME keeps MAILBOXID stable (RFC 8474 §4).
	stBefore := strings.Join(c.mustOK("a12", "STATUS DestFolder (MAILBOXID)"), "\n")
	mboxIDBefore := extractParenValue(stBefore, "MAILBOXID (")
	c.mustOK("a13", "RENAME DestFolder DestRenamed")
	stAfter := strings.Join(c.mustOK("a14", "STATUS DestRenamed (MAILBOXID)"), "\n")
	wantContains(c.t, "MAILBOXID stable across rename", stAfter, "MAILBOXID ("+mboxIDBefore+")")
}

func extractParenValue(line, prefix string) string {
	parts := strings.SplitN(line, prefix, 2)
	if len(parts) < 2 {
		return ""
	}
	endParts := strings.SplitN(parts[1], ")", 2)
	if len(endParts) < 2 {
		return ""
	}
	return endParts[0]
}

func TestIMAPPreviewLazyAndLegacyFallback(t *testing.T) {
	ts := startServer(t)
	st, err := objectstore.Open(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: a@test\r\nSubject: Empty\r\n\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")
	lazy := strings.Join(c.mustOK("a3", fmt.Sprintf("UID FETCH %d (PREVIEW (LAZY))", info.UID)), "\n")
	wantContains(c.t, "PREVIEW (LAZY) NIL when empty", lazy, "PREVIEW NIL")

	eager := strings.Join(c.mustOK("a4", fmt.Sprintf("UID FETCH %d (PREVIEW)", info.UID)), "\n")
	wantContains(c.t, "non-LAZY PREVIEW returns empty string", eager, `PREVIEW ""`)
}

func TestIMAPListExtendedStatusSizeAndAppendLimit(t *testing.T) {
	path := seededMailbox(t)
	srv := &Server{
		Auth:     directory.StaticAccounts{"alice": {Password: "secret", MailboxPath: path}},
		Hostname: "mail.test",
	}
	srv.SetMaxLiteralSize(512)
	c := dialServer(t, srv)

	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	wantContains(t, "dynamic APPENDLIMIT", caps, "APPENDLIMIT=512")

	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "CREATE Work/Q1")
	c.mustOK("a3", "SUBSCRIBE Work/Q1")
	c.mustOK("a3u", "UNSUBSCRIBE Work")

	st := strings.Join(c.mustOK("a4", "STATUS INBOX (MESSAGES SIZE DELETED APPENDLIMIT MAILBOXID)"), "\n")
	wantContains(t, "STATUS APPENDLIMIT", st, "APPENDLIMIT 512")
	wantContains(c.t, "STATUS SIZE", st, "SIZE ")
	wantContains(c.t, "STATUS DELETED", st, "DELETED 0")
	wantContains(c.t, "STATUS MAILBOXID", st, "MAILBOXID (F")

	// Multi-pattern + RETURN (STATUS ...).
	ext := strings.Join(c.mustOK("a5", `LIST "" ("INBOX" "Archive") RETURN (STATUS (MESSAGES SIZE))`), "\n")
	wantContains(c.t, "LIST-EXTENDED INBOX", ext, `"INBOX"`)
	wantContains(c.t, "LIST-EXTENDED Archive", ext, `"Archive"`)
	wantContains(c.t, "LIST-STATUS SIZE", ext, `* STATUS "INBOX" (MESSAGES `)

	// RFC 5258 + 5819: RECURSIVEMATCH parent emits ("CHILDINFO" ("SUBSCRIBED")) and MUST NOT emit STATUS for unsubscribed parent.
	rec := strings.Join(c.mustOK("a6", `LIST (SUBSCRIBED RECURSIVEMATCH) "" "%" RETURN (STATUS (MESSAGES))`), "\n")
	wantContains(t, "RECURSIVEMATCH CHILDINFO", rec, `("CHILDINFO" ("SUBSCRIBED"))`)
	wantNotContains(t, "no STATUS on RECURSIVEMATCH-only parent", rec, `* STATUS "Work"`)

	if bad := c.do("a7", `LIST (RECURSIVEMATCH) "" "*"`); bad.status != "BAD" {
		t.Errorf("RECURSIVEMATCH without base opt = %+v, want BAD", bad)
	}
	extEmpty := c.mustOK("a8", `LIST () "" ""`)
	if len(extEmpty) != 0 {
		t.Errorf("extended LIST () \"\" \"\" = %v, want no delimiter line", extEmpty)
	}

	// Synchronizing APPEND exceeding 512 returns NO [TOOBIG] without disconnecting.
	mustSend(c.t, c.conn, "a9 APPEND INBOX {600}\r\n")
	tooBig := c.collectTagged("a9")
	if !strings.Contains(tooBig, "NO [TOOBIG]") {
		t.Errorf("oversize sync APPEND = %q, want NO [TOOBIG]", tooBig)
	}
	c.mustOK("a10", "NOOP")
}

func TestIMAPPartialAndSearchRes(t *testing.T) {
	ts := startServer(t)
	st, err := objectstore.Open(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 3; i <= 5; i++ {
		raw := []byte(fmt.Sprintf("From: a@test\r\nSubject: Msg %d\r\n\r\nbody %d\r\n", i, i))
		if _, appErr := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0); appErr != nil {
			t.Fatal(appErr)
		}
	}
	mustClose(t, st)

	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX") // 5 messages, UIDs 1..5

	// '$' before SAVE returns NO [NOTSAVED].
	if notSaved := c.do("a3", "FETCH $ (UID)"); notSaved.status != "NO" || !strings.Contains(notSaved.tagged, "[NOTSAVED]") {
		t.Errorf("FETCH $ before SAVE = %+v, want NO [NOTSAVED]", notSaved)
	}

	p1 := strings.Join(c.mustOK("a4", "UID SEARCH RETURN (PARTIAL -1:-2 SAVE) ALL"), "\n")
	wantContains(c.t, "PARTIAL -1:-2", p1, "PARTIAL (-1:-2 4:5)")

	fSaved := strings.Join(c.mustOK("a5", "UID FETCH $ (UID)"), "\n")
	wantContains(c.t, "FETCH $ UID 4", fSaved, "UID 4")
	wantContains(c.t, "FETCH $ UID 5", fSaved, "UID 5")
	wantNotContains(c.t, "FETCH $ omits UID 3", fSaved, "UID 3")

	oob := strings.Join(c.mustOK("a6", "UID SEARCH RETURN (PARTIAL 100:200) ALL"), "\n")
	wantContains(c.t, "out-of-bounds PARTIAL NIL", oob, "PARTIAL (100:200 NIL)")

	if bad := c.do("a7", "UID SEARCH RETURN (PARTIAL 1:2 ALL) ALL"); bad.status != "BAD" {
		t.Errorf("PARTIAL combined with ALL = %+v, want BAD", bad)
	}

	// RFC 9394 §3.3-3.4: UID FETCH with PARTIAL and CHANGEDSINCE.
	fPart := strings.Join(c.mustOK("a8", "UID FETCH 1:* (UID) (PARTIAL -1:-2 CHANGEDSINCE 0)"), "\n")
	wantContains(c.t, "UID FETCH PARTIAL UID 4", fPart, "UID 4")
	wantContains(c.t, "UID FETCH PARTIAL UID 5", fPart, "UID 5")
}
