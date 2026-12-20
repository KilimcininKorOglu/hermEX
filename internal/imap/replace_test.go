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

func sendReplace(c *testClient, tag, cmdHeader, body string) cmdReply {
	c.t.Helper()
	mustSend(c.t, c.conn, "%s %s {%d}\r\n", tag, cmdHeader, len(body))
	cont := c.line()
	if !strings.HasPrefix(cont, "+") {
		return cmdReply{status: "NO_CONT", tagged: cont}
	}
	mustSend(c.t, c.conn, "%s\r\n", body)
	return c.collect(tag)
}

func appendRawIMAP(c *testClient, tag, mbox, flags, body string) string {
	c.t.Helper()
	flagPart := ""
	if flags != "" {
		flagPart = " " + flags
	}
	mustSend(c.t, c.conn, "%s APPEND %s%s {%d}\r\n", tag, mbox, flagPart, len(body))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		c.t.Fatalf("APPEND %s continuation = %q, want +", tag, cont)
	}
	mustSend(c.t, c.conn, "%s\r\n", body)
	return c.collectTagged(tag)
}

func TestIMAPReplaceSameFolderDraft(t *testing.T) {
	ts := startServer(t)
	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")
	oldBody := "From: alice@test\r\nTo: bob@test\r\nSubject: Draft v1\r\nMessage-ID: <d1@test>\r\n\r\nfirst draft\r\n"
	appendRawIMAP(c, "a3", "Drafts", `(\Draft)`, oldBody)
	c.mustOK("a4", "SELECT Drafts")

	oldFetch := strings.Join(c.mustOK("a5", "UID FETCH 1 (EMAILID)"), "\n")
	oldEmailID := extractParenValue(oldFetch, "EMAILID (")
	if oldEmailID == "" {
		t.Fatalf("missing old EMAILID in %q", oldFetch)
	}

	newBody := "From: alice@test\r\nTo: bob@test\r\nSubject: Draft v2\r\nMessage-ID: <d2@test>\r\n\r\nsecond draft\r\n"
	rep := sendReplace(c, "a6", `REPLACE 1 Drafts (\Seen \Draft)`, newBody)
	if rep.status != "OK" {
		t.Fatalf("REPLACE status = %s (%+v), want OK", rep.status, rep)
	}
	joined := strings.Join(rep.untagged, "\n")
	wantContains(t, "untagged APPENDUID", joined, "OK [APPENDUID ")
	wantContains(t, "untagged EXISTS", joined, "2 EXISTS")
	wantContains(t, "untagged EXPUNGE", joined, "1 EXPUNGE")
	wantNotContains(t, "no STORE FETCH emitted", joined, "FETCH")

	after := strings.Join(c.mustOK("a7", "UID FETCH 1:* (EMAILID FLAGS BODY.PEEK[])"), "\n")
	if strings.Count(after, "FETCH (") != 1 {
		t.Errorf("expected exactly 1 draft after REPLACE, got %q", after)
	}
	wantContains(t, "updated body", after, "second draft")
	wantNotContains(t, "old body removed", after, "first draft")
	newEmailID := extractParenValue(after, "EMAILID (")
	if newEmailID == "" || newEmailID == oldEmailID {
		t.Errorf("EMAILID did not change across REPLACE: old=%q new=%q", oldEmailID, newEmailID)
	}
}

func TestIMAPUIDReplaceCrossFolderAndQResync(t *testing.T) {
	ts := startServer(t)
	c := ts.client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "ENABLE IMAP4rev2 QRESYNC")
	c.mustOK("a4", "CREATE SentBox")
	oldBody := "From: alice@test\r\nSubject: Old\r\nMessage-ID: <c1@test>\r\n\r\ndraft body\r\n"
	appendRawIMAP(c, "a5", "Drafts", `(\Draft)`, oldBody)
	c.mustOK("a6", "SELECT Drafts")

	newBody := "From: alice@test\r\nSubject: Final\r\nMessage-ID: <c2@test>\r\n\r\nMerhaba gonderilen\r\n"
	mustSend(c.t, c.conn, "a7 UID REPLACE 1 SentBox (\\Seen) UTF8 (~{%d}\r\n", len(newBody))
	if cont := c.line(); !strings.HasPrefix(cont, "+") {
		t.Fatalf("UID REPLACE UTF8 continuation = %q, want +", cont)
	}
	mustSend(c.t, c.conn, "%s)\r\n", newBody)
	rep := c.collect("a7")
	if rep.status != "OK" {
		t.Fatalf("UID REPLACE cross-folder = %+v, want OK", rep)
	}
	joined := strings.Join(rep.untagged, "\n")
	wantContains(t, "untagged APPENDUID", joined, "OK [APPENDUID ")
	wantContains(t, "QRESYNC VANISHED", joined, "VANISHED 1")
	wantNotContains(t, "cross-folder no EXISTS in Drafts", joined, "EXISTS")

	c.mustOK("a8", "SELECT SentBox")
	sent := strings.Join(c.mustOK("a9", "UID FETCH 1:* (BODY.PEEK[])"), "\n")
	wantContains(t, "SentBox contains replacement", sent, "Merhaba gonderilen")
}

func TestIMAPReplaceNetQuotaAllowsSameSizeReplacement(t *testing.T) {
	path := seededMailbox(t)
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	baseSize, err := st.MailboxSize()
	if err != nil {
		t.Fatal(err)
	}
	draftRaw := []byte("From: alice@test\r\nSubject: Big\r\nMessage-ID: <q1@test>\r\n\r\n" + strings.Repeat("A", 2048) + "\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), draftRaw, time.Now(), objectstore.FlagDraft)
	if err != nil {
		t.Fatal(err)
	}
	usedKB := uint32((baseSize + info.Size + 1023) / 1024)
	if err := st.SetQuota(objectstore.QuotaLimits{ReceiveKB: usedKB, SendKB: usedKB, StorageKB: usedKB}); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	auth := directory.StaticAccounts{"alice": {Password: "secret", MailboxPath: path}}
	c := dialServer(t, &Server{Auth: auth, Hostname: "mail.test"})
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")

	// Same/smaller size succeeds even though mailbox is at quota ceiling.
	smaller := "From: alice@test\r\nSubject: Small\r\nMessage-ID: <q2@test>\r\n\r\n" + strings.Repeat("B", 1500) + "\r\n"
	okRep := sendReplace(c, "a3", fmt.Sprintf(`UID REPLACE %d INBOX (\Draft)`, info.UID), smaller)
	if okRep.status != "OK" {
		t.Fatalf("net-shrinking REPLACE at quota = %+v, want OK", okRep)
	}
	newUID := extractAppendUID(okRep.untagged)
	if newUID == 0 {
		t.Fatalf("missing APPENDUID in %+v", okRep.untagged)
	}

	// Net growth beyond quota is rejected with NO [OVERQUOTA].
	tooLarge := "From: alice@test\r\nSubject: Huge\r\nMessage-ID: <q3@test>\r\n\r\n" + strings.Repeat("C", 8192) + "\r\n"
	overRep := sendReplace(c, "a4", fmt.Sprintf(`UID REPLACE %d INBOX (\Draft)`, newUID), tooLarge)
	if overRep.status != "NO" || !strings.Contains(overRep.tagged, "[OVERQUOTA]") {
		t.Errorf("over-quota REPLACE = %+v, want NO [OVERQUOTA]", overRep)
	}
}

func extractAppendUID(lines []string) uint32 {
	for _, line := range lines {
		idx := strings.Index(line, "[APPENDUID ")
		if idx < 0 {
			continue
		}
		rest := line[idx+len("[APPENDUID "):]
		if end := strings.Index(rest, "]"); end >= 0 {
			var uidv, uid uint32
			if _, err := fmt.Sscanf(rest[:end], "%d %d", &uidv, &uid); err == nil {
				return uid
			}
		}
	}
	return 0
}

func TestIMAPReplaceMalformedAndHostileInputs(t *testing.T) {
	path := seededMailbox(t)
	srv := &Server{
		Auth:     directory.StaticAccounts{"alice": {Password: "secret", MailboxPath: path}},
		Hostname: "mail.test",
	}
	srv.SetMaxLiteralSize(512)
	c := dialServer(t, srv)
	c.mustOK("a1", "LOGIN alice secret")

	// Must be in selected state (RFC 8508 §3.5).
	rUn := sendReplace(c, "a2", "REPLACE 1 INBOX", "Subject: x\r\n\r\ny")
	if rUn.status != "NO" {
		t.Errorf("REPLACE before SELECT = %+v, want NO", rUn)
	}

	// Read-only selection rejects REPLACE.
	c.mustOK("a3", "EXAMINE INBOX")
	rRO := sendReplace(c, "a4", "REPLACE 1 INBOX", "Subject: x\r\n\r\ny")
	if rRO.status != "NO" {
		t.Errorf("REPLACE on EXAMINE = %+v, want NO", rRO)
	}

	c.mustOK("a5", "SELECT INBOX")
	for _, bad := range []string{
		"REPLACE 0 INBOX {5+}\r\nhello",
		"REPLACE * INBOX {5+}\r\nhello",
		"REPLACE 1:2 INBOX {5+}\r\nhello",
		"REPLACE 1 INBOX {3+}\r\nabc {3+}\r\ndef",
	} {
		if r := c.do("aBad", bad); r.status != "BAD" {
			t.Errorf("%q = %+v, want BAD", bad, r)
		}
	}

	rMiss := sendReplace(c, "a6", "UID REPLACE 99999 INBOX", "Subject: x\r\n\r\ny")
	if rMiss.status != "NO" {
		t.Errorf("UID REPLACE missing UID = %+v, want NO", rMiss)
	}

	rNoDest := sendReplace(c, "a7", "UID REPLACE 1 NoSuchFolder", "Subject: x\r\n\r\ny")
	if rNoDest.status != "NO" || !strings.Contains(rNoDest.tagged, "[TRYCREATE]") {
		t.Errorf("UID REPLACE missing dest = %+v, want NO [TRYCREATE]", rNoDest)
	}

	mustSend(c.t, c.conn, "a8 UID REPLACE 1 INBOX {600}\r\n")
	if tooBig := c.collectTagged("a8"); !strings.Contains(tooBig, "NO [TOOBIG]") {
		t.Errorf("oversize REPLACE = %q, want NO [TOOBIG]", tooBig)
	}
	c.mustOK("a9", "NOOP")
}
