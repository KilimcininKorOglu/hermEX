package imap

import "testing"

func assertIMAPSearchHas(t *testing.T, c *testClient, tag, cmd, want string) {
	t.Helper()
	un := c.mustOK(tag, cmd)
	if !containsSubstr(un, want) {
		t.Fatalf("%s = %v, want %q", cmd, un, want)
	}
}

func TestIMAPSearchFTSAndFallback(t *testing.T) {
	c := startServer(t).client
	c.mustOK("a1", "LOGIN alice secret")
	c.mustOK("a2", "SELECT INBOX")

	msg := "From: finance@hermex.test\r\nTo: alice@hermex.test\r\nSubject: Quarterly Budget Plan\r\n\r\nZurich audit schedule and ok marker.\r\n"
	if status := c.appendMsg("a3", "INBOX", msg); status != "OK" {
		t.Fatalf("APPEND status = %s", status)
	}

	assertIMAPSearchHas(t, c, "s1", `SEARCH BODY "Zurich"`, "* SEARCH 3")
	assertIMAPSearchHas(t, c, "s2", `SEARCH SUBJECT "Budget" FROM "finance@hermex.test"`, "* SEARCH 3")
	assertIMAPSearchHas(t, c, "s3", `SEARCH TEXT "schedule"`, "* SEARCH 3")
	assertIMAPSearchHas(t, c, "s4", `SEARCH BODY "ok"`, "* SEARCH 3")
	assertIMAPSearchHas(t, c, "s5", `SEARCH NOT BODY "Zurich"`, "* SEARCH 1 2")
	assertIMAPSearchHas(t, c, "s6", `SEARCH OR BODY "Zurich" SUBJECT "one"`, "* SEARCH 1 3")
}
