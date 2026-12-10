package imap

import (
	"fmt"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeIMAPMetaDir struct {
	serverMeta map[string]string
	adminUsers map[string]bool
	global     map[string]string
	settings   directory.SieveSettings
}

func (f *fakeIMAPMetaDir) GetIMAPServerMetadata(entry string) (string, bool, error) {
	v, ok := f.serverMeta[strings.ToLower(entry)]
	return v, ok, nil
}

func (f *fakeIMAPMetaDir) ListIMAPServerMetadata(prefix string) ([]directory.IMAPMetadataEntry, error) {
	var out []directory.IMAPMetadataEntry
	low := strings.ToLower(prefix)
	for k, v := range f.serverMeta {
		if low == "" || k == low || strings.HasPrefix(k, low+"/") {
			out = append(out, directory.IMAPMetadataEntry{Name: k, Value: v})
		}
	}
	return out, nil
}

func (f *fakeIMAPMetaDir) SetIMAPServerMetadata(entry string, value *string) error {
	low := strings.ToLower(entry)
	if value == nil {
		delete(f.serverMeta, low)
		return nil
	}
	f.serverMeta[low] = *value
	return nil
}

func (f *fakeIMAPMetaDir) UserID(login string) (int64, bool, error) {
	if f.adminUsers[strings.ToLower(login)] {
		return 1, true, nil
	}
	return 2, true, nil
}

func (f *fakeIMAPMetaDir) AdminRoles(userID int64) ([]directory.AdminRole, error) {
	if userID == 1 {
		return []directory.AdminRole{{Role: directory.AdminSystem}}, nil
	}
	return nil, nil
}

func (f *fakeIMAPMetaDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	return f.settings, true, nil
}

func (f *fakeIMAPMetaDir) ResolveSieveGlobalScript(_, name string) (directory.SieveGlobalScript, bool, error) {
	s, ok := f.global[name]
	return directory.SieveGlobalScript{Name: name, Script: s}, ok, nil
}

func TestIMAPMetadataGetSetDepthMaxsizeAndPermissions(t *testing.T) {
	path := seededMailbox(t)
	auth := directory.StaticAccounts{
		"alice":    {Password: "secret", MailboxPath: path},
		"sysadmin": {Password: "secret", MailboxPath: seededMailbox(t)},
	}
	metaDir := &fakeIMAPMetaDir{
		serverMeta: map[string]string{},
		adminUsers: map[string]bool{"sysadmin": true},
	}
	srv := &Server{Auth: auth, Accounts: auth, SieveDir: metaDir, Hostname: "mail.test"}
	c := dialServer(t, srv)

	caps := strings.Join(c.mustOK("a0", "CAPABILITY"), " ")
	wantContains(t, "METADATA cap", caps, "METADATA")
	wantContains(t, "IMAPSIEVE cap", caps, "IMAPSIEVE=sieve://mail.test:4190")

	c.mustOK("a1", "LOGIN alice secret")
	en := strings.Join(c.mustOK("a2", "ENABLE METADATA"), "\n")
	wantContains(t, "ENABLE METADATA", en, "ENABLED METADATA")

	c.mustOK("a3", `SETMETADATA INBOX ("/private/comment" "vip" "/private/comment/sub" "deep" "/shared/comment" "hello")`)
	res0 := strings.Join(c.mustOK("a4", `GETMETADATA INBOX "/private/comment"`), "\n")
	wantContains(t, "GETMETADATA depth 0", res0, `"/private/comment" "vip"`)
	wantNotContains(t, "GETMETADATA depth 0 omits child", res0, "/private/comment/sub")

	resInf := c.do("a5", `GETMETADATA (DEPTH infinity MAXSIZE 3) INBOX "/private/comment"`)
	if resInf.status != "OK" {
		t.Fatalf("GETMETADATA MAXSIZE failed: %+v", resInf)
	}
	wantContains(t, "GETMETADATA LONGENTRIES", resInf.tagged, "[METADATA LONGENTRIES 4]")
	wantContains(t, "MAXSIZE includes vip", strings.Join(resInf.untagged, "\n"), "vip")

	badPriv := c.do("a6", `SETMETADATA "" ("/shared/imapsieve/script" "sys")`)
	if badPriv.status != "NO" {
		t.Fatalf("non-admin server SETMETADATA = %+v, want NO", badPriv)
	}

	c.mustOK("a7", `SETMETADATA INBOX ("/private/comment" NIL)`)
	afterNil := strings.Join(c.mustOK("a8", `GETMETADATA INBOX "/private/comment"`), "\n")
	wantNotContains(t, "deleted entry absent", afterNil, "vip")

	if badSyntax := c.do("a9", `GETMETADATA INBOX "/shared/*"`); badSyntax.status != "BAD" {
		t.Fatalf("wildcard metadata entry = %+v, want BAD", badSyntax)
	}
}

func TestIMAPSieveAppendCopyMoveAndStoreTriggers(t *testing.T) {
	path := seededMailbox(t)
	auth := directory.StaticAccounts{
		"alice@hermex.test": {Password: "secret", MailboxPath: path},
		"bob@hermex.test":   {Password: "secret", MailboxPath: seededMailbox(t)},
	}
	srv := &Server{Auth: auth, Accounts: auth, Hostname: "mail.test"}
	c := dialServer(t, srv)
	c.mustOK("a1", "LOGIN alice@hermex.test secret")
	c.mustOK("a2", "CREATE Tagged")
	c.mustOK("a3", "CREATE AuditAppend")
	c.mustOK("a4", "CREATE AuditFlag")

	st, err := objectstore.OpenExisting(path)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	script := `
require ["imapsieve", "environment", "fileinto", "imap4flags", "copy"];
if environment :is "imap.cause" "APPEND" {
	fileinto :copy "AuditAppend";
	addflag "\\Flagged";
}
if allof(environment :is "imap.cause" "FLAG", string :contains "${imap.changedflags}" "") {
	fileinto :copy "AuditFlag";
}
`
	if _, err := st.PutSieveScript("imapsieve-rule", script, 10, 65536); err != nil {
		t.Fatalf("PutSieveScript: %v", err)
	}
	// Verify script without variables extension referencing env via environment test:
	scriptValid := `
require ["imapsieve", "environment", "fileinto", "imap4flags", "copy"];
if environment :is "imap.cause" "APPEND" {
	fileinto :copy "AuditAppend";
	addflag "\\Flagged";
}
if allof(environment :is "imap.cause" "FLAG", environment :contains "imap.changedflags" "Flagged") {
	fileinto :copy "AuditFlag";
}
if environment :is "imap.cause" "COPY" {
	addflag "\\Seen";
}
`
	if _, err := st.PutSieveScript("imapsieve-rule", scriptValid, 10, 65536); err != nil {
		t.Fatalf("PutSieveScript valid: %v", err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatalf("Close store: %v", cerr)
	}

	c.mustOK("a5", `SETMETADATA INBOX ("/shared/imapsieve/script" "imapsieve-rule")`)
	c.mustOK("a6", `SETMETADATA Tagged ("/shared/imapsieve/script" "imapsieve-rule")`)

	rawMsg := "From: bob@hermex.test\r\nSubject: Trigger\r\n\r\nhi\r\n"
	c.mustSendAppend("a7", "INBOX", rawMsg)
	c.mustOK("a8", "SELECT AuditAppend")
	appSrch := strings.Join(c.mustOK("a9", "SEARCH ALL"), "\n")
	wantContains(t, "APPEND imapsieve copy", appSrch, "1")

	c.mustOK("a10", "SELECT INBOX")
	inbFetch := strings.Join(c.mustOK("a11", "FETCH 3 (FLAGS)"), "\n")
	wantContains(t, "APPEND imapsieve flag", inbFetch, `\Flagged`)

	c.mustOK("a12", `COPY 1 Tagged`)
	c.mustOK("a13", "STORE 1 +FLAGS (\\Flagged)")
	c.mustOK("a14", "SELECT AuditFlag")
	flagSrch := strings.Join(c.mustOK("a15", "SEARCH ALL"), "\n")
	wantContains(t, "FLAG imapsieve copy", flagSrch, "1")
}

func (c *testClient) mustSendAppend(tag, mailbox, raw string) {
	c.t.Helper()
	c.mustOK(tag, fmt.Sprintf("APPEND %s {%d+}\r\n%s", mailbox, len(raw), raw))
}
