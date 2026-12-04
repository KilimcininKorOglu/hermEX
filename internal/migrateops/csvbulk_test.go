package migrateops

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeBulkDir struct {
	domains   map[string]bool
	users     map[string]directory.UserDetail
	props     map[string]map[uint32]string
	aliases   map[string]string
	quotas    map[string]objectstore.QuotaLimits
	mustChg   map[string]bool
	minPass   int
	mailboxes []string
	nextUID   int64
}

func newFakeBulkDir() *fakeBulkDir {
	return &fakeBulkDir{
		domains: map[string]bool{"hermex.test": true, "other.test": true},
		users:   map[string]directory.UserDetail{},
		props:   map[string]map[uint32]string{},
		aliases: map[string]string{},
		quotas:  map[string]objectstore.QuotaLimits{},
		mustChg: map[string]bool{},
		minPass: 8,
		nextUID: 10,
	}
}

func (f *fakeBulkDir) CreateUser(username, password, maildir string) (int64, error) {
	if len(password) < f.minPass {
		return 0, &directory.PasswordTooShortError{Min: f.minPass}
	}
	at := strings.IndexByte(username, '@')
	if at <= 0 || !f.domains[strings.ToLower(username[at+1:])] {
		return 0, fmt.Errorf("unknown domain")
	}
	if _, exists := f.users[username]; exists {
		return 0, fmt.Errorf("duplicate user")
	}
	f.nextUID++
	f.users[username] = directory.UserDetail{ID: f.nextUID, Username: username, Maildir: maildir}
	return f.nextUID, nil
}

func (f *fakeBulkDir) SetUserProperties(username string, props map[uint32]string) (bool, error) {
	if _, ok := f.users[username]; !ok {
		return false, nil
	}
	f.props[username] = props
	return true, nil
}

func (f *fakeBulkDir) RequirePasswordChange(username string, required bool) (bool, error) {
	if _, ok := f.users[username]; !ok {
		return false, nil
	}
	f.mustChg[username] = required
	return true, nil
}

func (f *fakeBulkDir) CreateAlias(alias, main string) error {
	if _, ok := f.users[main]; !ok {
		return fmt.Errorf("target user missing")
	}
	f.aliases[alias] = main
	return nil
}

func (f *fakeBulkDir) EnsureMailbox(maildir string) error {
	f.mailboxes = append(f.mailboxes, maildir)
	st, err := objectstore.Open(maildir)
	if err != nil {
		return err
	}
	return st.Close()
}

func (f *fakeBulkDir) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	f.quotas[maildir] = q
	return nil
}

func TestCSVBulkImportUsersBOMScopePolicyAndAutoPassword(t *testing.T) {
	dir := newFakeBulkDir()
	root := t.TempDir()
	csvBody := "\xEF\xBB\xBFemail,password,display_name,quota_mb,chgpasswd\r\n" +
		"new1@hermex.test,StrongPass123!,\"Kaya, Ali\",512,true\r\n" +
		"new2@hermex.test,,Veli Demir,256,\r\n" +
		"short@hermex.test,123,Too Short,100,false\r\n" +
		"foreign@other.test,StrongPass123!,Out of Scope,100,false\r\n" +
		"badmail,StrongPass123!,Bad Email,100,false\r\n"

	opt := CSVBulkOptions{
		DryRun: true,
		MaildirFor: func(email string) string {
			return filepath.Join(root, email)
		},
		AllowedDomain: func(dom string) bool {
			return dom == "hermex.test"
		},
	}

	dry, err := ImportUsersCSV(dir, strings.NewReader(csvBody), opt)
	if err != nil {
		t.Fatalf("DryRun error: %v", err)
	}
	if dry.Created != 2 || dry.Failed != 3 || len(dir.users) != 0 {
		t.Fatalf("DryRun summary = %+v users=%d", dry, len(dir.users))
	}

	opt.DryRun = false
	res, err := ImportUsersCSV(dir, strings.NewReader(csvBody), opt)
	if err != nil {
		t.Fatalf("ImportUsersCSV error: %v", err)
	}
	verifyCSVUserResults(t, dir, root, res)
}

func verifyCSVUserResults(t *testing.T, dir *fakeBulkDir, root string, res BulkSummary) {
	t.Helper()
	if res.Created != 2 || res.Failed != 3 || len(dir.users) != 2 {
		t.Fatalf("ImportUsersCSV summary = %+v users=%d", res, len(dir.users))
	}
	if !dir.mustChg["new1@hermex.test"] || !dir.mustChg["new2@hermex.test"] {
		t.Fatalf("expected must_change_password on both created users, got %+v", dir.mustChg)
	}
	if len(res.Rows[1].GeneratedPassword) < 12 {
		t.Fatalf("expected strong generated password for new2, got %+v", res.Rows[1])
	}
	if dir.quotas[filepath.Join(root, "new1@hermex.test")].StorageKB != 512*1024 {
		t.Fatalf("quota mismatch: %+v", dir.quotas)
	}
	if len(dir.mailboxes) != 2 {
		t.Fatalf("mailboxes provisioned = %d, want 2", len(dir.mailboxes))
	}
}

func TestCSVBulkImportUsersMaxRowsCap(t *testing.T) {
	dir := newFakeBulkDir()
	var sb strings.Builder
	if _, err := sb.WriteString("email,password\n"); err != nil {
		t.Fatalf("write header: %v", err)
	}
	for i := range 10002 {
		if _, err := fmt.Fprintf(&sb, "u%d@hermex.test,StrongPass123!\n", i); err != nil {
			t.Fatalf("write row: %v", err)
		}
	}
	if _, err := ImportUsersCSV(dir, strings.NewReader(sb.String()), CSVBulkOptions{}); err == nil {
		t.Fatal("expected error when CSV exceeds 10000 data rows")
	}
}

func TestCSVBulkImportAliasesScopeAndDryRun(t *testing.T) {
	dir := newFakeBulkDir()
	if _, err := dir.CreateUser("alice@hermex.test", "StrongPass123!", filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	csvBody := "alias,main\r\nsales@hermex.test,alice@hermex.test\r\nbad@other.test,alice@hermex.test\r\nhijack@hermex.test,bob@other.test\r\n"
	opt := CSVBulkOptions{
		DryRun:        true,
		AllowedDomain: func(dom string) bool { return dom == "hermex.test" },
	}
	dry, err := ImportAliasesCSV(dir, strings.NewReader(csvBody), opt)
	if err != nil || dry.Created != 1 || dry.Failed != 2 || len(dir.aliases) != 0 {
		t.Fatalf("DryRun aliases = %+v err=%v", dry, err)
	}
	opt.DryRun = false
	res, err := ImportAliasesCSV(dir, strings.NewReader(csvBody), opt)
	if err != nil || res.Created != 1 || res.Failed != 2 || dir.aliases["sales@hermex.test"] != "alice@hermex.test" {
		t.Fatalf("ImportAliasesCSV = %+v err=%v aliases=%+v", res, err, dir.aliases)
	}
}
