package pop3

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type pop3FakeIRM struct {
	cfg directory.IRMSettings
	tpl directory.IRMTemplate
}

func (f pop3FakeIRM) GetIRMSettings() (directory.IRMSettings, bool, error) { return f.cfg, true, nil }
func (f pop3FakeIRM) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{f.tpl}, nil
}
func (f pop3FakeIRM) GetIRMTemplateByUUID(string) (directory.IRMTemplate, bool, error) {
	return f.tpl, true, nil
}

func TestPOP3MaybeProtectIRM(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	}()
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nTopSecret\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	cfg := directory.DefaultIRMSettings()
	cfg.Enabled = true
	tpl := directory.IRMTemplate{TemplateUUID: directory.BuiltinDoNotForwardUUID, Name: "Do Not Forward", Enabled: true}
	if err := irm.SetMessageIRM(st, info.ID, irm.Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test"}); err != nil {
		t.Fatalf("set irm: %v", err)
	}
	mb := &mailbox{st: st, irm: pop3FakeIRM{cfg: cfg, tpl: tpl}, user: "bob@acme.test"}
	got := string(mb.maybeProtectIRM(info.ID, raw))
	if strings.Contains(got, "TopSecret") {
		t.Fatalf("POP3 exposed protected body: %s", got)
	}
	ownerMB := &mailbox{st: st, irm: pop3FakeIRM{cfg: cfg, tpl: tpl}, user: "alice@acme.test"}
	if !strings.Contains(string(ownerMB.maybeProtectIRM(info.ID, raw)), "TopSecret") {
		t.Fatal("POP3 must let owner read full message")
	}
}
