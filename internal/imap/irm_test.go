package imap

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

type imapFakeIRM struct {
	cfg directory.IRMSettings
	tpl directory.IRMTemplate
}

func (f imapFakeIRM) GetIRMSettings() (directory.IRMSettings, bool, error) { return f.cfg, true, nil }
func (f imapFakeIRM) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{f.tpl}, nil
}
func (f imapFakeIRM) GetIRMTemplateByUUID(string) (directory.IRMTemplate, bool, error) {
	return f.tpl, true, nil
}

func TestIMAPClassicProtocolIRMProtection(t *testing.T) {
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
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nPlainSecret\r\n")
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
	lic, protect := irm.ShouldProtectClassicProtocol(imapFakeIRM{cfg: cfg, tpl: tpl}, st, info.ID, raw, "bob@acme.test", time.Now())
	if !protect {
		t.Fatal("expected IMAP protection for non-owner Do Not Forward")
	}
	ph := string(irm.BuildProtectedPlaceholderMIME(raw, lic))
	if strings.Contains(ph, "PlainSecret") || !strings.Contains(ph, "Subject: Secret") {
		t.Fatalf("unexpected placeholder: %s", ph)
	}
}
