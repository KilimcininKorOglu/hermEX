package rop

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type ropFakeIRM struct {
	cfg directory.IRMSettings
	tpl directory.IRMTemplate
}

func (f ropFakeIRM) GetIRMSettings() (directory.IRMSettings, bool, error) { return f.cfg, true, nil }
func (f ropFakeIRM) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{f.tpl}, nil
}
func (f ropFakeIRM) GetIRMTemplateByUUID(string) (directory.IRMTemplate, bool, error) {
	return f.tpl, true, nil
}

func TestROPSynthesizeDRMLicenseAndGuards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nBody\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), objectstore.FlagSeen)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	tpl := directory.IRMTemplate{TemplateUUID: directory.BuiltinDoNotForwardUUID, Name: "Do Not Forward", ReplyAllowed: true, Enabled: true}
	cfg := directory.DefaultIRMSettings()
	cfg.Enabled = true
	if err := irm.SetMessageIRM(st, info.ID, irm.Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test"}); err != nil {
		t.Fatalf("SetMessageIRM: %v", err)
	}
	sess := &Session{owner: "bob@acme.test", irmProvider: ropFakeIRM{cfg: cfg, tpl: tpl}}
	obj := &object{kind: kindMessage, store: st, messageID: info.ID}
	if ec := sess.checkMessageIRMAction(obj, irm.ActionExtract); ec != ecAccessDenied {
		t.Fatalf("expected ecAccessDenied on extract, got %#x", ec)
	}
	if ec := sess.checkMessageIRMAction(obj, irm.ActionEdit); ec != ecAccessDenied {
		t.Fatalf("expected ecAccessDenied on edit, got %#x", ec)
	}
	out := sess.appendSynthesizedDRMLicense(obj, nil, nil)
	if len(out) != 1 {
		t.Fatalf("expected synthesized DRMLicense prop, got %d props", len(out))
	}
}
