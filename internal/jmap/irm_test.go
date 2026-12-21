package jmap

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type jmapFakeIRM struct {
	cfg directory.IRMSettings
	tpl directory.IRMTemplate
}

func (f jmapFakeIRM) GetIRMSettings() (directory.IRMSettings, bool, error) { return f.cfg, true, nil }
func (f jmapFakeIRM) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{f.tpl}, nil
}
func (f jmapFakeIRM) GetIRMTemplateByUUID(string) (directory.IRMTemplate, bool, error) {
	return f.tpl, true, nil
}

func TestJMAPProtectSummariesAndBlobBlock(t *testing.T) {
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
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nHiddenBody\r\n")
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
	prov := jmapFakeIRM{cfg: cfg, tpl: tpl}
	blobID := fmt.Sprintf("e:%d:%d", int64(mapi.PrivateFIDInbox), info.UID)
	if !isBlobIRMBlocked(prov, st, blobID, "bob@acme.test") {
		t.Fatal("expected JMAP blob download blocked for non-owner")
	}
	if isBlobIRMBlocked(prov, st, blobID, "alice@acme.test") {
		t.Fatal("expected JMAP blob download allowed for owner")
	}
	list := protectJMAPSummaries(prov, st, "bob@acme.test", []emailSummary{{messageID: info.ID, folderID: int64(mapi.PrivateFIDInbox), uid: info.UID}})
	if strings.Contains(list[0].parsed.preview, "HiddenBody") {
		t.Fatalf("JMAP summary leaked body: %q", list[0].parsed.preview)
	}
}
