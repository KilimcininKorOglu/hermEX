package mta

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/publicfolder"
	"hermex/internal/sendas"
	"hermex/internal/smtp"
)

type stubPFPaths struct{ root string }

func (p stubPFPaths) HomedirFor(domain string) string {
	return filepath.Join(p.root, domain)
}

type stubPFMailAccounts struct {
	directory.StaticAccounts
	cfgs map[string]directory.PublicFolderMailConfig
}

func (a stubPFMailAccounts) ResolvePublicFolderMail(addr string) (directory.PublicFolderMailConfig, bool, error) {
	c, ok := a.cfgs[strings.ToLower(strings.TrimSpace(addr))]
	return c, ok, nil
}

func (a stubPFMailAccounts) CheckPublicFolderSendAs(caller, addr string, callerIDs []string) (directory.PublicFolderMailConfig, bool, error) {
	c, ok := a.cfgs[strings.ToLower(strings.TrimSpace(addr))]
	if !ok || !c.Enabled {
		return directory.PublicFolderMailConfig{}, false, nil
	}
	for _, g := range c.SendAsUsers {
		if strings.EqualFold(g, caller) {
			return c, true, nil
		}
		for _, id := range callerIDs {
			if strings.EqualFold(g, id) {
				return c, true, nil
			}
		}
	}
	return directory.PublicFolderMailConfig{}, false, nil
}

func (a stubPFMailAccounts) ListSendAsPublicFolders(caller string, callerIDs []string) ([]directory.PublicFolderMailConfig, error) {
	var out []directory.PublicFolderMailConfig
	for _, c := range a.cfgs {
		if _, ok, err := a.CheckPublicFolderSendAs(caller, c.PrimaryEmail, callerIDs); err == nil && ok {
			out = append(out, c)
		}
	}
	return out, nil
}

func TestPublicFolderDeliveryRequireAuthSendAsAndSentCopy(t *testing.T) {
	// Source: approved Mail-Enabled Public Folders decisions (require_auth=true default, explicit send_as_users, optional copy_sent_to_folder while sender keeps own Sent copy).
	paths := stubPFPaths{root: t.TempDir()}
	prev := publicFolderDeliveryCtx.Load()
	EnablePublicFolderDelivery(paths, nil)
	t.Cleanup(func() { publicFolderDeliveryCtx.Store(prev) })

	svc := publicfolder.New(paths)
	fid, err := svc.CreateFolder("corp.test", "Support")
	if err != nil {
		t.Fatal(err)
	}
	cfg := directory.PublicFolderMailConfig{
		DomainName:       "corp.test",
		FolderID:         fid,
		PrimaryEmail:     "support@corp.test",
		Aliases:          []string{"help@corp.test"},
		Enabled:          true,
		RequireAuth:      true,
		CopySentToFolder: true,
		SendAsUsers:      []string{"alice@corp.test"},
	}
	accs := stubPFMailAccounts{cfgs: map[string]directory.PublicFolderMailConfig{
		"support@corp.test": cfg,
		"help@corp.test":    cfg,
	}}

	assertPFAuthAndSendAs(t, accs)
	assertPFDeliveryAndSentCopy(t, svc, accs, fid)
}

func assertPFAuthAndSendAs(t *testing.T, accs stubPFMailAccounts) {
	t.Helper()
	unauth := &session{accounts: accs}
	if err := unauth.Rcpt("support@corp.test", smtp.RcptParams{}); err == nil {
		t.Fatal("expected unauthenticated RCPT rejected when require_auth=true")
	}
	auth := &session{accounts: accs, authUser: "alice@corp.test"}
	if err := auth.Rcpt("help@corp.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("authenticated alias RCPT failed: %v", err)
	}
	if len(auth.targets) != 1 || auth.targets[0].publicFolder == nil {
		t.Fatalf("expected public folder target queued, got %+v", auth.targets)
	}
	if _, _, g := sendas.Resolve(accs, "alice@corp.test", "support@corp.test"); g != sendas.GrantSendAs {
		t.Fatalf("expected GrantSendAs for alice, got %v", g)
	}
	if _, _, g := sendas.Resolve(accs, "bob@corp.test", "support@corp.test"); g != sendas.GrantNone {
		t.Fatalf("expected GrantNone for bob, got %v", g)
	}
}

func assertPFDeliveryAndSentCopy(t *testing.T, svc *publicfolder.Service, accs stubPFMailAccounts, fid int64) {
	t.Helper()
	raw := []byte("From: support@corp.test\r\nTo: customer@example.com\r\nSubject: Ticket\r\n\r\nHello\r\n")
	unres, err := Deliver(accs, "alice@corp.test", []string{"support@corp.test"}, raw, time.Now())
	if err != nil || len(unres) != 0 {
		t.Fatalf("Deliver to public folder failed: unres=%v err=%v", unres, err)
	}
	only := fileRepresentedCopy(accs, "alice@corp.test", raw, time.Now())
	if only {
		t.Fatal("public folder copy_sent_to_folder must never suppress sender own Sent copy")
	}
	st, err := svc.OpenForDomain("corp.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	msgs, err := st.ListMessages(fid)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("expected 2 messages (delivered + sent copy) in public folder, got %d err=%v", len(msgs), err)
	}
}
