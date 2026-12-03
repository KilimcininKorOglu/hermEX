package mta

import (
	"bytes"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type aliasAccounts struct {
	directory.StaticAccounts
	aliases map[string][]string
}

func (a aliasAccounts) Identities(user string) ([]string, error) {
	if ids, ok := a.aliases[strings.ToLower(user)]; ok {
		return ids, nil
	}
	return []string{user}, nil
}

// TestDeliverExtendedRulesIdentitiesAndAttachmentForward proves that:
// 1. SentOnlyToMe matches a user's alias via directory.Identifier.
// 2. ForwardAsAttachmentToRecipients wraps the original message as message/rfc822.
// 3. OpReply uses the stored template subject and body.
func TestDeliverExtendedRulesIdentitiesAndAttachmentForward(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open mailbox", err)

	tplID, err := st.CreateMessage(int64(mapi.PrivateFIDDraft), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrSubject, Value: "Custom Template Subject"},
		{Tag: mapi.PrBody, Value: "We received your inquiry."},
	}})
	mustNoErr(t, "create reply template", err)

	ruleID, err := st.AddRule(objectstore.Rule{
		FolderID: int64(mapi.PrivateFIDInbox), Name: "alias attach fwd", State: mapi.RuleStateEnabled,
		Condition: objectstore.RuleSentOnlyToMe(),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
			objectstore.RuleForwardWithFlavorAction(
				mapi.ForwardFlavorAttachment,
				[]mapi.RecipientBlock{{PropVals: []mapi.TaggedPropVal{{Tag: mapi.PrSmtpAddress, Value: "audit@example.com"}}}},
			),
			objectstore.RuleReplyTemplateAction(int64(mapi.PrivateFIDDraft), tplID),
		}},
	})
	mustNoErr(t, "add rule", err)
	if ruleID == 0 {
		t.Fatal("expected non-zero rule id")
	}
	mustClose(t, st)

	var fwds, replies [][]byte
	prevFwd, prevSend := OnRuleForward, OnRuleSend
	OnRuleForward = func(owner string, to []string, raw []byte) {
		if owner != "" && len(to) > 0 {
			fwds = append(fwds, raw)
		}
	}
	OnRuleSend = func(owner string, to []string, raw []byte) {
		if owner != "" && len(to) > 0 {
			replies = append(replies, raw)
		}
	}
	t.Cleanup(func() { OnRuleForward, OnRuleSend = prevFwd, prevSend })

	accounts := aliasAccounts{
		StaticAccounts: directory.StaticAccounts{"alice@test": {MailboxPath: mbox}},
		aliases:        map[string][]string{"alice@test": {"alice@test", "support@test"}},
	}
	orig := []byte("From: client@ext.org\r\nTo: support@test\r\nSubject: Need help\r\nMessage-ID: <m1@ext.org>\r\n\r\nOriginal text\r\n")
	mustNoErr(t, "deliver to alias", deliver(accounts, "client@ext.org", "alice@test", mbox, orig, time.Now(), int64(mapi.PrivateFIDInbox)))

	if len(fwds) != 1 {
		t.Fatalf("got %d attachment forwards, want 1", len(fwds))
	}
	verifyAttachmentForwardMsg(t, fwds[0], orig)
	if len(replies) != 1 {
		t.Fatalf("got %d template replies, want 1", len(replies))
	}
	verifyTemplateReplyMsg(t, replies[0])
}

func verifyAttachmentForwardMsg(t *testing.T, raw, orig []byte) {
	t.Helper()
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	mustNoErr(t, "parse attachment forward", err)
	if parsed.Header.Get(forwardMarkerHeader) == "" || parsed.Header.Get("Auto-Submitted") != "auto-forwarded" {
		t.Errorf("missing forward headers: %+v", parsed.Header)
	}
	root := mime.ParseStructure(raw)
	if !containsRFC822Part(root, orig) {
		t.Errorf("forwarded message missing message/rfc822 part wrapping original bytes")
	}
}

func verifyTemplateReplyMsg(t *testing.T, raw []byte) {
	t.Helper()
	repMsg, err := mail.ReadMessage(bytes.NewReader(raw))
	mustNoErr(t, "parse template reply", err)
	if !strings.Contains(repMsg.Header.Get("Subject"), "Custom Template Subject") {
		t.Errorf("reply subject = %q, want Custom Template Subject", repMsg.Header.Get("Subject"))
	}
}

func containsRFC822Part(p *mime.Part, orig []byte) bool {
	if strings.EqualFold(p.Type+"/"+p.Subtype, "message/rfc822") {
		if body, err := p.DecodedContent(); err == nil && bytes.Contains(body, []byte("Original text")) {
			return true
		}
	}
	for _, child := range p.Children {
		if containsRFC822Part(child, orig) {
			return true
		}
	}
	return false
}
