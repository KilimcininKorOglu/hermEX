package objectstore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func deliverRawToInbox(t *testing.T, s *Store, raw string) MessageInfo {
	t.Helper()
	m, err := s.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Unix(1710000000, 0).UTC(), 0)
	mustNoErr(t, "append raw message", err)
	return m
}

// TestEvalExtendedAttachmentAndFlags verifies HasAttachments, AutoForwarded,
// AutoReply, and Encrypted predicates against real MIME-imported messages.
func TestEvalExtendedAttachmentAndFlags(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)

	withAttach := deliverRawToInbox(t, s,
		"From: a@example.com\r\nTo: alice@test\r\nSubject: doc\r\nMIME-Version: 1.0\r\n"+
			"Content-Type: multipart/mixed; boundary=b1\r\n\r\n"+
			"--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n"+
			"--b1\r\nContent-Type: text/plain; name=\"f.txt\"\r\nContent-Disposition: attachment; filename=\"f.txt\"\r\n\r\nhello\r\n--b1--\r\n")
	autoReply := deliverRawToInbox(t, s,
		"From: b@example.com\r\nTo: alice@test\r\nSubject: ooo\r\nAuto-Submitted: auto-replied\r\n\r\naway\r\n")
	autoFwd := deliverRawToInbox(t, s,
		"From: c@example.com\r\nTo: alice@test\r\nSubject: fwd\r\nAuto-Submitted: auto-forwarded\r\n\r\nbody\r\n")

	smimeSigned := deliverRawToInbox(t, s,
		"From: d@example.com\r\nTo: alice@test\r\nSubject: signed\r\nMIME-Version: 1.0\r\n"+
			"Content-Type: multipart/signed; boundary=sig1\r\n\r\n"+
			"--sig1\r\nContent-Type: text/plain\r\n\r\nsigned body\r\n"+
			"--sig1\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n\r\nAA==\r\n--sig1--\r\n")
	smimeEnc := deliverRawToInbox(t, s,
		"From: d@example.com\r\nTo: alice@test\r\nSubject: enc\r\nMIME-Version: 1.0\r\n"+
			"Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n\r\nAA==\r\n")

	plain1 := deliverRawToInbox(t, s, "From: x@example.com\r\nTo: alice@test\r\nSubject: plain1\r\n\r\nhello\r\n")
	plain2 := deliverRawToInbox(t, s, "From: x@example.com\r\nTo: alice@test\r\nSubject: plain2\r\n\r\nhello\r\n")
	plain3 := deliverRawToInbox(t, s, "From: x@example.com\r\nTo: alice@test\r\nSubject: plain3\r\n\r\nhello\r\n")

	cases := []struct {
		name string
		cond mapi.Restriction
		hit  MessageInfo
		miss MessageInfo
	}{
		{"has attachments", RuleHasAttachments(), withAttach, plain1},
		{"auto reply", RuleAutoReply(), autoReply, plain2},
		{"auto forwarded", RuleAutoForwarded(), autoFwd, plain3},
		{"encrypted", RuleEncrypted(), smimeEnc, smimeSigned},
	}

	for i, tc := range cases {
		filed := mustCreateFolder(t, s, nil, "Case"+string(rune('A'+i)))
		rID := mustAddRule(t, s, Rule{
			FolderID: inbox, Name: tc.name, Sequence: int32(i + 1), State: mapi.RuleStateEnabled,
			Condition: tc.cond,
			Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{RuleMoveAction(filed)}},
		})
		if acts, err := s.ApplyInboxRules(tc.miss, 1710000000); err != nil || len(acts.Forwards)+len(acts.Bounces)+len(acts.AutoReplies) != 0 {
			t.Fatalf("%s miss ApplyInboxRules: %v (%+v)", tc.name, err, acts)
		}
		if info, err := s.MessageByUID(inbox, tc.miss.UID); err != nil || info.UID == 0 {
			t.Errorf("%s moved non-matching message: %v (%+v)", tc.name, err, info)
		}
		if acts, err := s.ApplyInboxRules(tc.hit, 1710000000); err != nil || len(acts.Forwards)+len(acts.Bounces)+len(acts.AutoReplies) != 0 {
			t.Fatalf("%s hit ApplyInboxRules: %v (%+v)", tc.name, err, acts)
		}
		if info, err := s.MessageByUID(inbox, tc.hit.UID); !errors.Is(err, ErrNotFound) || info.UID != 0 {
			t.Errorf("%s did not move matching message: %v (%+v)", tc.name, err, info)
		}
		mustNoErr(t, "delete rule", s.DeleteRule(rID))
	}
}

// TestEvalExtendedRecipientOwnershipAndAliases checks SentToMe, SentCcMe,
// SentOnlyToMe, NotSentToMe, SentToOrCcMe, and SentToAddresses with aliases.
func TestEvalExtendedRecipientOwnershipAndAliases(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	aliases := []string{"alice@test", "support@test"}

	onlyAlias := deliverRawToInbox(t, s, "From: x@ext\r\nTo: support@test\r\nSubject: alias only\r\n\r\nhi\r\n")
	ccOnly := deliverRawToInbox(t, s, "From: x@ext\r\nTo: bob@test\r\nCc: alice@test\r\nSubject: cc\r\n\r\nhi\r\n")
	notMe := deliverRawToInbox(t, s, "From: x@ext\r\nTo: bob@test\r\nSubject: other\r\n\r\nhi\r\n")

	checks := []struct {
		name string
		cond mapi.Restriction
		msg  MessageInfo
		want bool
	}{
		{"only-to-me matches alias", RuleSentOnlyToMe(), onlyAlias, true},
		{"sent-to-me matches alias", RuleSentToMe(), onlyAlias, true},
		{"not-sent-to-me misses alias", RuleNotSentToMe(), onlyAlias, false},
		{"sent-cc-me matches cc", RuleSentCcMe(), ccOnly, true},
		{"sent-to-or-cc matches cc", RuleSentToOrCcMe(), ccOnly, true},
		{"sent-only-to-me misses cc", RuleSentOnlyToMe(), ccOnly, false},
		{"not-sent-to-me hits cc-only", RuleNotSentToMe(), ccOnly, true},
		{"not-sent-to-me hits unrelated", RuleNotSentToMe(), notMe, true},
		{"recipient address hits", RuleRecipientAddress("bob@test"), ccOnly, true},
	}

	for _, c := range checks {
		kw, err := s.KeywordsPropTag()
		mustNoErr(t, "keywords tag", err)
		rID := mustAddRule(t, s, Rule{
			FolderID: inbox, Name: c.name, State: mapi.RuleStateEnabled,
			Condition: c.cond,
			Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{RuleTagAction(kw, c.name)}},
		})
		if acts, err := s.ApplyInboxRulesForOwner(c.msg, aliases, 1710000000); err != nil || len(acts.Forwards)+len(acts.Bounces)+len(acts.AutoReplies) != 0 {
			t.Fatalf("%s ApplyInboxRulesForOwner: %v (%+v)", c.name, err, acts)
		}
		cats, err := s.GetCategories(c.msg.ID)
		mustNoErr(t, "get categories", err)
		matched := false
		for _, cat := range cats {
			if cat == c.name {
				matched = true
			}
		}
		if matched != c.want {
			t.Errorf("%s: matched=%v, want %v (cats=%v)", c.name, matched, c.want, cats)
		}
		mustNoErr(t, "delete rule", s.DeleteRule(rID))
	}
}

// TestEvalExtendedActionsAndCategoryMerge tests PermanentDelete (dumpster),
// OpForward flavors, OpReply template resolution, and category merge.
func TestEvalExtendedActionsAndCategoryMerge(t *testing.T) {
	s := openSeededStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	trash := int64(mapi.PrivateFIDDeletedItems)

	drafts := int64(mapi.PrivateFIDDraft)
	tplID := mustCreateMessage(t, s, drafts, &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrSubject, Value: "Template Re"},
		{Tag: mapi.PrBody, Value: "Thanks for reaching out."},
	}})

	m1 := deliverRawToInbox(t, s, "From: s@ext\r\nTo: alice@test\r\nSubject: merge cats\r\n\r\nhi\r\n")
	mustNoErr(t, "seed existing categories", s.SetCategories(m1.ID, []string{"Urgent", "Existing"}))

	kw, err := s.KeywordsPropTag()
	mustNoErr(t, "keywords tag", err)
	recips := []mapi.RecipientBlock{{PropVals: []mapi.TaggedPropVal{{Tag: mapi.PrSmtpAddress, Value: "fwd@ext"}}}}

	mustAddRule(t, s, Rule{
		FolderID: inbox, Name: "tag-fwd-reply", Sequence: 1, State: mapi.RuleStateEnabled,
		Condition: RuleSubjectContains("merge cats"),
		Actions: mapi.RuleActions{Blocks: []mapi.ActionBlock{
			RuleTagAction(kw, "urgent", "NewCat"),
			RuleForwardWithFlavorAction(mapi.ForwardFlavorAttachment, recips),
			RuleReplyTemplateAction(drafts, tplID),
		}},
	})
	mustAddRule(t, s, Rule{
		FolderID: inbox, Name: "perm-del", Sequence: 2, State: mapi.RuleStateEnabled,
		Condition: RuleSubjectContains("nuke me"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{RulePermanentDeleteAction()}},
	})

	acts, err := s.ApplyInboxRules(m1, 1710000000)
	mustNoErr(t, "apply merge cats", err)
	verifyMergeCatsAndOutbound(t, s, m1.ID, acts)
	verifyPermDeleteDumpster(t, s, inbox, trash)
}

func verifyMergeCatsAndOutbound(t *testing.T, s *Store, mid int64, acts InboxRuleActions) {
	t.Helper()
	cats, err := s.GetCategories(mid)
	mustNoErr(t, "get categories", err)
	if strings.Join(cats, ",") != "Urgent,Existing,NewCat" {
		t.Errorf("merged categories = %v, want [Urgent Existing NewCat]", cats)
	}
	if len(acts.Forwards) != 1 || acts.Forwards[0].Flavor != mapi.ForwardFlavorAttachment {
		t.Errorf("forwards = %+v, want Flavor=%d", acts.Forwards, mapi.ForwardFlavorAttachment)
	}
	if len(acts.AutoReplies) != 1 || acts.AutoReplies[0].Subject != "Template Re" || acts.AutoReplies[0].Message != "Thanks for reaching out." {
		t.Errorf("autoReplies = %+v, want Template Re", acts.AutoReplies)
	}
}

func verifyPermDeleteDumpster(t *testing.T, s *Store, inbox, trash int64) {
	t.Helper()
	m2 := deliverRawToInbox(t, s, "From: s@ext\r\nTo: alice@test\r\nSubject: nuke me\r\n\r\nhi\r\n")
	if actsDel, err := s.ApplyInboxRules(m2, 1710000000); err != nil || len(actsDel.Forwards)+len(actsDel.Bounces)+len(actsDel.AutoReplies) != 0 {
		t.Fatalf("apply perm-del: %v (%+v)", err, actsDel)
	}
	if infoDel, err := s.MessageByUID(inbox, m2.UID); !errors.Is(err, ErrNotFound) || infoDel.UID != 0 {
		t.Errorf("permanently deleted message still in inbox: %v (%+v)", err, infoDel)
	}
	if trashMsgs := mustListMessages(t, s, trash); len(trashMsgs) != 0 {
		t.Errorf("permanent delete must bypass Deleted Items, got %d in trash", len(trashMsgs))
	}
	dumpster, err := s.ListSoftDeleted(inbox)
	mustNoErr(t, "list soft deleted", err)
	if len(dumpster) != 1 || dumpster[0].MessageID != m2.ID {
		t.Errorf("dumpster = %+v, want message %d", dumpster, m2.ID)
	}
}
