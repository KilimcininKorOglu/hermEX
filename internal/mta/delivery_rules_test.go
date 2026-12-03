package mta

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"

	_ "modernc.org/sqlite"
)

// TestDeliverForwardsViaRuleWithGuards proves the delivery-time forward action
// sends through the OnRuleForward hook for ordinary mail (with the loop-break
// marker stamped), and that the guards suppress forwarding a bounce, an
// auto-submitted message, and an already-forwarded one, so a rule cannot become
// a backscatter or mail-loop source.
func TestDeliverForwardsViaRuleWithGuards(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open the mailbox", err)
	id, err := st.AddRule(objectstore.Rule{
		FolderID: int64(mapi.PrivateFIDInbox), Name: "forward urgent", State: mapi.RuleStateEnabled,
		Condition: objectstore.RuleSubjectContains("urgent"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleForwardAction("boss@example.com")}},
	})
	mustNoErr(t, "add the forward rule", err)
	if id == 0 {
		t.Fatal("AddRule returned zero ID")
	}
	mustClose(t, st)

	type capture struct {
		owner string
		to    []string
		raw   []byte
	}
	var got []capture
	prev := OnRuleForward
	OnRuleForward = func(owner string, to []string, raw []byte) {
		got = append(got, capture{owner, to, raw})
	}
	t.Cleanup(func() { OnRuleForward = prev })

	deliverMsg := func(from, subject, extra string) {
		t.Helper()
		raw := "From: " + from + "\r\nTo: alice@test\r\nSubject: " + subject + "\r\n"
		if extra != "" {
			raw += extra + "\r\n"
		}
		raw += "\r\nbody\r\n"
		envFrom := from
		if subject == "urgent bounce" {
			envFrom = "" // a bounce: null envelope sender
		}
		mustNoErr(t, "deliver "+subject,
			deliver(nil, envFrom, "alice@test", mbox, []byte(raw), time.Now(), int64(mapi.PrivateFIDInbox)))
	}

	// 1. Ordinary matching mail forwards, with the marker stamped.
	deliverMsg("sender@example.com", "urgent ping", "")
	if len(got) != 1 {
		t.Fatalf("ordinary message: got %d forwards, want 1", len(got))
	}
	wantEq(t, "the forward owner", got[0].owner, "alice@test")
	wantEq(t, "the forward destinations", strings.Join(got[0].to, ","), "boss@example.com")
	if !bytes.Contains(got[0].raw, []byte(forwardMarkerHeader)) {
		t.Errorf("forwarded copy missing the loop-break marker header")
	}
	// The Return-Path is written for the filed copy only; a message sent on must not
	// carry one (RFC 5321 §4.4).
	if bytes.Contains(got[0].raw, []byte("Return-Path:")) {
		t.Errorf("forwarded copy carries the Return-Path written for the filed copy")
	}

	// 2-6. Each guarded message must NOT forward.
	for _, c := range []struct {
		name, from, subject, extra string
	}{
		{"bounce", "sender@example.com", "urgent bounce", ""},
		{"auto-submitted", "sender@example.com", "urgent auto", "Auto-Submitted: auto-generated"},
		{"already-forwarded", "sender@example.com", "urgent loop", forwardMarkerHeader + ": someone@else"},
		{"role-mailbox", "postmaster@example.com", "urgent role", ""},
		{"self", "alice@test", "urgent self", ""},
	} {
		got = nil
		deliverMsg(c.from, c.subject, c.extra)
		if len(got) != 0 {
			t.Errorf("%s message was forwarded (%d), want 0 (guard must suppress it)", c.name, len(got))
		}
	}
}

// TestDeliverAppliesInboxRules proves the delivery path runs inbox rules: a
// move rule fires on a matching incoming message, so it is filed in the target
// folder instead of sitting in the inbox, and delivery itself still succeeds.
func TestDeliverAppliesInboxRules(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	filed, err := st.CreateFolder(nil, "Filed")
	if err != nil {
		t.Fatal(err)
	}
	ruleID, err := st.AddRule(objectstore.Rule{
		FolderID: int64(mapi.PrivateFIDInbox), Name: "file invoices", State: mapi.RuleStateEnabled,
		Condition: objectstore.RuleSubjectContains("invoice"),
		Actions:   mapi.RuleActions{Blocks: []mapi.ActionBlock{objectstore.RuleMoveAction(filed)}},
	})
	if err != nil || ruleID == 0 {
		t.Fatalf("AddRule: id=%d err=%v", ruleID, err)
	}
	mustClose(t, st) // deliver opens its own handle

	raw := []byte("From: billing@acme.com\r\nTo: alice@test\r\nSubject: your invoice is ready\r\n\r\nbody\r\n")
	// nil accounts: this mailbox has out-of-office off, so the auto-reply pass
	// returns before it would consult the directory.
	if err := deliver(nil, "billing@acme.com", "alice@test", mbox, raw, time.Now(), int64(mapi.PrivateFIDInbox)); err != nil {
		t.Fatalf("deliver: %v", err)
	}

	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "open mailbox after delivery", err)
	defer mustClose(t, st2)
	inbox, err := st2.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list inbox", err)
	wantEq(t, "inbox messages", len(inbox), 0)
	filedMsgs, err := st2.ListMessages(filed)
	mustNoErr(t, "list filed folder", err)
	wantEq(t, "filed messages", len(filedMsgs), 1)
}

// TestDeliverSurvivesMalformedRule is the resilience guarantee: a corrupt rule
// in the store must not fail delivery. A delivery that returned an error would
// make the sender retry and double-deliver, so deliver swallows the rule error
// and the message lands in the inbox regardless.
func TestDeliverSurvivesMalformedRule(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st) // provisioned; now corrupt a rule directly

	db, err := sql.Open("sqlite", "file:"+filepath.Join(mbox, "objects.sqlite3")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	// 0x03 = ResContent with no payload: an undecodable RESTRICTION blob.
	res, err := db.Exec(
		`INSERT INTO rules (provider, sequence, state, condition, actions, folder_id) VALUES (?,?,?,?,?,?)`,
		"RuleOrganizer", 1, 1, []byte{0x03}, []byte{0x00}, int64(mapi.PrivateFIDInbox))
	if err != nil {
		mustClose(t, db)
		t.Fatal(err)
	}
	n, err := res.RowsAffected()
	mustNoErr(t, "corrupt rule RowsAffected", err)
	wantEq(t, "corrupt rule rows inserted", n, int64(1))
	mustClose(t, db)

	raw := []byte("From: x@y.test\r\nTo: alice@test\r\nSubject: hello\r\n\r\nbody\r\n")
	// nil accounts: out-of-office is off here, so the auto-reply pass returns
	// before it would consult the directory.
	if err := deliver(nil, "x@y.test", "alice@test", mbox, raw, time.Now(), int64(mapi.PrivateFIDInbox)); err != nil {
		t.Fatalf("deliver must not fail on a malformed rule, got: %v", err)
	}

	st2, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st2)
	inbox, err := st2.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatal(err)
	}
	if len(inbox) != 1 {
		t.Errorf("inbox has %d messages, want 1 (delivery must survive a rule error)", len(inbox))
	}
}

// TestDeliverAppliesConversationAlwaysMove proves that a stored MoveAlways rule
// automatically moves new replies in that conversation upon delivery while
// leaving unrelated mail in the Inbox.
func TestDeliverAppliesConversationAlwaysMove(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open mailbox", err)
	rootRaw := []byte("From: alice@test\r\nTo: bob@example.com\r\nSubject: Quiet thread\r\nMessage-ID: <root-conv@test>\r\n\r\nroot\r\n")
	mustNoErr(t, "set conversation MoveAlways",
		st.SetConversationAlwaysMove(conversation.ID(rootRaw), int64(mapi.PrivateFIDDeletedItems)))
	mustClose(t, st)

	replyRaw := []byte("From: bob@example.com\r\nTo: alice@test\r\nSubject: Re: Quiet thread\r\nReferences: <root-conv@test>\r\nMessage-ID: <reply-conv@test>\r\n\r\nreply body\r\n")
	mustNoErr(t, "deliver conversation reply",
		deliver(nil, "bob@example.com", "alice@test", mbox, replyRaw, time.Now(), int64(mapi.PrivateFIDInbox)))

	otherRaw := []byte("From: carol@example.com\r\nTo: alice@test\r\nSubject: Normal mail\r\nMessage-ID: <other-conv@test>\r\n\r\nkeep\r\n")
	mustNoErr(t, "deliver unrelated message",
		deliver(nil, "carol@example.com", "alice@test", mbox, otherRaw, time.Now(), int64(mapi.PrivateFIDInbox)))

	st2, err := objectstore.Open(mbox)
	mustNoErr(t, "reopen mailbox", err)
	defer mustClose(t, st2)

	inboxMsgs, err := st2.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list inbox", err)
	if len(inboxMsgs) != 1 || inboxMsgs[0].Subject != "Normal mail" {
		t.Errorf("inbox has %+v, want only Normal mail", inboxMsgs)
	}
	delMsgs, err := st2.ListMessages(int64(mapi.PrivateFIDDeletedItems))
	mustNoErr(t, "list deleted items", err)
	if len(delMsgs) != 1 || delMsgs[0].Subject != "Re: Quiet thread" {
		t.Errorf("deleted items has %+v, want Re: Quiet thread", delMsgs)
	}
}
