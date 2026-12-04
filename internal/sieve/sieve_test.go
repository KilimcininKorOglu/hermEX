package sieve

import (
	"bytes"
	"testing"
	"time"
)

type fakeMailboxes struct {
	exists     map[string]bool
	specialUse map[string]string
}

func (f *fakeMailboxes) MailboxExists(name string) (bool, error) {
	return f.exists[name], nil
}

func (f *fakeMailboxes) SpecialUseMailbox(attr string) (string, bool, error) {
	m, ok := f.specialUse[attr]
	return m, ok, nil
}

func (f *fakeMailboxes) HasSpecialUse(mailbox, attr string) (bool, error) {
	return f.specialUse[attr] == mailbox, nil
}

const sampleSieveMsg = "Return-Path: <sender+vip@example.com>\r\n" +
	"Received: from mx.example.com by mail.hermex.test; Thu, 02 Jan 2025 14:30:00 +0300\r\n" +
	"From: Sender <sender+vip@example.com>\r\n" +
	"To: Alice <alice+work@hermex.test>\r\n" +
	"Subject: [proj-42] UrgEnt Update\r\n" +
	"X-Literal: $$\r\n" +
	"X-Priority: 2\r\n" +
	"Date: Thu, 02 Jan 2025 14:30:00 +0300\r\n" +
	"\r\n" +
	"Hello body\r\n"

func mustParseSieve(t *testing.T, src string) *Script {
	t.Helper()
	sc, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse failed: %v\nsrc:\n%s", err, src)
	}
	return sc
}

func evalSample(t *testing.T, src string, mb MailboxLookup) Outcome {
	t.Helper()
	sc := mustParseSieve(t, src)
	in := Input{
		Raw:          []byte(sampleSieveMsg),
		EnvelopeFrom: "sender+vip@example.com",
		EnvelopeTo:   "alice+work@hermex.test",
		OwnerAddrs:   []string{"alice@hermex.test"},
		Now:          time.Date(2025, 1, 2, 11, 45, 0, 0, time.UTC),
		Zone:         time.UTC,
		Mailboxes:    mb,
		Options:      Options{PlusAddressing: true, MaxActions: 32, MaxRedirects: 4},
	}
	out := Evaluate(sc, in)
	if out.RuntimeErr != nil {
		t.Fatalf("Evaluate RuntimeErr: %v", out.RuntimeErr)
	}
	return out
}

func TestSieveBaseTestsFileIntoCopyAndFlags(t *testing.T) {
	src := `
require ["fileinto", "imap4flags", "copy", "encoded-character"];
# test comment and encoded char + size + allof/not/exists
addflag "\\Flagged $Important";
if allof (
	size :under 10K,
	exists ["From", "Subject"],
	not header :is "Subject" "other",
	header :contains "Subject" "urg${hex:65}nt",
	header :is "X-Literal" "$${hex:24}"
) {
	fileinto :copy :flags "\\Answered \\Seen" "Projects";
	fileinto "Urgent";
}
`
	out := evalSample(t, src, nil)
	if out.ImplicitKeep || len(out.FileInto) != 2 {
		t.Fatalf("out = %+v", out)
	}
	if out.FileInto[0].Mailbox != "Projects" || !out.FileInto[0].IsCopy {
		t.Fatalf("FileInto[0] = %+v", out.FileInto[0])
	}
	if out.FileInto[1].Mailbox != "Urgent" || len(out.FileInto[1].Flags) != 2 {
		t.Fatalf("FileInto[1] = %+v", out.FileInto[1])
	}
}

func TestSieveVariablesRelationalSubaddressAndDate(t *testing.T) {
	src := `
require ["variables", "relational", "comparator-i;ascii-numeric", "subaddress", "envelope", "date", "index", "fileinto"];
set :lower "prio" "2";
if allof (
	header :value "lt" :comparator "i;ascii-numeric" "X-Priority" "3",
	envelope :detail :is "to" "work",
	address :user :is "from" "sender",
	date :zone "+0300" :is "date" "hour" "14",
	currentdate :is "year" "2025",
	header :index 1 :matches "Subject" "[*] *"
) {
	set :upperfirst :lower "tag" "${1}";
	if string :is "${tag}" "Proj-42" {
		fileinto "Tag/${tag}/${2}";
	}
}
`
	out := evalSample(t, src, nil)
	if len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Tag/Proj-42/UrgEnt Update" {
		t.Fatalf("FileInto = %+v", out.FileInto)
	}
}

func TestSieveEditHeaderAndProtectedHeaders(t *testing.T) {
	src := `
require ["editheader", "fileinto"];
addheader "X-Custom" "alpha";
addheader :last "X-Custom" "beta";
deleteheader :index 1 "X-Custom";
deleteheader "Received";
deleteheader "Auto-Submitted";
if header :is "X-Custom" "beta" {
	fileinto "Tagged";
}
`
	out := evalSample(t, src, nil)
	if len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Tagged" {
		t.Fatalf("editheader header test failed: %+v", out)
	}
	if !bytes.Contains(out.ModifiedRaw, []byte("Received:")) || !bytes.Contains(out.ModifiedRaw, []byte("X-Custom: beta")) {
		t.Fatalf("ModifiedRaw missing expected headers:\n%s", out.ModifiedRaw)
	}
}

func TestSieveMailboxSpecialUseVacationAndReject(t *testing.T) {
	mb := &fakeMailboxes{
		exists:     map[string]bool{"Partners": true},
		specialUse: map[string]string{`\Junk`: "SpamBox"},
	}
	srcVac := `
require ["mailbox", "special-use", "vacation", "fileinto", "copy"];
if allof (mailboxexists "Partners", specialuse_exists "\\Junk") {
	fileinto :copy :specialuse "\\Junk" "FallbackJunk";
	vacation :days 5 :subject "OOO" :handle "h1" text:
Out of office until Monday.
.
;
}
`
	outVac := evalSample(t, srcVac, mb)
	if !outVac.ImplicitKeep || len(outVac.FileInto) != 1 || outVac.FileInto[0].Mailbox != "SpamBox" {
		t.Fatalf("specialuse out = %+v", outVac)
	}
	if outVac.Vacation == nil || outVac.Vacation.Days != 5 || outVac.Vacation.Handle != "h1" {
		t.Fatalf("vacation = %+v", outVac.Vacation)
	}

	outRej := evalSample(t, `require "ereject"; ereject "No thanks";`, nil)
	if outRej.ImplicitKeep || !outRej.IsEreject || outRej.Reject != "No thanks" {
		t.Fatalf("ereject out = %+v", outRej)
	}
}

func TestSieveHostileCompileAndRuntimeGuards(t *testing.T) {
	hostileBad := []string{
		`fileinto "X";`,             // missing require
		`keep; require "fileinto";`, // require after non-require
		`require "unknown-cap";`,
		`require "encoded-character"; header :is "Subject" "${unicode:DF01}";`,
		`elsif true { keep; }`,
		`require "editheader"; deleteheader :last "Subject";`,
		`redirect "bad address";`,
		`require "variables"; set "${dyn}" "x";`,
	}
	for _, s := range hostileBad {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse accepted hostile script: %s", s)
		}
	}

	// Conflicting actions (fileinto + ereject) must trigger runtime error + implicit keep fallback with unmodified message.
	sc := mustParseSieve(t, `require ["fileinto", "ereject", "editheader"]; addheader "X-Temp" "1"; fileinto "Box"; ereject "no";`)
	out := Evaluate(sc, Input{Raw: []byte(sampleSieveMsg)})
	if out.RuntimeErr == nil || !out.ImplicitKeep || len(out.FileInto) != 0 || len(out.ModifiedRaw) != 0 {
		t.Fatalf("conflicting action did not safely fall back to implicit keep: %+v", out)
	}
}
