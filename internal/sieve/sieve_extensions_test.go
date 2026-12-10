package sieve

import (
	"strings"
	"testing"
	"time"
)

type fakeScripts struct {
	personal map[string]string
	global   map[string]string
}

func (f *fakeScripts) GetScript(global bool, name string) (string, bool, error) {
	if global {
		s, ok := f.global[name]
		return s, ok, nil
	}
	s, ok := f.personal[name]
	return s, ok, nil
}

type fakeDups struct {
	seen map[string]bool
}

func (f *fakeDups) IsDuplicate(handle, uniqueID string, _ time.Time) (bool, error) {
	return f.seen[handle+"\x00"+uniqueID], nil
}

type fakeMeta struct {
	mbox   map[string]string
	server map[string]string
}

func (f *fakeMeta) GetMailboxMetadata(mailbox, entry string) (string, bool, error) {
	v, ok := f.mbox[strings.ToLower(mailbox)+"\x00"+strings.ToLower(entry)]
	return v, ok, nil
}

func (f *fakeMeta) GetServerMetadata(entry string) (string, bool, error) {
	v, ok := f.server[strings.ToLower(entry)]
	return v, ok, nil
}

func TestSieveBodyExtension(t *testing.T) {
	mimeMsg := "From: a@example.com\r\n" +
		"Subject: Multipart\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=\"b1\"\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain; charset=iso-8859-1\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"\r\n" +
		"Invoice =FCber 50\r\n" +
		"--b1\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"\r\n" +
		"<html><body><p>Secret HTML Offer</p></body></html>\r\n" +
		"--b1--\r\n"

	sc := mustParseSieve(t, `
require ["body", "variables", "fileinto"];
if header :matches "Subject" "*" { set "keepvar" "${1}"; }
if allof(
	body :raw :contains "Content-Type: text/html",
	body :content "text/plain" :contains "über 50",
	body :text :contains "Secret HTML Offer",
	body :matches "*"
) {
	fileinto "Matched-${1}";
}
`)
	out := Evaluate(sc, Input{Raw: []byte(mimeMsg)})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 {
		t.Fatalf("unexpected out: %+v", out)
	}
	// RFC 5173 §6: body :matches must NOT overwrite ${1} from the earlier header :matches.
	if out.FileInto[0].Mailbox != "Matched-Multipart" {
		t.Fatalf("body :matches modified matchVars: got %q, want Matched-Multipart", out.FileInto[0].Mailbox)
	}

	// Header-only message must yield false on any body test.
	hdrOnly := "From: a@example.com\r\nSubject: NoBody\r\n"
	scEmpty := mustParseSieve(t, `require ["body", "fileinto"]; if body :is "" { fileinto "Bad"; }`)
	outEmpty := Evaluate(scEmpty, Input{Raw: []byte(hdrOnly)})
	if len(outEmpty.FileInto) != 0 || !outEmpty.ImplicitKeep {
		t.Fatalf("header-only message matched body test: %+v", outEmpty)
	}
}

func TestSieveRegexExtensionAndQuoteRegex(t *testing.T) {
	if _, err := Parse(`require ["regex"]; if header :regex "Subject" "[invalid" { keep; }`); err == nil {
		t.Fatal("expected compile error for invalid POSIX regex")
	}
	if _, err := Parse(`require ["variables", "regex"]; set :quotewildcard :quoteregex "x" "a";`); err == nil {
		t.Fatal("expected compile error combining :quotewildcard and :quoteregex")
	}
	sc := mustParseSieve(t, `
require ["regex", "variables", "fileinto"];
set :quoteregex "esc" "v1.2+";
if allof(
	header :comparator "i;octet" :regex "X-Literal" "\\$\\$",
	string :regex "tag v1.2+ ok" "${esc}",
	header :regex "Subject" "^\\[([a-z]+)-([0-9]+)\\]"
) {
	fileinto "${1}-${2}";
}
`)
	out := Evaluate(sc, Input{Raw: []byte(sampleSieveMsg)})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "proj-42" {
		t.Fatalf("regex mismatch: %+v", out)
	}
}

func TestSieveVacationSecondsAndHandleKey(t *testing.T) {
	if _, err := Parse(`require ["vacation", "vacation-seconds"]; vacation :days 2 :seconds 300 "hi";`); err == nil {
		t.Fatal("expected compile error when both :days and :seconds appear")
	}
	sc := mustParseSieve(t, `
require ["vacation-seconds"];
vacation :seconds 10 :subject "OOO" "Away now";
`)
	out := Evaluate(sc, Input{
		Raw:        []byte(sampleSieveMsg),
		EnvelopeTo: "alice@hermex.test",
		Options:    Options{MinVacationSeconds: 45, MaxVacationSeconds: 86400},
	})
	if out.RuntimeErr != nil || out.Vacation == nil {
		t.Fatalf("unexpected vacation outcome: %+v", out)
	}
	if !out.Vacation.HasSeconds || out.Vacation.Seconds != 45 {
		t.Fatalf("expected clamped Seconds=45, got %+v", out.Vacation)
	}
	if out.Vacation.HandleKey == "" {
		t.Fatal("expected non-empty VacationAction.HandleKey")
	}

	scZero := mustParseSieve(t, `require ["vacation-seconds"]; vacation :seconds 0 "Zero";`)
	outZero := Evaluate(scZero, Input{
		Raw:     []byte(sampleSieveMsg),
		Options: Options{AllowZeroVacationSec: true},
	})
	if outZero.Vacation == nil || outZero.Vacation.Seconds != 0 {
		t.Fatalf("expected Seconds=0 when AllowZeroVacationSec=true, got %+v", outZero.Vacation)
	}
}

func TestSieveDuplicateExtension(t *testing.T) {
	msg := "Message-ID: <abc-1@example.com>\r\nSubject: Dup\r\n\r\nhi\r\n"
	sc := mustParseSieve(t, `
require ["duplicate", "fileinto"];
if duplicate :handle "alerts" :seconds 300 {
	if duplicate :handle "alerts" :seconds 300 {
		fileinto "Duplicates";
	}
} else {
	if not duplicate :handle "alerts" :seconds 300 {
		fileinto "Fresh";
	}
}
`)
	now := time.Unix(1700000000, 0).UTC()
	out1 := Evaluate(sc, Input{Raw: []byte(msg), Now: now, Duplicates: &fakeDups{seen: map[string]bool{}}})
	if out1.RuntimeErr != nil || len(out1.FileInto) != 1 || out1.FileInto[0].Mailbox != "Fresh" {
		t.Fatalf("first run = %+v", out1)
	}
	if len(out1.DuplicateRecords) != 1 || out1.DuplicateRecords[0].UniqueID != "<abc-1@example.com>" {
		t.Fatalf("DuplicateRecords = %+v", out1.DuplicateRecords)
	}

	out2 := Evaluate(sc, Input{
		Raw:        []byte(msg),
		Now:        now.Add(10 * time.Second),
		Duplicates: &fakeDups{seen: map[string]bool{"alerts\x00<abc-1@example.com>": true}},
	})
	if out2.RuntimeErr != nil || len(out2.FileInto) != 1 || out2.FileInto[0].Mailbox != "Duplicates" {
		t.Fatalf("second run = %+v", out2)
	}
}

func TestSieveIncludeReturnAndGlobalVariables(t *testing.T) {
	if _, err := Parse(`require ["include", "variables"]; include :personal "${dyn}";`); err == nil {
		t.Fatal("expected compile error for non-constant include script name")
	}
	scripts := &fakeScripts{
		personal: map[string]string{
			"helper": `
require ["variables", "include"];
global "shared";
set "shared" "${shared}-helper";
set "localOnly" "hidden";
if string :is "${global.tag}" "v1" {
	set "global.tag" "v2";
}
return;
`,
			"cycleA": `require ["include"]; include :personal "cycleB";`,
			"cycleB": `require ["include"]; include :personal "cycleA";`,
		},
		global: map[string]string{
			"site": `require ["fileinto", "variables", "include"]; global "shared"; fileinto "Site-${shared}-${global.tag}";`,
		},
	}
	mainSrc := `
require ["include", "variables", "fileinto"];
global "shared";
set "shared" "init";
set "localOnly" "caller";
set "global.tag" "v1";
include :personal :once "helper";
include :personal :once "helper";
include :personal :optional "missing";
if string :is "${localOnly}" "caller" {
	include :global "site";
}
`
	out := Evaluate(mustParseSieve(t, mainSrc), Input{Raw: []byte(sampleSieveMsg), Scripts: scripts})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Site-init-helper-v2" {
		t.Fatalf("include outcome = %+v", out)
	}

	outCycle := Evaluate(mustParseSieve(t, `require ["include"]; include :personal "cycleA";`), Input{
		Raw:     []byte(sampleSieveMsg),
		Scripts: scripts,
	})
	if outCycle.RuntimeErr == nil || !outCycle.ImplicitKeep {
		t.Fatalf("expected runtime error and implicit keep on include cycle: %+v", outCycle)
	}
}

func TestSieveSpamTestVirusTestEnvMetadataAndIMAPSieve(t *testing.T) {
	if _, err := Parse(`require ["spamtest"]; if spamtest :percent :is "50" { keep; }`); err == nil {
		t.Fatal("expected compile error for :percent without spamtestplus")
	}
	sc := mustParseSieve(t, `
require ["spamtestplus", "virustest", "relational", "comparator-i;ascii-numeric", "environment", "mboxmetadata", "servermetadata", "fileinto", "imap4flags"];
if allof(
	spamtest :value "ge" :comparator "i;ascii-numeric" "7",
	spamtest :percent :value "ge" :comparator "i;ascii-numeric" "75",
	virustest :is "1",
	environment :is "name" "hermEX",
	environment :is "imap.cause" "COPY",
	not environment :is "unknown-item" "",
	metadataexists "INBOX" "/private/comment",
	metadata :is "INBOX" "/private/comment" "vip",
	servermetadataexists "/shared/imapsieve/script",
	servermetadata :is "/shared/imapsieve/script" "classify"
) {
	addflag "\\Flagged";
	fileinto "Reviewed";
}
`)
	out := Evaluate(sc, Input{
		Raw:       []byte(sampleSieveMsg),
		Spam:      SpamInfo{Tested: true, Score: 12, Threshold: 8, Spam: true},
		Virus:     VirusInfo{Tested: true, Level: 1},
		IMAPSieve: true,
		Env:       map[string]string{"imap.cause": "COPY"},
		Metadata: &fakeMeta{
			mbox:   map[string]string{"inbox\x00/private/comment": "vip"},
			server: map[string]string{"/shared/imapsieve/script": "classify"},
		},
	})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Reviewed" {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if !out.FlagsModified {
		t.Fatal("expected FlagsModified=true")
	}

	// RFC 6785: vacation/reject/duplicate/envelope forbidden inside IMAPSieve.
	for _, bad := range []string{
		`require ["vacation"]; vacation "hi";`,
		`require ["reject"]; reject "no";`,
		`require ["duplicate"]; if duplicate { keep; }`,
		`require ["envelope"]; if envelope :is "from" "a@b" { keep; }`,
	} {
		outBad := Evaluate(mustParseSieve(t, bad), Input{Raw: []byte(sampleSieveMsg), IMAPSieve: true})
		if outBad.RuntimeErr == nil {
			t.Fatalf("expected runtime error in IMAPSieve mode for %s", bad)
		}
	}
}
