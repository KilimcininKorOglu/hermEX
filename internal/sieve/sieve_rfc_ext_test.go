package sieve

import (
	"strings"
	"testing"
	"time"
)

type fakeExtLists struct {
	valid   map[string]bool
	members map[string][]string
}

func (f *fakeExtLists) ValidExtList(uri string) (bool, error) {
	return f.valid[uri], nil
}

func (f *fakeExtLists) ListContains(uri, value string) (bool, error) {
	for _, m := range f.members[uri] {
		if strings.EqualFold(m, value) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeExtLists) ListMembers(uri string) ([]string, error) {
	return f.members[uri], nil
}

type fakeMailboxIDs struct {
	byID map[string]string
}

func (f *fakeMailboxIDs) MailboxByID(id string) (string, bool, error) {
	p, ok := f.byID[id]
	return p, ok, nil
}

func assertENotifyOutcome(t *testing.T, out Outcome) {
	t.Helper()
	if out.RuntimeErr != nil || !out.ImplicitKeep || len(out.Notifications) != 1 {
		t.Fatalf("unexpected enotify outcome: %+v", out)
	}
	na := out.Notifications[0]
	if na.Scheme != "mailto" || na.FCC == nil || na.FCC.MailboxID != "Fabc_2" {
		t.Fatalf("notification = %+v", na)
	}
	if !strings.Contains(na.Message, "hello%20world%26x%3D1") {
		t.Fatalf("encoded message missing: %q", na.Message)
	}
	assertVacationFCC(t, out.Vacation)
}

func assertVacationFCC(t *testing.T, v *VacationAction) {
	t.Helper()
	if v == nil || v.FCC == nil || v.FCC.Mailbox != "AutoReplies" {
		t.Fatalf("vacation FCC = %+v", v)
	}
}

func TestSieveENotifyAndFCC(t *testing.T) {
	if _, err := Parse(`require ["variables"]; set :encodeurl "x" "a b";`); err == nil {
		t.Fatal("expected compile error for :encodeurl without enotify")
	}
	if _, err := Parse(`require ["enotify"]; notify :importance "9" "mailto:a@b.test";`); err == nil {
		t.Fatal("expected compile error for invalid :importance")
	}
	sc := mustParseSieve(t, `
require ["enotify", "variables", "fcc", "mailboxid", "vacation"];
set :encodeurl "q" "hello world&x=1";
if allof(
	valid_notify_method ["mailto:ops@example.com", "push:phone1"],
	not valid_notify_method "https://evil.example/hook",
	notify_method_capability "mailto:ops@example.com" "fcc" "yes",
	notify_method_capability "mailto:ops@example.com" "online" "maybe",
	not notify_method_capability "ftp://bad.example" "online" "yes"
) {
	notify :fcc "Sent" :mailboxid "Fabc_2" :importance "1" :options ["tag=vip"] :message "Msg ${q}" "mailto:ops@example.com?subject=${q}";
	vacation :fcc "AutoReplies" "Away";
}
`)
	out := Evaluate(sc, Input{
		Raw:        []byte(sampleSieveMsg),
		EnvelopeTo: "alice@example.com",
		Options:    Options{MaxENotifyActions: 2, ENotifyWebhookEnabled: false},
	})
	assertENotifyOutcome(t, out)

	whOut := Evaluate(mustParseSieve(t, `require ["enotify"]; notify "https://hooks.example.com/in";`), Input{
		Raw:     []byte(sampleSieveMsg),
		Options: Options{ENotifyWebhookEnabled: false},
	})
	if whOut.RuntimeErr == nil {
		t.Fatal("expected runtime error when webhook notify is disabled")
	}
}

func TestSieveExtListsAndRedirectList(t *testing.T) {
	if _, err := Parse(`require ["extlists"]; if header :list :comparator "i;octet" "From" ":addrbook:default" { keep; }`); err == nil {
		t.Fatal("expected compile error combining :list and :comparator")
	}
	lists := &fakeExtLists{
		valid: map[string]bool{
			"urn:ietf:params:sieve:addrbook:default": true,
			"tag:hermex:extlist:team":                true,
		},
		members: map[string][]string{
			"urn:ietf:params:sieve:addrbook:default": {"boss@example.com"},
			"tag:hermex:extlist:team":                {"one@example.com", "two@example.com"},
		},
	}
	sc := mustParseSieve(t, `
require ["extlists", "envelope", "copy"];
if allof(
	valid_ext_list [":AddrBook:%44%65%66ault", "tag:hermex:extlist:team"],
	address :list "from" ":addrbook:default"
) {
	redirect :copy :list "tag:hermex:extlist:team";
}
`)
	msg := "From: Boss <boss@example.com>\r\nSubject: Hi\r\n\r\nhello\r\n"
	out := Evaluate(sc, Input{Raw: []byte(msg), ExtLists: lists})
	if out.RuntimeErr != nil || !out.ImplicitKeep || len(out.Redirects) != 2 {
		t.Fatalf("extlists out = %+v", out)
	}
	if out.Redirects[0].Address != "one@example.com" || out.Redirects[1].Address != "two@example.com" {
		t.Fatalf("redirects = %+v", out.Redirects)
	}
}

func TestSieveMailboxIDAndSpecialUseConflict(t *testing.T) {
	if _, err := Parse(`require ["fileinto", "mailboxid", "special-use"]; fileinto :mailboxid "F1" :specialuse "\\Junk" "Junk";`); err == nil {
		t.Fatal("expected compile error combining :mailboxid and :specialuse")
	}
	ids := &fakeMailboxIDs{byID: map[string]string{"Fscope_42": "Renamed/Projects"}}
	sc := mustParseSieve(t, `
require ["fileinto", "mailboxid", "mailbox"];
if mailboxidexists "Fscope_42" {
	fileinto :mailboxid "Fscope_42" :create "OldName";
}
`)
	out := Evaluate(sc, Input{Raw: []byte(sampleSieveMsg), MailboxIDs: ids})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Renamed/Projects" || out.FileInto[0].Create {
		t.Fatalf("mailboxid out = %+v", out)
	}

	miss := Evaluate(mustParseSieve(t, `require ["fileinto", "mailboxid", "mailbox"]; fileinto :mailboxid "Fmissing" :create "Fallback";`), Input{
		Raw:        []byte(sampleSieveMsg),
		MailboxIDs: ids,
	})
	if miss.RuntimeErr != nil || len(miss.FileInto) != 1 || miss.FileInto[0].Mailbox != "Fallback" || !miss.FileInto[0].Create {
		t.Fatalf("mailboxid fallback out = %+v", miss)
	}
}

func assertWholeReplaceAndEnclose(t *testing.T) {
	t.Helper()
	whole := Evaluate(mustParseSieve(t, `require ["replace", "editheader"]; replace :subject "Sanitized" :from "bot@example.com" "Clean"; deleteheader "Original-Subject";`), Input{
		Raw: []byte("From: a@example.com\r\nSubject: Old\r\n\r\nsecret\r\n"),
	})
	rawWhole := string(whole.ModifiedRaw)
	if whole.RuntimeErr != nil || !strings.Contains(rawWhole, "Original-Subject: Old") || !strings.Contains(rawWhole, "Original-From: a@example.com") {
		t.Fatalf("whole replace missing protected headers: %s (err=%v)", rawWhole, whole.RuntimeErr)
	}
	enc := Evaluate(mustParseSieve(t, `require ["enclose"]; enclose :subject "Wrapped" "Notice text";`), Input{
		Raw: []byte("From: a@example.com\r\nSubject: Inner\r\n\r\nbody\r\n"),
		Now: time.Unix(1700000000, 0).UTC(),
	})
	if enc.RuntimeErr != nil || !strings.Contains(string(enc.ModifiedRaw), "message/rfc822") || !strings.Contains(string(enc.ModifiedRaw), "Notice text") {
		t.Fatalf("enclose output invalid: %s (err=%v)", string(enc.ModifiedRaw), enc.RuntimeErr)
	}
}

func TestSieveForEveryPartMIMEActions(t *testing.T) {
	if _, err := Parse(`require ["replace"]; replace :mime :subject "X" "body";`); err == nil {
		t.Fatal("expected compile error combining replace :mime and :subject")
	}
	if _, err := Parse(`require ["extracttext", "variables", "foreverypart"]; extracttext "x";`); err == nil {
		t.Fatal("expected compile error for extracttext outside foreverypart")
	}
	mimeMsg := "From: sender@example.com\r\n" +
		"Subject: Attachments\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n" +
		"--bnd\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Hello MIME world\r\n" +
		"--bnd\r\n" +
		"Content-Type: application/octet-stream; name=\"bad.exe\"\r\n" +
		"Content-Disposition: attachment; filename=\"bad.exe\"\r\n\r\n" +
		"MZpayload\r\n" +
		"--bnd--\r\n"

	sc := mustParseSieve(t, `
require ["foreverypart", "mime", "replace", "extracttext", "variables", "fileinto"];
foreverypart :name "scan" {
	if header :mime :type :is "Content-Type" "text" {
		extracttext :first 5 "lead";
	}
	if header :mime :param "filename" :matches "Content-Disposition" "*.exe" {
		replace "Stripped executable";
		break :name "scan";
	}
}
fileinto "Lead-${lead}";
`)
	out := Evaluate(sc, Input{Raw: []byte(mimeMsg), Now: time.Unix(1700000000, 0).UTC()})
	if out.RuntimeErr != nil || len(out.FileInto) != 1 || out.FileInto[0].Mailbox != "Lead-Hello" {
		t.Fatalf("foreverypart out = %+v", out)
	}
	if !strings.Contains(string(out.ModifiedRaw), "Stripped executable") || strings.Contains(string(out.ModifiedRaw), "MZpayload") {
		t.Fatalf("replace did not mutate MIME part: %s", string(out.ModifiedRaw))
	}
	assertWholeReplaceAndEnclose(t)
}
