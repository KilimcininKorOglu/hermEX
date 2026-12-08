package kql

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleDoc() Document {
	return Document{
		Subject:         "Q4 Merger Contract Draft",
		Sender:          "Alice Kaya <alice@hermesdns.com>",
		RcptTo:          "Bob Demir <bob@hermesdns.com>",
		RcptCc:          "Charlie Yilmaz <charlie@hermesdns.com>",
		RcptBcc:         "Legal Audit <legal@hermesdns.com>",
		Body:            "Please review the confidential NDA merger addendum before Friday.",
		Categories:      "Legal;VIP Client",
		AttachmentNames: "nda-v2.pdf;budget.xlsx",
		AttachmentText:  "Indemnification clause section four alpha beta",
		HasAttachment:   true,
		SentTime:        time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		ReceivedTime:    time.Date(2026, 12, 8, 10, 5, 0, 0, time.UTC),
		Size:            4096,
		ItemClass:       "IPM.Note",
		Importance:      "High",
		Read:            true,
		Flagged:         true,
		Folder:          "Inbox",
		MessageID:       "<msg-42@hermesdns.com>",
	}
}

func TestParseAndEvalBooleanPrecedence(t *testing.T) {
	doc := sampleDoc()
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		query string
		want  bool
	}{
		{"empty matches all", "", true},
		{"phrase match", `"confidential NDA"`, true},
		{"phrase order matters", `"NDA confidential"`, false},
		{"case-sensitive lowercase and is token", `merger and review`, false},
		{"uppercase AND OR precedence", `(draft OR archive) AND from:alice@hermesdns.com`, true},
		{"AND binds tighter than OR", `nonexistent AND draft OR merger`, true},
		{"NOT negates group", `merger AND NOT (spam OR archive)`, true},
		{"minus negates prop", `merger -from:bob`, true},
		{"minus negates matching prop", `merger -from:alice`, false},
		{"same prop implicit OR", `from:nobody@x.test from:alice@hermesdns.com`, true},
		{"diff prop implicit AND", `from:alice@hermesdns.com subject:Merger`, true},
		{"prop group distribution", `subject:(archive OR merger) AND attachment:budget*`, true},
		{"participants covers sender and bcc", `participants:legal@hermesdns.com`, true},
		{"prefix wildcard", `indemnif*`, true},
		{"exact equals vs not equal", `importance=high AND importance<>low`, true},
		{"size comparisons and units", `size>=4kb AND size:2048..8192 AND larger:1k AND smaller:10k`, true},
		{"has attachment and isread", `hasattachment:true AND isread:true`, true},
		{"kind inferred from IPM class", `kind:email`, true},
		{"kind mismatch", `kind:meetings`, false},
		{"category label match", `category:"VIP Client"`, true},
		{"NEAR unordered match", `indemnification NEAR(N=4) beta`, true},
		{"NEAR distance exceeded", `indemnification NEAR(N=1) alpha`, false},
		{"ONEAR ordered pass and fail", `alpha ONEAR(2) beta AND NOT (beta ONEAR(2) alpha)`, true},
		{"ALL ANY NONE WORDS", `ALL(merger addendum) AND ANY(missing friday) AND NONE(crypto bitcoin) AND WORDS(xyz, confidential)`, true},
		{"XRANK keeps match semantics", `merger XRANK(cb=50) zzznonexistent`, true},
		{"date named today and range", `received:today AND sent:2026-12-01..2026-12-10`, true},
		{"after before date bounds", `after:2026-12-08 AND before:2026-12-09`, true},
		{"unknown prefix falls back to general token", `http://example.com`, false},
	}

	for _, tc := range cases {
		q, err := Parse(tc.query)
		if err != nil {
			t.Fatalf("%s: Parse(%q) failed: %v", tc.name, tc.query, err)
		}
		got := Eval(q.Root, doc, now, time.UTC)
		if got != tc.want {
			t.Errorf("%s: query %q got %v, want %v", tc.name, tc.query, got, tc.want)
		}
	}
}

func TestPIMKindMatching(t *testing.T) {
	cal := Document{Subject: "Board Sync", ItemClass: "IPM.Appointment", ReceivedTime: time.Now().UTC()}
	q, err := Parse(`kind:meetings AND subject:Board`)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !q.Matches(cal) {
		t.Fatalf("expected appointment doc to match kind:meetings")
	}
}

func TestParseSafetyLimitsAndHostileSyntax(t *testing.T) {
	many := strings.Repeat("alpha ", MaxKeywords+1)
	if _, err := Parse(many); !errors.Is(err, ErrTooManyKeywords) {
		t.Errorf("too many keywords: got %v, want %v", err, ErrTooManyKeywords)
	}
	tooLong := strings.Repeat("a", MaxQueryBytes+1)
	if _, err := Parse(tooLong); !errors.Is(err, ErrQueryTooLong) {
		t.Errorf("too long: got %v, want %v", err, ErrQueryTooLong)
	}
	deep := strings.Repeat("(", MaxDepth+2) + "x" + strings.Repeat(")", MaxDepth+2)
	if _, err := Parse(deep); !errors.Is(err, ErrNestingTooDeep) {
		t.Errorf("too deep: got %v, want %v", err, ErrNestingTooDeep)
	}
	for _, bad := range []string{`"unclosed`, `(a AND b`, `a AND`, `ALL()`, `a NEAR(abc) b`} {
		if _, err := Parse(bad); !errors.Is(err, ErrSyntax) {
			t.Errorf("bad query %q: got %v, want %v", bad, err, ErrSyntax)
		}
	}
}

func TestKeywordsAndRequiredTextHints(t *testing.T) {
	q, err := Parse(`(subject:Contract OR subject:NDA) AND confidential AND NOT draft`)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(q.Keywords) < 3 {
		t.Errorf("expected >= 3 extracted keywords, got %v", q.Keywords)
	}
	hints := RequiredTextHints(q.Root)
	if len(hints) != 1 || hints[0] != "confidential" {
		t.Errorf("RequiredTextHints = %v, want [confidential]", hints)
	}
}
